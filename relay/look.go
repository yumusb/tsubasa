// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
)

// The QUIC look (Config.Look "quic").
//
// Without it the wire is what the obfuscation makes it: bytes with no form,
// which is itself a form. With it a session opens as a browser's QUIC handshake
// to a real site's name, and every packet after is a QUIC short-header packet.
// It takes the obfuscation's place at the same point of the code -- one wrap as
// a datagram leaves, one unwrap as it arrives -- and everything else is as
// before: the session inside is the same session, shaped to the same drop
// window, corrected, spread over the same paths. Its size is in the same
// budget, so the lengths calibration found to pass still pass.
//
// The handshake is the hybrid one (crypto.HybridInitiator): the post-quantum
// keys cross in the first round trip, and no exchange follows it. On a path
// that loses datagrams it is carried as QUIC carries one: sent again when not
// answered, answered again when seen again.

// wireShaper is what stands between a session's packets and the wire: the
// obfuscation, or the QUIC look's data shaper.
type wireShaper interface {
	Wrap(pkt []byte) []byte
	Unwrap(pkt []byte) ([]byte, error)
	PeekSID(pkt []byte) (sid uint32, ok bool)
}

// unwrapIn is w.Unwrap, where the packet lies if w does that: pkt is spent.
func unwrapIn(w wireShaper, pkt []byte) ([]byte, error) {
	if o, ok := w.(*obfs.Obfuscator); ok {
		return o.UnwrapIn(pkt)
	}
	return w.Unwrap(pkt)
}

// lookQUIC reports whether datagrams of this configuration go under the QUIC
// look: over UDP, which is every datagram wire but the one under TCP headers.
func (c Config) lookQUIC() bool { return c.Look == "quic" && c.Transport != "faketcp" }

// lookSegments reports whether the wire is segments under TCP headers with a
// look: the flow then opens as a browser's TLS handshake does, whichever look
// is named, since TLS is what a look is where the headers say TCP.
func (c Config) lookSegments() bool { return c.Look != "" && c.Transport == "faketcp" }

// lookTLS reports whether a stream of this configuration opens as a browser's
// TLS handshake: under either look, since TLS is what a look is over TCP.
func (c Config) lookTLS() bool { return c.Look != "" }

// errLookNeedsStream is the TLS look asked of an end that carries datagrams.
var errLookNeedsStream = errors.New(`relay: look "tls" is for the TCP stream transport and for fake-TCP; over UDP the look is "quic"`)

// shaped reports whether something stands between the session's packets and the
// wire, so that a datagram must be unwrapped before it can be read.
func (c Config) shaped() bool { return c.Obfs || c.lookQUIC() || c.lookSegments() }

// shapedWire is a client's socket under the QUIC look: data packets go out and
// come in as short-header packets. What arrives and is not one -- a late copy of
// the server's handshake flight, a stray -- is passed over, not reported: the
// loops above take a read error for a broken socket.
type shapedWire struct {
	c wireConn
	s wireShaper // the QUIC look's shaper, or the record shaper of a wire of segments
}

type inPlaceUnwrapper interface {
	UnwrapInPlace(pkt []byte) ([]byte, error)
}

type bufWrapper interface {
	WrapTo(dst, pkt []byte) []byte
}

func (w *shapedWire) Read(p []byte) (int, error) {
	bp := obfsPool.Get().(*[]byte)
	defer obfsPool.Put(bp)
	buf := *bp
	ip, hasInPlace := w.s.(inPlaceUnwrapper)
	for {
		n, err := w.c.Read(buf)
		if err != nil {
			return 0, err
		}
		var inner []byte
		var derr error
		if hasInPlace {
			inner, derr = ip.UnwrapInPlace(buf[:n])
		} else {
			inner, derr = w.s.Unwrap(buf[:n])
		}
		if derr != nil {
			continue
		}
		return copy(p, inner), nil
	}
}

func (w *shapedWire) Write(p []byte) (int, error) {
	if bw, ok := w.s.(bufWrapper); ok {
		bp := obfsPool.Get().(*[]byte)
		wire := bw.WrapTo((*bp)[:0], p)
		_, err := w.c.Write(wire)
		obfsPool.Put(bp)
		if err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if _, err := w.c.Write(w.s.Wrap(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *shapedWire) SetReadDeadline(t time.Time) error { return w.c.SetReadDeadline(t) }
func (w *shapedWire) Close() error                      { return w.c.Close() }

// WriteBatch wraps a slice of inner datagrams and hands them to the underlying
// socket in one sendmmsg call when supported.
func (w *shapedWire) WriteBatch(pkts [][]byte) error {
	bw, ok := w.c.(batchWire)
	if !ok || len(pkts) <= 1 {
		for _, p := range pkts {
			if _, err := w.Write(p); err != nil {
				return err
			}
		}
		return nil
	}
	if wrapTo, ok := w.s.(bufWrapper); ok {
		out := make([][]byte, len(pkts))
		bps := make([]*[]byte, len(pkts))
		for i, p := range pkts {
			bp := obfsPool.Get().(*[]byte)
			bps[i] = bp
			out[i] = wrapTo.WrapTo((*bp)[:0], p)
		}
		err := bw.WriteBatch(out)
		for _, bp := range bps {
			obfsPool.Put(bp)
		}
		return err
	}
	out := make([][]byte, len(pkts))
	for i, p := range pkts {
		out[i] = w.s.Wrap(p)
	}
	return bw.WriteBatch(out)
}

// The client sends its flight again when it has had no answer for lookResend,
// and then after twice as long each time, as the browser it takes after does
// (which sent again 300, 600, 1200 and 2400 ms after its first flight).
const lookResend = 300 * time.Millisecond

// handshakeQUIC makes a session over a client's socket as a QUIC handshake. It
// returns the session, upgraded, and how long it took from the first flight.
func handshakeQUIC(wc wireConn, cfg Config) (*crypto.Session, time.Duration, error) {
	return lookHandshake(wc, cfg, nil, handshakeTimeout)
}

// lookHandshake is handshakeQUIC within a time of the caller's choosing and,
// with path not nil, for a further path of a session: the handshake that path's
// socket opens with, as a connection of its own would. The session returned for
// a path is not one to use.
func lookHandshake(wc wireConn, cfg Config, path *crypto.PathJoin, within time.Duration) (*crypto.Session, time.Duration, error) {
	if cfg.LookName == "" {
		return nil, 0, errors.New("relay: the QUIC look needs a server name to ask for (LookName)")
	}
	tmpl, err := mimic.ChromeQUIC()
	if err != nil {
		return nil, 0, err
	}
	rng := mrand.New(mrand.NewPCG(mrand.Uint64(), mrand.Uint64()))
	var hs *mimic.ClientHandshake
	var flight [][]byte
	if path != nil {
		hs, flight, err = mimic.StartPathHandshake(tmpl, cfg.PSK, cfg.LookName, mimic.ChromeTransportParams(rng), mimic.DefaultShape, rng, *path)
	} else {
		hs, flight, err = mimic.StartHandshake(tmpl, cfg.PSK, cfg.LookName, mimic.ChromeTransportParams(rng), mimic.DefaultShape, rng)
	}
	if err != nil {
		return nil, 0, err
	}
	send := func(ds [][]byte) error {
		for _, d := range ds {
			if _, err := wc.Write(d); err != nil {
				return err
			}
		}
		return nil
	}
	start := time.Now()
	end := start.Add(within)
	if err := send(flight); err != nil {
		return nil, 0, err
	}
	wait := lookResend
	next := start.Add(wait)
	buf := make([]byte, 2048)
	for {
		if next.After(end) {
			next = end
		}
		_ = wc.SetReadDeadline(next)
		n, err := wc.Read(buf)
		if err != nil {
			if !isTimeout(err) {
				return nil, 0, err
			}
			if !time.Now().Before(end) {
				return nil, 0, fmt.Errorf("relay: no answer to the handshake in %v: %w", within, err)
			}
			// Not answered in time: the same flight again, in new packets.
			if flight, err = hs.Resend(); err != nil {
				return nil, 0, err
			}
			if err := send(flight); err != nil {
				return nil, 0, err
			}
			wait *= 2
			next = time.Now().Add(wait)
			continue
		}
		sess, err := hs.Receive(buf[:n])
		if err != nil {
			return nil, 0, err // an answer that authenticated, and says no
		}
		if sess != nil {
			took := time.Since(start)
			// What a QUIC client sends on having its server's flight; the server
			// needs none of it, so it does not matter whether it arrives.
			if second, err := hs.SecondFlight(); err == nil {
				_ = send(second)
			}
			return sess, took, nil
		}
	}
}

// serverLook is a server's side of the QUIC look: the front that gathers and
// answers handshake flights, and the relay that carries the flights of
// strangers to the real site, if there is one.
type serverLook struct {
	acc   *mimic.Acceptor
	probe *mimic.ProbeRelay // nil: what is not ours gets no answer
}

// startLook sets the look up on a server about to run. It resolves the site's
// name once: a relay sends nowhere else.
func (s *Server) startLook(ctx context.Context) error {
	lk := &serverLook{acc: mimic.NewAcceptor(s.keys.look, nil)}
	lk.acc.Refuse = func(key int) bool { return s.keys.list()[key].refuse != "" }
	if s.cfg.LookTarget != "" {
		ua, err := net.ResolveUDPAddr("udp", s.cfg.LookTarget)
		if err != nil {
			return fmt.Errorf("relay: the look's target %q: %w", s.cfg.LookTarget, err)
		}
		target := unmapped(ua.AddrPort())
		probe, err := mimic.NewProbeRelay(mimic.ProbeRelayConfig{
			Target: target,
			Send: func(to netip.AddrPort, b []byte) error {
				_, err := s.conn.WriteToUDP(b, net.UDPAddrFromAddrPort(to))
				return err
			},
		})
		if err != nil {
			return err
		}
		lk.probe = probe
		go probe.Run(ctx)
		go func() {
			<-ctx.Done()
			probe.Close()
		}()
		s.cfg.logf("server: flights that are not handshakes of this build are carried to %v (%s)", target, s.cfg.LookTarget)
		// Asked at the address strangers are carried to: a name may stand for
		// several hosts that answer differently, and the server's answers should
		// be those of the one a stranger meets.
		go s.watchSiteQUIC(ctx, target.String())
	}
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				lk.acc.Sweep()
			}
		}
	}()
	s.look = lk
	return nil
}

// unmapped is an address as a socket of either family gives it, in one form: an
// IPv4 address is an IPv4 address, not one mapped into IPv6.
func unmapped(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// lookLong takes a datagram that begins with a long header: part of a
// handshake flight, or something from a stranger.
func (s *Server) lookLong(ctx context.Context, pkt []byte, addr *net.UDPAddr) {
	from := unmapped(addr.AddrPort())
	o := s.look.acc.Offer(from, pkt)
	switch o.Verdict {
	case mimic.FlightRefused:
		s.keys.noteRefused(s.cfg, s.keys.list()[o.Key], addr) // a tripwire: logged, not answered
	case mimic.FlightAnswered:
		key := s.keys.list()[o.Key]
		if o.Path != nil {
			// The handshake a further path of a session opens with. Nothing comes
			// of it here: the path is the session's when a packet of the session
			// authenticates from this address, as on any wire.
			s.noteKey(from, o.Key)
			_ = s.sendRaw(o.Out, addr)
			return
		}
		if o.Session == nil {
			// It authenticated and cannot be served: the answer says why.
			if n, due := s.keys.failed.count(time.Now()); due {
				s.cfg.logf("%d handshake(s) did not complete, the latest from %v: %v", n, addr, o.Err)
			}
			s.sendRaw(o.Out, addr)
			return
		}
		s.noteKey(from, o.Key)
		s.adopt(ctx, o.Session, key, addr, func(*serverSession) error { return s.sendRaw(o.Out, addr) })
	case mimic.FlightRepeat:
		_ = s.sendRaw(o.Out, addr)
	case mimic.FlightNotOurs:
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d flight(s) were not handshakes of this build, the latest from %v: %v", n, addr, o.Err)
		}
		s.look.toSite(from, o.Held...)
	case mimic.FlightNotInitial:
		// Some other long-header packet. From an address already talking to the
		// site it is part of that; from anyone else, the first datagram of a
		// connection is at least 1200 bytes, and less is nobody's.
		if s.look.isProber(from) || len(pkt) >= 1200 {
			s.look.toSite(from, pkt)
		}
	}
}

// lookStray takes a datagram that is no long-header packet and no data packet of
// a session here: if its sender is talking to the site, it goes there.
func (s *Server) lookStray(pkt []byte, addr *net.UDPAddr) {
	if from := unmapped(addr.AddrPort()); s.look.isProber(from) {
		s.look.toSite(from, pkt)
	}
}

func (lk *serverLook) isProber(from netip.AddrPort) bool {
	return lk.probe != nil && lk.probe.Has(from)
}

func (lk *serverLook) toSite(from netip.AddrPort, ds ...[]byte) {
	if lk.probe == nil {
		return
	}
	for _, d := range ds {
		if lk.probe.Forward(from, d) != nil {
			return
		}
	}
}

// sendRaw sends datagrams as they are: a handshake flight is not a session's
// packet, and nothing wraps it.
func (s *Server) sendRaw(ds [][]byte, addr *net.UDPAddr) error {
	for _, d := range ds {
		if _, err := s.conn.WriteToUDP(d, addr); err != nil {
			return err
		}
	}
	return nil
}

// noteKey remembers which key an address last authenticated under, so that its
// packets are tried under that one first.
func (s *Server) noteKey(from netip.AddrPort, key int) {
	if len(s.keys.list()) < 2 {
		return
	}
	s.mu.Lock()
	s.hints[from] = key
	s.mu.Unlock()
}

// watchSiteQUIC asks the look's site, now and from time to time, what its first
// QUIC flight is, has the server's own answers follow it, and says so; and warns
// about a site the server cannot stand for.
func (s *Server) watchSiteQUIC(ctx context.Context, addr string) {
	host, _, err := net.SplitHostPort(s.cfg.LookTarget)
	if err != nil || net.ParseIP(host) != nil {
		s.cfg.logf("server: the look's site %q is not given by name, so what it answers cannot be asked; the server's answers keep a shape of their own", s.cfg.LookTarget)
		return
	}
	var last string
	for {
		var sites []mimic.SiteQUIC
		var st mimic.SiteQUIC
		var err error
		for i := 0; i < lookSiteAsks && ctx.Err() == nil; i++ {
			if st, err = s.askSiteQUIC(ctx, addr, host); err != nil || !st.Hybrid || st.Retry || st.ConnID < 8 {
				break
			}
			sites = append(sites, st)
		}
		var now string
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			now = fmt.Sprintf("server: the look's site %s did not answer a QUIC handshake (%v): whoever probes this server over UDP finds no site there. Choose a site that serves HTTP/3", s.cfg.LookTarget, err)
		case st.Retry:
			now = fmt.Sprintf("server: the look's site %s asks a client to come again with a token before it answers, which this server never does. Choose another site", s.cfg.LookTarget)
		case !st.Hybrid && st.Group == 0:
			now = fmt.Sprintf("server: the look's site %s acknowledged a QUIC handshake and did not go on with it: it does not serve HTTP/3 for that name. Choose a site that does", s.cfg.LookTarget)
		case !st.Hybrid:
			now = fmt.Sprintf("server: the look's site %s does not answer with the post-quantum key exchange this server always answers with (it chose group %#04x): its answer is a kilobyte shorter than this server's. Choose a site that does", s.cfg.LookTarget, st.Group)
		case st.ConnID < 8:
			now = fmt.Sprintf("server: the look's site %s uses connection IDs of %d bytes; with fewer than 8 a stranger's address cannot be told for real, and a download through this server stops after its first kilobytes. Choose another site", s.cfg.LookTarget, st.ConnID)
		case !s.keys.look.SetQUICFlights(sites):
			now = fmt.Sprintf("server: the look's site %s answers QUIC, in a first flight this server cannot follow; its answers keep a shape of their own", s.cfg.LookTarget)
		default:
			first := sites[0].FirstFlight()
			sizes := make([]int, 0, len(first))
			for _, d := range first {
				sizes = append(sizes, d.Size)
			}
			now = fmt.Sprintf("server: the look's site %s answers a QUIC handshake with datagrams of %v bytes; this server's answers follow that", s.cfg.LookTarget, sizes)
		}
		if now != last {
			s.cfg.logf("%s", now)
			last = now
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(lookSiteRecheck):
		}
	}
}

func (s *Server) askSiteQUIC(ctx context.Context, addr, host string) (mimic.SiteQUIC, error) {
	tmpl, err := mimic.ChromeQUIC()
	if err != nil {
		return mimic.SiteQUIC{}, err
	}
	conn, err := (&net.Dialer{Timeout: lookSpliceDial}).DialContext(ctx, "udp", addr)
	if err != nil {
		return mimic.SiteQUIC{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	return mimic.ProbeSiteQUIC(conn, tmpl, host, lookSiteWait)
}

// handshakeSegments makes a session over a client's wire of segments as a TLS
// handshake: the hello in two segments, sent again when no answer has come, and
// the first segment of the server's answer is all it needs. It returns the
// session, upgraded, and how long it took from the first sending.
func handshakeSegments(wc wireConn, cfg Config) (*crypto.Session, time.Duration, error) {
	if cfg.LookName == "" {
		return nil, 0, errors.New("relay: the look needs a server name to ask for (LookName)")
	}
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		return nil, 0, err
	}
	hs, hello, err := mimic.StartTLSSegments(tmpl, cfg.PSK, cfg.LookName)
	if err != nil {
		return nil, 0, err
	}
	send := func(segs [][]byte) error {
		for _, s := range segs {
			if _, err := wc.Write(s); err != nil {
				return err
			}
		}
		return nil
	}
	start := time.Now()
	end := start.Add(handshakeTimeout)
	if err := send(hello); err != nil {
		return nil, 0, err
	}
	wait := lookResend
	next := start.Add(wait)
	buf := make([]byte, 2048)
	for {
		if next.After(end) {
			next = end
		}
		_ = wc.SetReadDeadline(next)
		n, err := wc.Read(buf)
		if err != nil {
			if !isTimeout(err) {
				return nil, 0, err
			}
			if !time.Now().Before(end) {
				return nil, 0, fmt.Errorf("relay: no answer to the handshake in %v: %w", handshakeTimeout, err)
			}
			if err := send(hs.Hello()); err != nil { // not answered in time: the hello again
				return nil, 0, err
			}
			wait *= 2
			next = time.Now().Add(wait)
			continue
		}
		sess, err := hs.Receive(buf[:n])
		if err != nil {
			return nil, 0, err // an answer that authenticated, and says no
		}
		if sess != nil {
			took := time.Since(start)
			if fin, err := hs.Finished(); err == nil {
				_, _ = wc.Write(fin) // what a client sends on having the answer; the server needs none of it
			}
			return sess, took, nil
		}
	}
}

// startSegLook sets up the look on a server whose wire is segments.
func (s *Server) startSegLook(ctx context.Context) {
	s.segLook = mimic.NewSegAcceptor(s.keys.look, nil)
	s.segLook.Refuse = func(key int) bool { return s.keys.list()[key].refuse != "" }
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.segLook.Sweep()
			}
		}
	}()
}

// lookSegment takes a segment that is no data packet of a session here: part
// of a hello, perhaps. A stranger's gets no answer: under TCP headers there is
// no TCP to carry it to a site with.
func (s *Server) lookSegment(ctx context.Context, pkt []byte, addr *net.UDPAddr) {
	from := unmapped(addr.AddrPort())
	o := s.segLook.Offer(from, pkt)
	switch o.Verdict {
	case mimic.SegRefused:
		s.keys.noteRefused(s.cfg, s.keys.list()[o.Key], addr) // a tripwire: logged, not answered
	case mimic.SegAnswered:
		key := s.keys.list()[o.Key]
		if o.Session == nil {
			// It authenticated and cannot be served: the answer says why.
			if n, due := s.keys.failed.count(time.Now()); due {
				s.cfg.logf("%d handshake(s) did not complete, the latest from %v: %v", n, addr, o.Err)
			}
			_ = s.sendRaw(o.Out, addr)
			return
		}
		s.noteKey(from, o.Key)
		s.adopt(ctx, o.Session, key, addr, func(*serverSession) error { return s.sendRaw(o.Out, addr) })
	case mimic.SegRepeat:
		_ = s.sendRaw(o.Out, addr)
	}
}
