// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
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

// After the handshake a browser says how it is set, in a datagram of lookSettings bytes, and
// a site answers with the tickets for the next time, of the same length to all, some
// hundreds. What the two ends tell each other of the session goes in these.
const (
	lookSettings = 73
	lookTicket   = 250 // at the least, and twice that at the most
)

// wireShaper is what stands between a session's packets and the wire: the
// obfuscation, or a look's shaper.
type wireShaper interface {
	Overhead() int // the bytes it puts ahead of a packet
	Wrap(pkt []byte) []byte
	WrapIn(b []byte, at int) []byte      // Wrap of the packet that begins at bytes into b, wrapRoom or more: made there
	UnwrapIn(pkt []byte) ([]byte, error) // what pkt carries, where it lies: pkt is spent
	PeekSID(pkt []byte) (sid uint32, ok bool)
}

// lookQUIC reports whether datagrams of this configuration go under the QUIC
// look: over UDP, which is every datagram wire but the one under TCP headers.
func (c Config) lookQUIC() bool { return c.Look == "quic" && c.Transport != "faketcp" }

// lookSegments reports whether the wire is segments under TCP headers with a
// look: the flow then opens as a browser's TLS handshake does, whichever look
// is named, since TLS is what a look is where the headers say TCP.
func (c Config) lookSegments() bool { return c.Look != "" && c.Transport == "faketcp" }

// shaped reports whether something stands between the session's packets and the
// wire, so that a datagram must be unwrapped before it can be read.
func (c Config) shaped() bool { return c.Obfs || c.lookQUIC() || c.lookSegments() }

// The client sends its flight again when it has had no answer for lookResend,
// and then after twice as long each time, as the browser it takes after does
// (which sent again 300, 600, 1200 and 2400 ms after its first flight).
const lookResend = 300 * time.Millisecond

// How long the look's site is given to take a connection, and to answer when it is asked
// what its answer looks like; and how often it is asked, and again (its certificate changes).
const (
	lookSiteDial    = 10 * time.Second
	lookSiteWait    = 700 * time.Millisecond
	lookSiteAsks    = 4
	lookSiteRecheck = 6 * time.Hour
)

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
	hs, flight, err := cfg.hello(path, cfg.returns)
	if err != nil {
		return nil, 0, err
	}
	if cfg.returns { // the browser says how it is set behind such a hello; nobody reads anything in this
		b := make([]byte, 58+mrand.IntN(8))
		_, _ = rand.Read(b)
		flight = append(flight, hs.Early(hs.Shaper(), b))
	}
	sess, took, err := untilAnswered(wc, within, flight, hs.Resend, hs.Receive)
	if err != nil {
		return nil, 0, err
	}
	// What a QUIC client sends on having its server's flight; the server needs none of it, so
	// it does not matter whether it arrives.
	if second, err := hs.SecondFlight(); err == nil {
		_ = writeAll(wc, second)
	}
	return sess, took, nil
}

// untilAnswered sends a handshake's first flight, and what again makes of it each time nothing
// has answered in time, until take has a session of what came, or says that an answer which
// authenticated says no. It returns how long that took from the first sending.
func untilAnswered(wc wireConn, within time.Duration, flight [][]byte, again func() ([][]byte, error), take func([]byte) (*crypto.Session, error)) (*crypto.Session, time.Duration, error) {
	start := time.Now()
	end := start.Add(within)
	say := func(d [][]byte) error { return writeAll(wc, d) }
	repeat, ahead := say, func() bool { return false }
	if tcp, ok := wc.(streamWire); ok {
		say, repeat, ahead = tcp.Say, tcp.Again, tcp.Ahead
	}
	if err := say(flight); err != nil {
		return nil, 0, err
	}
	wait, missing := dueAgain(wc, lookResend), false
	next := start.Add(wait)
	buf := make([]byte, 2048)
	for {
		if next.After(end) {
			next = end
		}
		_ = wc.SetReadDeadline(next)
		n, err := wc.Read(buf)
		if err == nil {
			if sess, err := take(buf[:n]); sess != nil || err != nil {
				return sess, time.Since(start), err
			}
			if missing || !ahead() {
				continue
			}
			missing = true // there is an answer, and its beginning was lost: it is asked for at once
		} else if !isTimeout(err) {
			return nil, 0, err
		}
		if !time.Now().Before(end) {
			return nil, 0, fmt.Errorf("relay: no answer to the look's handshake in %v (a server older than 312.25 has to be started with -look quic to give one): %w", within, err)
		}
		if flight, err = again(); err == nil {
			err = repeat(flight)
		}
		if err != nil {
			return nil, 0, err
		}
		wait *= 2
		next = time.Now().Add(wait)
	}
}

// serverLook is a server's side of the QUIC look: the front that gathers and
// answers handshake flights, and the relays that carry the flights of
// strangers to the real sites, if there are any.
type serverLook struct {
	s   *Server
	ctx context.Context // the server's run
	acc *mimic.Acceptor

	visits chan struct{} // one for each connection that the site is at the other end of (visit)

	mu     sync.Mutex
	sites  map[string]*siteRelay // by the name asked for; "": the one the server was given
	eldest string                // of sites, the one for who asks for none of them
}

// siteRelay carries strangers to one address of a site.
type siteRelay struct {
	*mimic.ProbeRelay // nil until the site's address is known
	target            netip.AddrPort
	leave             context.CancelFunc // stops it
}

// maxSites is how many sites a server stands for at once.
const maxSites = 16

// startLook sets the looks up on a server about to run. A site it was given is
// resolved once: a relay sends nowhere else.
func (s *Server) startLook(ctx context.Context) error {
	refuse := func(key int) bool { return s.keys.list()[key].refuse != "" }
	lk := &serverLook{s: s, ctx: ctx, acc: mimic.NewAcceptor(s.keys.look, nil), sites: make(map[string]*siteRelay), visits: make(chan struct{}, maxVisits)}
	lk.acc.Refuse = refuse
	s.keys.look.Responder().Here = s.has
	if s.cfg.LookTarget != "" {
		ua, err := net.ResolveUDPAddr("udp", s.cfg.LookTarget)
		if err != nil {
			return fmt.Errorf("relay: the look's target %q: %w", s.cfg.LookTarget, err)
		}
		given := &siteRelay{}
		lk.sites[""] = given
		if err := lk.carry(ctx, given, "", s.cfg.LookTarget, unmapped(ua.AddrPort())); err != nil {
			return err
		}
	}
	if len(s.fakes) > 0 {
		s.segLook = mimic.NewSegAcceptor(s.keys.look, nil)
		s.segLook.Refuse = refuse
	}
	s.look = lk
	for _, f := range s.fakes {
		if f.tap != nil {
			f.tap.OnDoubt(lk.visit)
		}
	}
	return nil
}

// carry has the strangers' flights that r is for carried to site, host:port, at
// target, until ctx ends. name is the one it is asked for by.
func (lk *serverLook) carry(ctx context.Context, r *siteRelay, name, site string, target netip.AddrPort) error {
	probe, err := mimic.NewProbeRelay(mimic.ProbeRelayConfig{
		Target: target,
		Send: func(to netip.AddrPort, b []byte) error {
			return toStranger(lk.s.conn, b, net.UDPAddrFromAddrPort(to))
		},
	})
	if err != nil {
		return err
	}
	lk.mu.Lock()
	r.ProbeRelay, r.target = probe, target
	lk.mu.Unlock()
	context.AfterFunc(ctx, probe.Close)
	lk.s.cfg.logf("server: who is no client is carried to %v (%s)", target, site)
	// Asked at the address strangers are carried to: a name may stand for
	// several hosts that answer differently, and the server's answers should
	// be those of the one a stranger meets.
	go lk.s.watchSite(ctx, name, site, target.String())
	return nil
}

// follow has the server stand for the sites of names, those its clients'
// handshakes asked for, the longest-standing client's first, where it was given
// none: whoever watched a client ask for one and asks for the same finds it
// there. With no client that asks for any, those there were stay.
func (lk *serverLook) follow(names []string) {
	if lk == nil || lk.s.cfg.LookTarget != "" || len(names) == 0 {
		return
	}
	names = names[:min(len(names), maxSites)]
	lk.mu.Lock()
	defer lk.mu.Unlock()
	if lk.ctx.Err() != nil {
		return
	}
	lk.eldest = names[0]
	for name, r := range lk.sites {
		if !slices.Contains(names, name) {
			r.leave()
			delete(lk.sites, name)
			lk.s.keys.look.SetQUICFlights(name, nil)
			lk.s.keys.look.SetTLSFlights(name, nil)
		}
	}
	for _, name := range names {
		if lk.sites[name] == nil {
			ctx, leave := context.WithCancel(lk.ctx)
			r := &siteRelay{leave: leave}
			lk.sites[name] = r
			go lk.reach(ctx, r, name)
		}
	}
}

// reach finds the site a client named and begins to carry strangers there.
func (lk *serverLook) reach(ctx context.Context, r *siteRelay, name string) {
	for wait := time.Second; ; wait = min(2*wait, 5*time.Minute) {
		target, err := siteAddr(ctx, name)
		if err == nil {
			err = lk.carry(ctx, r, name, net.JoinHostPort(name, "443"), target)
		}
		if err == nil || ctx.Err() != nil {
			return
		}
		if wait == time.Second {
			lk.s.cfg.logf("server: strangers cannot be carried to %q, a site a client asks for: %v", name, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// siteAddr is where the site a client named is. A variable for tests, which ask
// no resolver.
var siteAddr = func(ctx context.Context, name string) (netip.AddrPort, error) {
	if _, err := netip.ParseAddr(name); err == nil {
		return netip.AddrPort{}, errors.New("an address, not a name")
	}
	all, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return netip.AddrPort{}, err
	}
	a, ok := onTheInternet(all)
	if !ok {
		return netip.AddrPort{}, errors.New("it has no address on the internet")
	}
	return netip.AddrPortFrom(a, 443), nil
}

// onTheInternet is the address of all to use for a site: one on the internet,
// never one of the server's own network, which whoever named the site would
// otherwise have shown to strangers. An IPv4 one where there is one.
func onTheInternet(all []netip.Addr) (best netip.Addr, ok bool) {
	for _, a := range all {
		a = a.Unmap()
		if !a.IsGlobalUnicast() || a.IsPrivate() || sharedNet.Contains(a) {
			continue
		}
		if !ok || a.Is4() && !best.Is4() {
			best, ok = a, true
		}
	}
	return best, ok
}

// sharedNet is the addresses providers share among customers, and some clouds
// keep services of their own at (RFC 6598).
var sharedNet = netip.MustParsePrefix("100.64.0.0/10")

// unmapped is an address as a socket of either family gives it, in one form: an
// IPv4 address is an IPv4 address, not one mapped into IPv6.
func unmapped(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// lookLong takes a datagram that begins with a long header: part of a
// handshake flight, or something from a stranger. What strangers' flights cost
// to look at is of the budget for that (trialGate). Past it only those are looked
// at that come from where a client was, and under that client's key alone.
func (s *Server) lookLong(ctx context.Context, pkt []byte, addr *net.UDPAddr) {
	from := unmapped(addr.AddrPort())
	start := time.Now()
	only := -1
	if !s.keys.gate.open(start) {
		was, _, known := s.hinted(addr.AddrPort())
		if !known || was.as != looking {
			s.lookStray(pkt, addr)
			return
		}
		only = was.key.at
	}
	o := s.look.acc.Offer(from, pkt, only)
	switch o.Verdict {
	case mimic.FlightRefused:
		s.keys.noteRefused(s.cfg, s.keys.list()[o.Key], addr) // a tripwire: logged, not answered
	case mimic.FlightAnswered:
		w := worn{key: s.keys.list()[o.Key], as: looking}
		if o.Path != nil {
			// The handshake a further path of a session opens with. Nothing comes
			// of it here: the path is the session's when a packet of the session
			// authenticates from this address, as on any wire.
			s.hint(addr.AddrPort(), w)
			if ss := s.session(o.Path.SID, w); ss != nil && o.Path.Back {
				ss.cameBack(o.Path.Path, addr)
			}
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
		s.adopt(ctx, o.Session, w, o.Name, addr, func(*serverSession) error { return s.sendRaw(o.Out, addr) })
	case mimic.FlightRepeat:
		_ = s.sendRaw(o.Out, addr)
	case mimic.FlightNotOurs:
		s.keys.gate.spent(time.Since(start), time.Now())
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d flight(s) were not handshakes of this build, the latest from %v: %v", n, addr, o.Err)
		}
		s.look.toSite(from, o.Name, o.Held...)
	case mimic.FlightNotInitial:
		// Some other long-header packet. From an address already talking to the
		// site it is part of that; from anyone else, the first datagram of a
		// connection is at least 1200 bytes, and less is nobody's; nor is an
		// obfuscated datagram of a session that is gone, half of which begin
		// with this bit.
		if s.look.isProber(from) || len(pkt) >= 1200 && mimic.IsQUIC(pkt) {
			s.look.toSite(from, "", pkt)
		}
	}
}

// lookStray takes a datagram that is no long-header packet and no data packet of
// a session here: if its sender is talking to the site, it goes there.
func (s *Server) lookStray(pkt []byte, addr *net.UDPAddr) {
	if from := unmapped(addr.AddrPort()); s.look.isProber(from) {
		s.look.toSite(from, "", pkt)
	}
}

func (lk *serverLook) isProber(from netip.AddrPort) bool {
	return lk.siteOf(from) != nil
}

// siteOf is the site from is talking to.
func (lk *serverLook) siteOf(from netip.AddrPort) *siteRelay {
	lk.mu.Lock()
	defer lk.mu.Unlock()
	for _, r := range lk.sites {
		if r.ProbeRelay != nil && r.Has(from) {
			return r
		}
	}
	return nil
}

// toSite carries what a stranger sent to the site it is talking to, or else to
// the one for who asks for name (siteFor).
func (lk *serverLook) toSite(from netip.AddrPort, name string, ds ...[]byte) {
	r := lk.siteOf(from)
	if r == nil {
		r = lk.siteFor(name, from.Addr())
	}
	if r == nil {
		return
	}
	for _, d := range ds {
		if r.Forward(from, d) != nil {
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

// watchSite asks the look's site, now and from time to time, what it answers a browser, has the
// server's own answers follow that, and says so; and warns about a site the server cannot stand
// for.
func (s *Server) watchSite(ctx context.Context, name, site, addr string) {
	host, _, err := net.SplitHostPort(site)
	if err != nil || net.ParseIP(host) != nil {
		s.cfg.logf("server: the look's site %q is not given by name, so what it answers cannot be asked; the server's answers keep a shape of their own", site)
		return
	}
	asks := []func(ctx context.Context, name, addr, host string) string{s.followQUIC}
	if len(s.fakes) > 0 {
		asks = append(asks, s.followTLS)
	}
	for last := make([]string, len(asks)); ; {
		for i, ask := range asks {
			now := ask(ctx, name, addr, host)
			if ctx.Err() != nil {
				return
			}
			if now != last[i] {
				s.cfg.logf("server: the look's site %s %s", site, now)
				last[i] = now
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(lookSiteRecheck):
		}
	}
}

// followQUIC has the server's answers over UDP take the shape of the site's first QUIC flight, and
// returns what is to be said of that.
func (s *Server) followQUIC(ctx context.Context, name, addr, host string) string {
	var sites []mimic.SiteQUIC
	var st mimic.SiteQUIC
	var err error
	for i := 0; i < lookSiteAsks && ctx.Err() == nil; i++ {
		if st, err = s.askSiteQUIC(ctx, addr, host); err != nil || !st.Hybrid || st.Retry || st.ConnID < 8 {
			break
		}
		sites = append(sites, st)
	}
	switch {
	case err != nil:
		return fmt.Sprintf("did not answer a QUIC handshake (%v): whoever probes this server over UDP finds no site there. Choose a site that serves HTTP/3", err)
	case st.Retry:
		return "asks a client to come again with a token before it answers, which this server never does. Choose another site"
	case !st.Hybrid && st.Group == 0:
		return "acknowledged a QUIC handshake and did not go on with it: it does not serve HTTP/3 for that name. Choose a site that does"
	case !st.Hybrid:
		return fmt.Sprintf("does not answer with the post-quantum key exchange this server always answers with (it chose group %#04x): its answer is a kilobyte shorter than this server's. Choose a site that does", st.Group)
	case st.ConnID < 8:
		return fmt.Sprintf("uses connection IDs of %d bytes; with fewer than 8 a stranger's address cannot be told for real, and a download through this server stops after its first kilobytes. Choose another site", st.ConnID)
	case !s.keys.look.SetQUICFlights(name, sites):
		return "answers QUIC, in a first flight this server cannot follow; its answers keep a shape of their own"
	default:
		first := sites[0].FirstFlight()
		sizes := make([]int, 0, len(first))
		for _, d := range first {
			sizes = append(sizes, d.Size)
		}
		say := fmt.Sprintf("answers a QUIC handshake with datagrams of %v bytes; this server's answers follow that", sizes)
		if st.ConnID != 8 {
			say += fmt.Sprintf(", all but the connection IDs: the site's have %d bytes and this server's 8, for anyone on the way to see. A site whose have 8 too is closer", st.ConnID)
		}
		return say
	}
}

// followTLS is followQUIC of the answers under TCP headers, and of what the site answers over TCP.
func (s *Server) followTLS(ctx context.Context, name, addr, host string) string {
	var shapes []mimic.TLSFlight
	var st mimic.SiteTLS
	var err error
	for i := 0; i < lookSiteAsks && ctx.Err() == nil; i++ {
		if st, err = s.askSiteTLS(ctx, addr, host); err != nil || !st.Hybrid {
			break
		}
		shapes = append(shapes, mimic.TLSFlight{Suite: st.Suite, Records: st.Flight})
	}
	switch {
	case err != nil:
		return fmt.Sprintf("did not answer a TLS handshake (%v): choose a site that is there over TCP too", err)
	case !st.Hybrid:
		return fmt.Sprintf("does not answer over TCP with the post-quantum key exchange this server always answers with (it chose group %#04x): its answer is a kilobyte shorter than this server's. Choose a site that does", st.Group)
	}
	s.keys.look.SetTLSFlights(name, shapes)
	return fmt.Sprintf("answers a TLS handshake with records of about %v bytes; this server's answers under TCP headers follow that", st.Flight)
}

func (s *Server) askSiteTLS(ctx context.Context, addr, host string) (mimic.SiteTLS, error) {
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		return mimic.SiteTLS{}, err
	}
	conn, err := (&net.Dialer{Timeout: lookSiteDial}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return mimic.SiteTLS{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	return mimic.ProbeSiteTLS(conn, tmpl, host, lookSiteWait)
}

func (s *Server) askSiteQUIC(ctx context.Context, addr, host string) (mimic.SiteQUIC, error) {
	tmpl, err := mimic.ChromeQUIC()
	if err != nil {
		return mimic.SiteQUIC{}, err
	}
	conn, err := (&net.Dialer{Timeout: lookSiteDial}).DialContext(ctx, "udp", addr)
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
// session, upgraded, and how long it took from the first sending. path and
// within are lookHandshake's. A further path's flow is one of who comes again: the
// first has been answered, or is about to be.
func handshakeSegments(wc wireConn, cfg Config, path *crypto.PathJoin, within time.Duration) (*crypto.Session, time.Duration, error) {
	if cfg.LookName == "" {
		return nil, 0, errors.New("relay: the look needs a server name to ask for (LookName)")
	}
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		return nil, 0, err
	}
	hs, hello, err := mimic.StartTLSSegments(tmpl, mimic.Opening{PSK: cfg.PSK, ServerName: cfg.LookName, Caps: cfg.announced(crypto.Capabilities), Path: path, Returns: cfg.returns || path != nil, OneKey: cfg.oneKey})
	if err != nil {
		return nil, 0, err
	}
	sess, took, err := untilAnswered(wc, within, hello, func() ([][]byte, error) { return hs.Hello(), nil }, hs.Receive)
	if err != nil {
		return nil, 0, err
	}
	if fin, err := hs.Finished(); err == nil { // what a client sends on having the answer; the server needs none of it
		if tcp, ok := wc.(streamWire); ok {
			tcp.Arrived() // all of the answer, and not the first segment alone
		}
		_, _ = wc.Write(fin)
	}
	return sess, took, nil
}

// lookSegment takes a segment that is no data packet of a session here: part
// of a hello, perhaps, or something from a stranger.
func (s *Server) lookSegment(ctx context.Context, pkt []byte, addr *net.UDPAddr, f *faketcpServerConn) {
	o := s.segLook.Offer(f.came(), pkt)
	switch o.Verdict {
	case mimic.SegNotOurs:
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d connection(s) under TCP headers were not clients' of this build, the latest from %v", n, addr)
		}
		f.strange()
	case mimic.SegFalse:
		if f.tap != nil {
			f.tap.End(f.from, o.Out[0])
		}
	case mimic.SegRefused:
		s.keys.noteRefused(s.cfg, s.keys.list()[o.Key], addr) // a tripwire: logged, and a stranger's
		f.strange()
	case mimic.SegAnswered:
		w := worn{key: s.keys.list()[o.Key], as: looking}
		if o.Path != nil { // a further path of a session opens: as in lookLong
			s.hint(addr.AddrPort(), w)
			_ = f.say(o.Out, addr)
			return
		}
		if o.Session == nil {
			// It authenticated and cannot be served: the answer says why.
			if n, due := s.keys.failed.count(time.Now()); due {
				s.cfg.logf("%d handshake(s) did not complete, the latest from %v: %v", n, addr, o.Err)
			}
			_ = f.say(o.Out, addr)
			return
		}
		s.adopt(ctx, o.Session, w, o.Name, addr, func(*serverSession) error { return f.say(o.Out, addr) })
	case mimic.SegRepeat:
		_ = f.again(o.Out, addr)
	}
}
