// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

// Transport is the control surface a VPN client exposes to the control plane.
// Both the UDP *Client and the *StreamClient satisfy it, so yamabiko can drive
// either: pick UDP first and fall back to the stream transport when UDP is dead.
type Transport interface {
	Start(ctx context.Context) error
	Stats() Stats
	Hops() []link.HopStatus
	ActiveServer() int
	ServerCount() int
	SwitchTo(i int) error
}

var (
	_ Transport = (*Client)(nil)
	_ Transport = (*StreamClient)(nil)
)

// The stream transport carries tsubasa sessions over a reliable, ordered byte
// stream (TCP, usually wrapped in TLS on :443) — the fallback for a path that
// does not carry UDP, or carries it badly. The same sealed frames ride
// the stream, length-delimited (streamconn). FEC, congestion control
// and drop-window padding are all OFF here: the stream is already reliable and
// ordered, and TLS leaves no fixed bytes of ours on the wire. Each
// connection is exactly one session, so there is no per-address demux.
//
// Trade-off: this is TCP-over-TCP for inner TCP flows, so it can suffer the
// classic meltdown on a lossy path — but a working-if-imperfect tunnel beats no
// tunnel when UDP is dead. It is a fallback, not the primary path.

const (
	streamHandshakeTimeout = 10 * time.Second
	streamReconnectMin     = 200 * time.Millisecond
	streamReconnectMax     = 5 * time.Second

	// streamBeat is how long a client that has sent nothing over its stream
	// waits, drawn about it, before it asks whether the stream is there --
	// which keeps the path besides -- and the longest a question over a
	// stream is waited on (link.SetLossless). TCP alone takes minutes to give
	// up on a path that has started swallowing packets: writes still succeed
	// into the socket buffer and reads just wait.
	streamBeat = 5 * time.Second
)

// streamPulse is one stream session's voice, and its judgement of the other
// end. It sends what is owed and has found nothing to ride -- the reports
// the other end wants, the answer to what it asked or told -- and what the
// link asks (link.PathProbes): after a report owed is late, and again while
// unanswered. A client that has sent nothing for a drawn beat asks whether
// the stream is there. A server answers its client's question with one of
// its own -- what it learns how late answers come by, sending little of its
// own -- and asks once its client has said nothing for longer than a beat,
// and when the hub doubts it. When what was asked goes unanswered
// (link.Silent) the session ends.
type streamPulse struct {
	l      *link.Link
	client bool
	lastRX atomic.Int64  // unix nanoseconds of the latest authenticated message
	say    chan struct{} // something to send now
	asked  atomic.Bool   // the client asked whether the stream is there
	doubts atomic.Bool   // the hub asks whether it is there (doubt)
	wg     sync.WaitGroup
}

// startStreamPulse runs the pulse until done closes; kill ends the session
// (it must unblock a writer stuck on the dead stream). beat == 0 selects
// streamBeat; client: this end keeps the path.
func startStreamPulse(beat time.Duration, client bool, done <-chan struct{}, l *link.Link, sc *streamconn.Conn, kill func()) *streamPulse {
	if beat <= 0 {
		beat = streamBeat
	}
	p := &streamPulse{l: l, client: client, say: make(chan struct{}, 1)}
	began := time.Now()
	p.lastRX.Store(began.UnixNano())
	out := make(chan [][]byte, 16)
	p.wg.Add(2)
	go func() { // may block in a write to a dead stream; kill closes it
		defer p.wg.Done()
		for {
			select {
			case <-done:
				return
			case ws := <-out:
				for _, w := range ws {
					if sc.WriteMsg(w) != nil {
						return
					}
				}
			}
		}
	}()
	go func() { // never blocks, so a stuck writer cannot hide the silence
		defer p.wg.Done()
		keep := jittered(beat) // a drawn beat, not a fixed one
		promise := time.Duration(float64(beat) * (1 + jitterSpread))
		t := time.NewTimer(pathTick)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-p.say:
			case <-t.C:
			}
			now := time.Now()
			sent := l.SentAt()
			if sent.IsZero() {
				sent = began
			}
			ws := append(l.Tell(), l.PathProbes()...)
			if !l.Asking() {
				heard := now.Sub(p.heardAt())
				switch {
				case client && now.Sub(sent) >= keep:
					keep = jittered(beat)
					ws = append(ws, l.Ask()...)
				case p.asked.Swap(false):
					ws = append(ws, l.Ask()...)
				case !client && heard >= promise+l.AnswerTime():
					ws = append(ws, l.Ask()...)
				case p.doubts.Swap(false) && heard >= l.AnswerTime():
					ws = append(ws, l.Ask()...)
				}
			}
			if len(ws) > 0 {
				select {
				case out <- ws:
				default: // the writer is stuck: what it was to ask goes unanswered all the same
				}
			}
			if l.Silent() {
				kill()
				return
			}
			next := pathAckInterval
			switch {
			case l.Asking() || l.Due():
				next = pathTick
			case client:
				next = min(next, max(keep-now.Sub(sent), pathTick))
			}
			t.Reset(next)
		}
	}()
	return p
}

// heardAt is when the peer was last heard from.
func (p *streamPulse) heardAt() time.Time { return time.Unix(0, p.lastRX.Load()) }

// gone and doubt make the session a holder of its inner addresses
// (tunHub.reclaim).
func (p *streamPulse) gone() bool { return p.l.Silent() }

func (p *streamPulse) doubt() {
	p.doubts.Store(true)
	p.tell()
}

// heard notes a message that decoded, and has what it asks for answered. Not
// by the caller, which reads the stream: two ends that each wait on a write
// before they read again wait for ever once both streams are full.
func (p *streamPulse) heard(evs []link.Event) {
	p.lastRX.Store(time.Now().UnixNano())
	for _, ev := range evs {
		switch ev.Type {
		case link.EventKeepalive:
			if !p.client {
				p.asked.Store(true)
			}
		case link.EventAnswer:
			p.tell()
		}
	}
}

// tell has the pulse look at once at what the session has to say.
func (p *streamPulse) tell() {
	select {
	case p.say <- struct{}{}:
	default:
	}
}

// wait returns once the pulse's goroutines have stopped; call it after done has
// closed and the stream is closed.
func (p *streamPulse) wait() { p.wg.Wait() }

// StreamServer terminates stream-carried tsubasa sessions.
type StreamServer struct {
	ln          net.Listener
	keys        *keyring               // the shared key and the peers'
	splices     chan struct{}          // under the look: one token per stranger's connection being carried to the site
	siteAddr    atomic.Pointer[string] // the look's site as an address, once its name has been looked up
	newUpstream func(context.Context, uint32) (upConn, error)
	cfg         Config
	hub         *tunHub       // dual UDP+TCP mode: share one TUN demuxer with the UDP server
	beat        time.Duration // keepalive interval override (see startStreamPulse); tests set it

	connMu sync.Mutex
	conns  map[*countConn]*serverKey // the sessions open, by the key each was made under (users.go)
}

// NewStreamServer is a proxy-mode stream server: each session's payloads are
// forwarded to the upstream UDP service.
func NewStreamServer(ln net.Listener, upstream *net.UDPAddr, cfg Config) *StreamServer {
	s := &StreamServer{ln: ln, keys: newKeyring(cfg), cfg: cfg, splices: make(chan struct{}, lookSpliceMax)}
	if cfg.Users != nil {
		cfg.Users.add(s)
	}
	s.newUpstream = func(context.Context, uint32) (upConn, error) {
		c, err := net.DialUDP("udp", nil, upstream)
		if err != nil {
			return nil, err
		}
		setUDPBuffers(c) // replies queue here while the session falls behind, as in NewServer
		return &udpUpstream{c: c}, nil
	}
	return s
}

// Run accepts connections until ctx is cancelled (which closes the listener).
func (s *StreamServer) Run(ctx context.Context) error {
	if s.ln == nil {
		return errors.New("relay: stream listener is required")
	}
	if err := s.cfg.Validate(); err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	var handlers sync.WaitGroup
	defer func() {
		cancel()
		handlers.Wait()
	}()
	stopCancel := context.AfterFunc(runCtx, func() { _ = s.ln.Close() })
	defer stopCancel()
	if s.cfg.lookTLS() && s.cfg.LookTarget != "" {
		handlers.Add(1)
		go func() {
			defer handlers.Done()
			s.watchSite(runCtx)
		}()
	}
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if runCtx.Err() != nil {
				return nil
			}
			return err
		}
		handlers.Add(1)
		go func(conn net.Conn) {
			defer handlers.Done()
			s.serve(runCtx, conn)
		}(conn)
	}
}

func (s *StreamServer) serve(ctx context.Context, raw net.Conn) {
	cc := &countConn{Conn: raw}
	var conn net.Conn = cc
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	if err := conn.SetDeadline(time.Now().Add(streamHandshakeTimeout)); err != nil {
		return
	}
	var (
		sc   *streamconn.Conn
		sess *crypto.Session
		key  *serverKey
	)
	buf := make([]byte, maxDatagram)
	if s.cfg.lookTLS() {
		// Under the look a session opens as a TLS handshake, and a connection
		// that opens any other way is a stranger's, carried to the real site.
		tc, se, k, ok := s.acceptLook(conn)
		if !ok {
			return
		}
		sc, sess, key = streamconn.New(tc, maxDatagram), se, k
	}
	if sc == nil {
		sc = streamconn.New(conn, maxDatagram)
		// Handshake. On any failure we just close — a prober gets nothing back,
		// exactly like the UDP path.
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return
		}
		resp, se, k, err := s.keys.accept(s.cfg, buf[:n], -1, conn.RemoteAddr())
		if err != nil {
			if n, due := s.keys.failed.count(time.Now()); due {
				s.cfg.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)
			}
			if resp != nil { // an answer that says why, for a peer that authenticated
				_ = sc.WriteMsg(resp)
			}
			return
		}
		if err := sc.WriteMsg(resp); err != nil {
			return
		}
		sess, key = se, k
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	defer s.heldBy(cc, key)()

	l, err := newStreamLink(sess, s.beat)
	if err != nil {
		return
	}
	if s.hub != nil {
		s.serveHub(sc, l, key) // dual mode: replies come via the shared device demuxer
		return
	}
	up, err := s.newUpstream(ctx, l.ID())
	if err != nil {
		return
	}
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	replyDone := make(chan struct{})
	pulse := startStreamPulse(s.beat, false, sessionCtx.Done(), l, sc, func() {
		s.letGo(l)
		_ = conn.Close()
	})
	defer func() {
		sessionCancel()
		_ = conn.Close()
		_ = up.Close()
		<-replyDone
		pulse.wait()
	}()

	// upstream -> stream (reply path)
	go func() {
		defer close(replyDone)
		for {
			if sessionCtx.Err() != nil {
				return
			}
			app, err := up.ReadApp()
			if err != nil {
				if err == errUpTimeout {
					continue
				}
				_ = conn.Close()
				return
			}
			wire, err := l.Encode(app)
			if err != nil {
				continue
			}
			for _, w := range wire {
				if err := sc.WriteMsg(w); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	// stream -> upstream (forward path)
	for {
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		pulse.heard(evs)
		for _, ev := range evs {
			if ev.Type == link.EventReply { // the post-quantum exchange
				for _, w := range ev.Reply {
					_ = sc.WriteMsg(w)
				}
			}
			if ev.Type == link.EventData {
				if err := up.WriteApp(ev.Data); err != nil {
					return
				}
			}
		}
	}
}

// letGo says why the session over a stream is ended: its client did not
// answer what it was asked.
func (s *StreamServer) letGo(l *link.Link) {
	late, answers := l.Lateness()
	s.cfg.logf("stream session %d silent: %d question(s) unanswered, of a stream %d of whose %d answers came late; letting it go", l.ID(), l.Paths()[0].Asked, late, answers)
}

// serveHub runs a stream session in dual UDP+TCP mode: decoded client packets
// are written to the shared TUN, and the session registers its inner IP so the
// hub's single device reader can route replies back over this stream.
func (s *StreamServer) serveHub(sc *streamconn.Conn, l *link.Link, key *serverKey) {
	// Match the middle relay's bounded datagram queue: a slow stream must not
	// block the single TUN reader shared by every UDP and stream client.
	replies := make(chan []byte, 256)
	done, writerDone := make(chan struct{}), make(chan struct{})
	pulse := startStreamPulse(s.beat, false, done, l, sc, func() {
		s.letGo(l)
		_ = sc.Close()
	})
	defer func() {
		close(done)
		_ = sc.Close()
		<-writerDone
		pulse.wait()
	}()
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-done:
				return
			case reply := <-replies:
				wires, err := l.Encode(reply)
				if err != nil {
					continue
				}
				if err := sc.SetWriteDeadline(time.Now().Add(s.cfg.idle())); err != nil {
					_ = sc.Close()
					return
				}
				for _, w := range wires {
					if err := sc.WriteMsg(w); err != nil {
						_ = sc.Close()
						return
					}
				}
			}
		}
	}()
	deliver := func(reply []byte) {
		select {
		case <-done:
		case replies <- reply:
		default: // shed excess inner datagrams, as on the UDP/middle path
		}
	}
	// Every inner source address this client sends from gets its own hub route
	// (see registerHub): a TUN emits IPv6 link-local traffic before any IPv4, so
	// routing only the first address seen would blackhole the client's replies.
	// This loop is the sole writer, so a plain slice needs no lock.
	var innerAddrs, saidAddrs []netip.Addr
	var reclaimed time.Time // when innerAddrs were last looked for elsewhere
	defer func() {
		for _, ip := range innerAddrs {
			s.hub.unregister(ip, pulse)
		}
	}()
	buf := make([]byte, maxDatagram)
	for {
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		pulse.heard(evs)
		for _, ev := range evs {
			if ev.Type == link.EventReply { // the post-quantum exchange
				for _, w := range ev.Reply {
					_ = sc.WriteMsg(w)
				}
			}
			if ev.Type == link.EventAddrs { // as a session over UDP does (Server.holds)
				word := s.keys.taken(s.cfg, key, ev.Addrs)
				var gone []netip.Addr
				saidAddrs, innerAddrs, gone = retake(saidAddrs, innerAddrs, word, ev.Six)
				for _, ip := range gone {
					s.hub.unregister(ip, pulse)
				}
				for _, ip := range word {
					if hasAddr(innerAddrs, ip) {
						s.hub.register(ip, pulse, deliver)
					}
				}
			}
			if now := time.Now(); ev.Type == link.EventKeepalive || ev.Type == link.EventData && now.Sub(reclaimed) >= reclaimEvery {
				reclaimed = now
				for _, ip := range innerAddrs { // as a session over UDP does (Server.reclaim)
					s.hub.reclaim(ip, pulse, deliver)
				}
			}
			if ev.Type != link.EventData {
				continue
			}
			if !s.keys.admit(s.cfg, key, ev.Data) {
				continue // from an inner address this client does not hold
			}
			if src, _, ok := innerIPs(ev.Data); ok &&
				!hasAddr(innerAddrs, src) && len(innerAddrs) < maxInnerAddrs {
				innerAddrs = append(innerAddrs, src)
				s.hub.register(src, pulse, deliver)
			}
			_ = s.hub.fromClient(pulse, ev.Data, s.cfg.ClientToClient, s.cfg.logf)
		}
	}
}

// newStreamServerHub builds a stream server bound to an existing hub (shared
// with a UDP multi-client server in a dual UDP+TCP setup).
func newStreamServerHub(ln net.Listener, hub *tunHub, cfg Config) *StreamServer {
	s := &StreamServer{ln: ln, keys: newKeyring(cfg), cfg: cfg, hub: hub, splices: make(chan struct{}, lookSpliceMax)}
	if cfg.Users != nil {
		cfg.Users.add(s)
	}
	return s
}

// RunDualTunServer serves VPN clients over BOTH a UDP socket and a TCP stream
// listener at once, sharing one TUN device through a single demultiplexing hub —
// so a client can use UDP normally and fall back to TCP (e.g. :443/TLS) to the
// *same* server when UDP is blocked. Each client must use a distinct inner
// address. udp is a socket or the sockets of a range of ports (ListenPorts).
// It returns when ctx is cancelled.
func RunDualTunServer(ctx context.Context, udp packetWire, tcpLn net.Listener, dev tunDevice, cfg Config) error {
	hub := newTunHub(dev)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	udpSrv := newMultiTunServerHub(udp, hub, cfg)
	strSrv := newStreamServerHub(tcpLn, hub, cfg)
	alsoCarried(runCtx, hub, cfg)
	errs := make(chan namedRunError, 3)
	go func() { errs <- namedRunError{"TUN hub", hub.run(runCtx)} }()
	go func() { errs <- namedRunError{"UDP", udpSrv.Run(runCtx)} }()
	go func() { errs <- namedRunError{"stream", strSrv.Run(runCtx)} }()
	var first namedRunError
	received := 0
	select {
	case <-ctx.Done():
	case first = <-errs:
		received = 1
	}
	cancel()
	for received < 3 {
		<-errs
		received++
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if first.err == nil {
		return fmt.Errorf("%s stopped unexpectedly", first.name)
	}
	return fmt.Errorf("%s: %w", first.name, first.err)
}

// StreamClient carries one application (a TUN device or a local socket) over a
// stream-transport session. A dropped stream is re-dialled with bounded
// exponential backoff; each connection gets a fresh authenticated session.
type StreamClient struct {
	app     PacketIO
	dial    func(context.Context) (net.Conn, error)
	cfg     Config
	started atomic.Bool
	beat    time.Duration // keepalive interval override (see startStreamPulse); tests set it

	mu            sync.Mutex
	late, answers uint64 // what its sessions counted of their answers (newLink)

	traffic // the application's bytes in and out
}

type streamClientSession struct {
	conn net.Conn
	sc   *streamconn.Conn
	link *link.Link
}

// NewStreamClient builds a stream client. dial opens the (TCP, optionally TLS)
// connection; build it with StreamDialer.
func NewStreamClient(app PacketIO, dial func(context.Context) (net.Conn, error), cfg Config) *StreamClient {
	return &StreamClient{app: app, dial: dial, cfg: cfg}
}

// Start dials, completes the handshake, and runs the two relay loops. It returns
// once the session is established (or with the dial/handshake error).
func (c *StreamClient) Start(ctx context.Context) error {
	if c.app == nil {
		return errors.New("relay: stream client application endpoint is required")
	}
	if c.dial == nil {
		return errors.New("relay: stream client dialer is required")
	}
	if len(c.cfg.PSK) != crypto.PSKSize { // only a server may run on its peers' keys alone
		return fmt.Errorf("relay: stream client PSK must be %d bytes, got %d", crypto.PSKSize, len(c.cfg.PSK))
	}
	if err := c.cfg.Validate(); err != nil {
		return err
	}
	if !c.started.CompareAndSwap(false, true) {
		return errors.New("relay: stream client already started")
	}
	s, err := c.connect(ctx)
	if err != nil {
		c.started.Store(false)
		return err
	}
	if c.cfg.OnSession != nil {
		c.cfg.OnSession(s.conn.RemoteAddr().String(), false)
	}
	go c.supervise(ctx, s)
	return nil
}

func (c *StreamClient) connect(ctx context.Context) (*streamClientSession, error) {
	ctx, cancel := context.WithTimeout(ctx, streamHandshakeTimeout)
	defer cancel()
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	sc := streamconn.New(conn, maxDatagram)
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	if c.cfg.lookTLS() {
		// The look's handshake makes the session, post-quantum keys and all, in
		// its one round trip; the stream then runs inside its records.
		tmpl, err := mimic.ChromeTLS()
		if err != nil {
			conn.Close()
			return nil, err
		}
		if c.cfg.LookName == "" {
			conn.Close()
			return nil, errors.New("relay: the look needs the server name to ask for (LookName)")
		}
		tc, sess, err := mimic.TLSClientHandshake(conn, tmpl, c.cfg.PSK, c.cfg.LookName)
		if err != nil {
			conn.Close()
			return nil, err
		}
		l, err := c.newLink(sess)
		if err != nil {
			conn.Close()
			return nil, err
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			conn.Close()
			return nil, err
		}
		return &streamClientSession{conn: conn, sc: streamconn.New(tc, maxDatagram), link: l}, nil
	}

	init, err := c.cfg.newInitiator()
	if err != nil {
		conn.Close()
		return nil, err
	}
	hello, err := init.Hello()
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := sc.WriteMsg(hello); err != nil {
		conn.Close()
		return nil, err
	}
	buf := make([]byte, maxDatagram)
	n, err := sc.ReadMsg(buf)
	if err != nil {
		conn.Close()
		return nil, err
	}
	sess, err := init.Finish(buf[:n])
	if err != nil {
		conn.Close()
		return nil, err
	}
	l, err := c.newLink(sess)
	if err != nil {
		conn.Close()
		return nil, err
	}
	// The stream loses nothing, so the exchange is its two flights and needs no
	// timer; the handshake's deadline still bounds it.
	if err := upgradeLink(pqIO{read: sc.ReadMsg, write: sc.WriteMsg}, l, 0); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}

	return &streamClientSession{conn: conn, sc: sc, link: l}, nil
}

func newStreamLink(sess *crypto.Session, beat time.Duration) (*link.Link, error) {
	// TCP handles segmentation/retransmission itself. Keep the authenticated
	// frame format but remove UDP drop-window padding and the UDP-sized MTU,
	// allowing one stream message up to the framing protocol's safe maximum.
	l, err := link.New(sess, sizing.Window{}, sizing.MaxUDPPayload, sizing.Auto)
	if err == nil {
		if beat <= 0 {
			beat = streamBeat
		}
		l.SetLossless(beat) // and so the post-quantum exchange sends nothing twice
		// Each end hears of what it sends, and so knows when an answer is
		// owed it (streamPulse).
		l.WantReports(link.ReportEvery)
	}
	return l, err
}

// newLink is a stream link for a session of the client's, which starts from
// the late answers its sessions before counted (link.SeedLateness).
func (c *StreamClient) newLink(sess *crypto.Session) (*link.Link, error) {
	l, err := newStreamLink(sess, c.beat)
	if err == nil {
		c.mu.Lock()
		l.SeedLateness(c.late, c.answers)
		c.mu.Unlock()
	}
	return l, err
}

func (c *StreamClient) supervise(ctx context.Context, s *streamClientSession) {
	for {
		began := time.Now()
		c.runSession(ctx, s)
		if ctx.Err() != nil {
			return
		}
		// A session that carried the tunnel and then ended is made again at
		// once: the wait before it was a fifth of a second in which nothing
		// crossed. One that ended as soon as it was made waits first, as a
		// failed attempt does, or a server that takes connections and drops
		// them would be dialled without pause.
		wait, backoff := time.Duration(0), streamReconnectMin
		if time.Since(began) < streamReconnectMin {
			wait = streamReconnectMin
		}
		for {
			if wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			next, err := c.connect(ctx)
			if err == nil {
				c.cfg.logf("stream reconnected")
				s = next
				break
			}
			c.cfg.logf("stream reconnect: %v", err)
			wait, backoff = backoff, min(2*backoff, streamReconnectMax)
		}
	}
}

func (c *StreamClient) runSession(ctx context.Context, s *streamClientSession) {
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 2)
	pulse := startStreamPulse(c.beat, true, sessionCtx.Done(), s.link, s.sc, func() {
		late, answers := s.link.Lateness()
		c.cfg.logf("stream silent: %d question(s) unanswered, of a stream %d of whose %d answers came late; dropping it", s.link.Paths()[0].Asked, late, answers)
		_ = s.conn.Close()
	})
	defer pulse.wait() // after the cancel and the close below
	defer func() {
		late, answers := s.link.Lateness()
		c.mu.Lock()
		c.late, c.answers = late, answers
		c.mu.Unlock()
	}()
	if len(c.cfg.Inner) > 0 && s.link.SayAddrs(c.cfg.Inner) {
		pulse.tell() // the addresses it holds, as the session begins: it is reached at them before it sends from them
	}
	go func() { done <- c.appToStream(sessionCtx, s.link, s.sc) }()
	go func() { done <- c.streamToApp(s.link, s.sc, pulse) }()
	remaining := 2
	select {
	case <-ctx.Done():
	case err := <-done:
		remaining--
		if err != nil && ctx.Err() == nil {
			c.cfg.logf("stream session ended: %v", err)
		}
	}
	cancel()
	_ = s.conn.Close()
	// Do not start another session until both loops have stopped; otherwise two
	// goroutines could concurrently consume packets from the application side.
	// The one that reads it is told to look up now (ReadWaker): left to its
	// wait it took up to a second to see the session gone, and nothing crossed
	// until it had.
	if w, ok := c.app.(ReadWaker); ok {
		w.WakeRead()
	}
	for remaining > 0 {
		<-done
		remaining--
	}
}

func (c *StreamClient) appToStream(ctx context.Context, l *link.Link, sc *streamconn.Conn) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		app, err := c.app.ReadPacket()
		if err != nil {
			if errors.Is(err, errUpTimeout) {
				continue // nothing to send yet (ErrNoPacket)
			}
			return err
		}
		c.up.Add(uint64(len(app)))
		wire, err := l.Encode(app)
		if err != nil {
			continue
		}
		for _, w := range wire {
			if err := sc.WriteMsg(w); err != nil {
				return err
			}
		}
	}
}

func (c *StreamClient) streamToApp(l *link.Link, sc *streamconn.Conn, pulse *streamPulse) error {
	buf := make([]byte, maxDatagram)
	for {
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return err
		}
		evs, err := l.Decode(buf[:n])
		if err != nil {
			continue
		}
		pulse.heard(evs)
		for _, ev := range evs {
			if ev.Type == link.EventData {
				c.down.Add(uint64(len(ev.Data)))
				if err := c.app.WritePacket(ev.Data); err != nil {
					return err
				}
			}
		}
	}
}

// --- Transport control surface (single fixed exit; no measurement/switching) ---

// Stats reports basic counters; the stream path runs without CC/FEC, so most
// fields stay zero (it is a fallback, not the measured primary path).
func (c *StreamClient) Stats() Stats {
	return Stats{BytesUp: c.up.Load(), BytesDown: c.down.Load()}
}
func (c *StreamClient) Hops() []link.HopStatus { return nil }
func (c *StreamClient) ActiveServer() int      { return 0 }
func (c *StreamClient) ServerCount() int       { return 1 }
func (c *StreamClient) SwitchTo(i int) error {
	if i == 0 {
		return nil
	}
	return errors.New("relay: stream transport has a single exit (no switching)")
}

// StreamDialer builds the dial func for a stream server at addr, optionally over
// TLS (pass nil for plain TCP). Use streamconn.ClientTLSConfig to build tlsConf.
func StreamDialer(addr string, tlsConf *tls.Config) func(context.Context) (net.Conn, error) {
	return StreamDialerControl(addr, tlsConf, nil)
}

// StreamDialerControl is StreamDialer with control run on each socket before
// it connects (see Config.Control).
func StreamDialerControl(addr string, tlsConf *tls.Config, control func(network, address string, c syscall.RawConn) error) func(context.Context) (net.Conn, error) {
	// Kernel keepalives, half a minute and not the two and a half of the
	// defaults: they notice a dead stream before the session on it is made,
	// when the session's own questions (streamPulse) are not yet asked.
	d := &net.Dialer{Control: control, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 3}}
	return func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, streamHandshakeTimeout)
		defer cancel()
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		if tlsConf == nil {
			return c, nil
		}
		tc := tls.Client(c, tlsConf)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			return nil, err
		}
		return tc, nil
	}
}

// How long a stranger's connection is given to reach the site, how long it may
// then be silent both ways, and how many are carried at once.
const (
	lookSpliceDial = 10 * time.Second
	lookSpliceIdle = 60 * time.Second
	lookSpliceMax  = 256
)

// acceptLook answers a connection that opens with a handshake of the look under
// one of the server's keys. ok is false for any other: it has then been carried
// to the real site until it ended, if the server has one, or left unanswered.
func (s *StreamServer) acceptLook(conn net.Conn) (tc *mimic.TLSConn, sess *crypto.Session, key *serverKey, ok bool) {
	tc, sess, k, seen, err := s.keys.look.AcceptTLS(conn, func(key int) bool { return s.keys.list()[key].refuse != "" }, streamJunk)
	switch {
	case err == nil:
		return tc, sess, s.keys.list()[k], true
	case errors.Is(err, mimic.ErrRefusedKey):
		s.keys.noteRefused(s.cfg, s.keys.list()[k], conn.RemoteAddr())
	case errors.Is(err, mimic.ErrNotOurs):
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d connection(s) did not open with a handshake of this build, the latest from %v: %v", n, conn.RemoteAddr(), err)
		}
	default: // it authenticated and could not be served, or the connection failed
		if n, due := s.keys.failed.count(time.Now()); due {
			s.cfg.logf("%d stream handshake(s) did not complete, the latest from %v: %v", n, conn.RemoteAddr(), err)
		}
		return nil, nil, nil, false
	}
	s.toSite(conn, seen)
	return nil, nil, nil, false
}

// toSite carries a stranger's connection to the look's site, with what was read
// of it first, and returns when it has ended.
func (s *StreamServer) toSite(conn net.Conn, seen []byte) {
	if s.cfg.LookTarget == "" {
		return
	}
	select {
	case s.splices <- struct{}{}:
		defer func() { <-s.splices }()
	default:
		return // as many as it carries at once: this one is closed
	}
	site, err := net.DialTimeout("tcp", s.siteAddress(), lookSpliceDial)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	mimic.SpliceTCP(conn, seen, site, lookSpliceIdle)
}

// streamJunk is n bytes of stream that its reader discards: messages in the
// stream's framing whose contents are random, which open as no packet. It is
// what fills the records of a server's answer that come after its reply. nil
// for an n no message fits.
func streamJunk(n int) []byte {
	if n < 2 {
		return nil
	}
	out := make([]byte, n)
	if _, err := rand.Read(out); err != nil {
		return nil
	}
	for at := 0; at < n; {
		m := min(n-at-2, 1200)
		if n-at-2-m == 1 { // one byte would be left over, and a message needs two for its length
			m--
		}
		out[at], out[at+1] = byte(m>>8), byte(m)
		at += 2 + m
	}
	return out
}

// How long the look's site is given to answer when it is asked what its answer
// looks like, and how often it is asked again (a site's certificate changes).
const (
	lookSiteWait    = 700 * time.Millisecond
	lookSiteRecheck = 6 * time.Hour
	lookSiteAsks    = 4
)

// watchSite asks the look's site, now and from time to time, what it answers a
// browser's hello, gives the server's own answers that shape, and says so; and
// warns about a site whose answer the server's cannot resemble.
func (s *StreamServer) watchSite(ctx context.Context) {
	host, _, err := net.SplitHostPort(s.cfg.LookTarget)
	if err != nil || net.ParseIP(host) != nil {
		s.cfg.logf("stream server: the look's site %q is not given by name, so what it answers cannot be asked; the server's answers keep a shape of their own", s.cfg.LookTarget)
		return
	}
	var last string
	for {
		// Asked a few times: a site's answers differ by a byte or two from one
		// connection to the next, and the server's should differ as much.
		var shapes []mimic.TLSFlight
		var st mimic.SiteTLS
		var err error
		for i := 0; i < lookSiteAsks && ctx.Err() == nil; i++ {
			if st, err = s.askSite(ctx, host); err != nil || !st.Hybrid {
				break
			}
			shapes = append(shapes, mimic.TLSFlight{Suite: st.Suite, Records: st.Flight})
		}
		var now string
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			now = fmt.Sprintf("stream server: the look's site %s did not answer a hello: %v. A stranger's connection will find nothing there", s.cfg.LookTarget, err)
		case !st.Hybrid:
			now = fmt.Sprintf("stream server: the look's site %s does not answer with the post-quantum key exchange this server always answers with (it chose group %#04x): its answer is a kilobyte shorter than this server's, which anyone comparing the two can see. Choose a site that does", s.cfg.LookTarget, st.Group)
		default:
			s.keys.look.SetTLSFlights(shapes)
			now = fmt.Sprintf("stream server: the look's site %s answers with cipher suite %#04x and records of about %v bytes; this server's answers take that shape", s.cfg.LookTarget, st.Suite, st.Flight)
		}
		if now != last { // say it once, and again only when it changes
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

func (s *StreamServer) askSite(ctx context.Context, host string) (mimic.SiteTLS, error) {
	tmpl, err := mimic.ChromeTLS()
	if err != nil {
		return mimic.SiteTLS{}, err
	}
	conn, err := (&net.Dialer{Timeout: lookSpliceDial}).DialContext(ctx, "tcp", s.siteAddress())
	if err != nil {
		return mimic.SiteTLS{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	return mimic.ProbeSiteTLS(conn, tmpl, host, lookSiteWait)
}

// siteAddress is the look's site as an address: its name looked up once, so that
// the host whose answers the server takes the shape of is the host strangers
// are carried to. A name may stand for several that answer differently. Until
// the lookup succeeds it is the name.
func (s *StreamServer) siteAddress() string {
	if a := s.siteAddr.Load(); a != nil {
		return *a
	}
	ta, err := net.ResolveTCPAddr("tcp", s.cfg.LookTarget)
	if err != nil {
		return s.cfg.LookTarget
	}
	addr := ta.String()
	s.siteAddr.CompareAndSwap(nil, &addr)
	return *s.siteAddr.Load()
}
