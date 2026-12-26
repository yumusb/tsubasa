// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

// Reliable streams over a session (crypto.CapStream). The client takes an
// application's TCP connection where it starts and opens a stream for it; the
// server opens the TCP connection to where it was going and splices the two.
// The long way between them is the stream layer's: loss there is repaired by
// retransmission and the rate set by its own congestion control, so it is not
// the application's TCP, end to end across a lossy path, that sets the speed.
//
// A client's streams belong to a stream connection named by a token the client
// draws, not to a session: a re-handshake to the same server keeps them, and
// the server answers on whichever session the client last used.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/ferry"
	"github.com/AFK-in-RL/tsubasa/internal/due"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
)

const (
	streamDialTimeout = 10 * time.Second
	streamIdle        = 2 * time.Minute  // a stream connection nothing has arrived on for this long is closed
	streamKeepalive   = 50 * time.Second // and its client pings it no less often while streams are open (streamBeat)

	resetDialFailed byte = 1
)

// ErrNoStreams says the session cannot carry streams: the server does not take
// them, or there is no session yet.
var ErrNoStreams = errors.New("relay: the server does not take streams")

// ---- server ----

type streamKey struct {
	key   *serverKey
	token uint32
}

// pastStreams is a stream connection that a session no longer has, and until when a packet of
// it is a late one. Where the client goes on with it after that, it has not heard that it ended.
type pastStreams struct {
	streamKey
	until time.Time
}

func (ss *serverSession) leaves(k streamKey) {
	ss.past.Store(&pastStreams{k, time.Now().Add(time.Second)})
}

// serverStreams is one client's stream connection on a server.
type serverStreams struct {
	conn *rstream.Conn
	cur  atomic.Pointer[serverSession] // the session the client last sent a stream packet on
	path streamPaths
	key  *serverKey
	from netip.Addr   // where the client was when it opened the connection
	told atomic.Int32 // the width what it was told of the path was found at, until it has gone by it; -1: told nothing

	// Used by the connection's goroutine alone, for SendBatch.
	batch *batchWriter
	wire  streamWire
	wires [][]byte
	addrs []*net.UDPAddr
}

// onStream hands a stream packet to its client's stream connection, starting
// one for a token not seen before.
func (s *Server) onStream(ctx context.Context, ss *serverSession, ev link.Event) {
	if !s.cfg.Streams {
		if up, ok := ss.upstream().(bareUpstream); ok {
			up.bareUp(ev.Token, ev.Data) // not a stream of this server's: payload it carries, sent bare
		}
		return
	}
	k := streamKey{ss.key, ev.Token}
	s.streamMu.Lock()
	st := s.streamConns[k]
	s.streamMu.Unlock()
	if st == nil {
		if ctx.Err() != nil || rstream.IsFarewell(ev.Data) {
			// The server is stopping: one started now would end at once, and
			// the client's next report would reach one that never sent what
			// it names.
			return
		}
		if past := ss.past.Load(); past != nil && past.streamKey == k && time.Now().Before(past.until) {
			return
		}
		st = s.newServerStreams(ctx, k, ss, ev.Token)
	}
	st.cur.Store(ss)
	st.conn.ReceiveOn(ev.Path, ev.Data)
}

// newServerStreams starts the stream connection for a token not seen before
// (or returns the one another packet just started).
func (s *Server) newServerStreams(ctx context.Context, k streamKey, ss *serverSession, token uint32) *serverStreams {
	var addr netip.Addr
	if peer, _ := ss.snapshot(); peer != nil {
		addr = peer.AddrPort().Addr().Unmap()
	}
	s.keepOpenPaths(ss.key, addr)
	resume, level := s.recallPath(ss.key, addr, time.Now())
	s.endStreams(ss, k)
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	st := s.streamConns[k]
	if st == nil {
		if s.streamConns == nil {
			s.streamConns = make(map[streamKey]*serverStreams)
		}
		st = &serverStreams{batch: newBatchWriter(s.conn), key: ss.key, from: addr}
		st.told.Store(int32(level))
		st.cur.Store(ss)
		var sendBatch func(uint8, [][]byte, []bool) error
		if st.batch != nil {
			sendBatch = func(path uint8, pkts [][]byte, filler []bool) error {
				return s.sendStreamBatch(st, path, token, pkts, filler)
			}
		}
		overhead, _ := ss.link.StreamOverhead()
		st.conn = rstream.New(rstream.Config{
			Client:       false,
			Send:         func(path uint8, p []byte, filler bool) error { return s.sendStream(st, path, token, p, filler) },
			SendBatch:    sendBatch,
			MaxPacket:    func() int { return st.cur.Load().link.MaxStreamPayloadAt(token, int(st.wire.limit.Load())) },
			Overhead:     overhead,
			Paths:        func(room []rstream.Path) ([]rstream.Path, int) { return st.path.of(st.cur.Load().link, room) },
			Reporting:    func(path uint8, again bool) { st.cur.Load().link.ReportNow(path, again) },
			Reads312:     func() bool { return st.cur.Load().link.Has(crypto.Cap312) },
			Reads310:     func() bool { return st.cur.Load().link.Has(crypto.Cap310) },
			Reserve:      s.streamReserve(st),
			IdleTimeout:  streamIdle,
			Heard:        func() time.Time { return st.cur.Load().heardAt() },
			TailRepair:   !s.cfg.NoTailRepair,
			StreamWindow: s.cfg.StreamWindow,
			ConnWindow:   s.cfg.ConnWindow,
			SendBuffer:   s.cfg.StreamSendBuffer,
			Resume:       resume,
			Learned:      ss.lastLearned(),
			Logf:         s.cfg.logf,
		})
		st.path.conn.Store(st.conn)
		s.streamConns[k] = st
		go s.acceptStreams(ctx, k, st)
		traceStream(s.cfg.logf, fmt.Sprintf("to %v", addr), st.conn)
	}
	return st
}

// endStreams ends the stream connection of a session whose client has begun another, k: it has one at
// a time.
func (s *Server) endStreams(ss *serverSession, k streamKey) {
	var over []*serverStreams
	s.streamMu.Lock()
	if s.streamConns[k] == nil { // else another packet has just started it
		for was, st := range s.streamConns {
			if st.cur.Load() == ss {
				over = append(over, st)
				ss.leaves(was)
			}
		}
	}
	s.streamMu.Unlock()
	for _, st := range over {
		st.conn.Drop()
		<-st.conn.Ended()
		ss.learn(st.conn)
	}
}

func (ss *serverSession) learn(c *rstream.Conn) {
	l := c.Learned()
	ss.learned.Store(&l)
}

func (ss *serverSession) lastLearned() (l rstream.Learned) {
	if p := ss.learned.Load(); p != nil {
		l = *p
	}
	return l
}

func (s *Server) sendStream(st *serverStreams, path uint8, token uint32, p []byte, filler bool) error {
	ss := st.cur.Load()
	if ss.resting() {
		return nil // nobody is there: a server that stops says so to those who are
	}
	w, err := ss.link.AppendStream(nil, path, token, p, filler, time.Now())
	if err != nil {
		return err
	}
	ss.sent.Add(1)
	peer, _ := ss.snapshot()
	w, peer = s.outbound(ss, w, peer)
	if bw, ok := s.conn.(bareWriter); ok {
		_, err = bw.writeBareToUDP(w, peer) // the wire is a chain's: its hops repair no stream packet
		return err
	}
	_, err = s.conn.WriteToUDP(w, peer)
	return err
}

// batchRoom is where a batch's datagrams are built, each in its place from
// the first byte on the wire to the last: sent, it is another batch's.
var batchRoom = sync.Pool{New: func() any { return new([64][2048]byte) }}

// wrapRoom is the most that any shaper puts ahead of a packet.
const wrapRoom = obfs.Overhead

// sendStreamBatch seals stream packets and sends them in one system call.
func (s *Server) sendStreamBatch(st *serverStreams, path uint8, token uint32, pkts [][]byte, filler []bool) error {
	ss := st.cur.Load()
	if ss.resting() {
		return nil
	}
	ss.sent.Add(1)
	peer, _ := ss.snapshot()
	st.wires, st.addrs = st.wires[:0], st.addrs[:0]
	room := batchRoom.Get().(*[64][2048]byte)
	defer batchRoom.Put(room)
	var firstErr error
	now := time.Now()
	for i, p := range pkts {
		var b []byte
		if i < len(room) {
			b = room[i][:wrapRoom]
		} else {
			b = make([]byte, wrapRoom)
		}
		w, err := ss.link.AppendStream(b, path, token, p, filler[i], now)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		to := ss.leaving(w[wrapRoom:], peer)
		w = ss.shaper(s.underTCP(to)).WrapIn(w, wrapRoom)
		st.wires, st.addrs = append(st.wires, w), append(st.addrs, to)
	}
	if len(st.addrs) == 0 {
		return firstErr
	}
	to := st.addrs[0]
	if !s.underTCP(to) {
		st.wire.observe(now, to, ss.link, path, len(st.wires))
	}
	if err := st.batch.write(st.wires, st.addrs, ss.link.PeerAnnounced(crypto.Cap312)); err != nil {
		if errors.Is(err, syscall.EMSGSIZE) && !s.underTCP(to) {
			st.wire.tooLarge(now, to, st.wires)
		}
		return err
	}
	if err := st.batch.takeRefusal(); err != nil {
		if errors.Is(err, syscall.EMSGSIZE) {
			st.wire.tooLarge(now, to, st.wires)
		}
		s.cfg.logf("UDP segmentation refused (%v), stream wire limit %d", err, st.wire.limit.Load())
	}
	clear(st.wires)
	clear(st.addrs)
	return firstErr
}

// acceptStreams opens the connection each new stream asks for, until the
// stream connection closes (idle, or the server stopping).
func (s *Server) acceptStreams(ctx context.Context, k streamKey, st *serverStreams) {
	stop := context.AfterFunc(ctx, st.conn.Close)
	defer stop()
	for {
		str, err := st.conn.Accept(ctx)
		if err != nil {
			break
		}
		go s.serveStream(ctx, str, k.key.name)
	}
	st.conn.Close()
	<-st.conn.Ended()
	st.path.over()
	s.keepPath(st)
	st.cur.Load().learn(st.conn)
	s.streamMu.Lock()
	if s.streamConns[k] == st {
		delete(s.streamConns, k)
		st.cur.Load().leaves(k)
	}
	s.streamMu.Unlock()
}

func (s *Server) serveStream(ctx context.Context, str *rstream.Stream, user string) {
	ctx = context.WithValue(ctx, userOf{}, user)
	if target, ok := strings.CutPrefix(str.Addr(), udpPrefix); ok {
		s.serveUDP(ctx, str, target, user)
		return
	}
	dctx, cancel := context.WithTimeout(ctx, streamDialTimeout)
	dial := s.streamDial
	if dial == nil {
		dial = s.dialTarget("tcp")
	}
	conn, err := dial(dctx, str.Addr())
	cancel()
	if err != nil {
		if n, due := s.streamFails.count(time.Now()); due {
			s.cfg.logf("%d stream connection(s) failed, the latest to %q: %v", n, str.Addr(), err)
		}
		str.Reset(resetDialFailed)
		return
	}
	f := s.openFlow(user, "tcp", str.Addr())
	defer s.closeFlow(f)
	ferry.Join(counted{str, f}, conn)
}

// userOf is the key under which a connection's context carries the name of
// the client it was opened for.
type userOf struct{}

// DialUser is the name of the client a connection is opened for, for a
// Config.Dial: "" for the shared password's.
func DialUser(ctx context.Context) (name string, ok bool) {
	name, ok = ctx.Value(userOf{}).(string)
	return name, ok
}

// udpPrefix opens a stream for datagrams to the address after it
// (crypto.CapDatagram).
const udpPrefix = "udp:"

// udpFlowIdle closes a UDP flow nothing has crossed for this long, either way:
// UDP never says it is done.
const udpFlowIdle = 2 * time.Minute

// serveUDP keeps a UDP socket to target for a stream opened to it, and
// carries datagrams between the two until the stream closes or the flow has
// been idle for udpFlowIdle.
func (s *Server) serveUDP(ctx context.Context, str *rstream.Stream, target, user string) {
	dctx, cancel := context.WithTimeout(ctx, streamDialTimeout)
	dial := s.udpDial
	if dial == nil {
		dial = s.dialTarget("udp")
	}
	conn, err := dial(dctx, target)
	cancel()
	if err != nil {
		if n, due := s.streamFails.count(time.Now()); due {
			s.cfg.logf("%d stream connection(s) failed, the latest to %q: %v", n, str.Addr(), err)
		}
		str.Reset(resetDialFailed)
		return
	}
	f := s.openFlow(user, "udp", target)
	defer s.closeFlow(f)
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	idleFor := s.udpIdle
	if idleFor == 0 {
		idleFor = udpFlowIdle
	}
	var idle due.Timer
	var look func()
	look = func() {
		if left := idleFor - time.Since(time.Unix(0, last.Load())); left > 0 {
			idle.In(left, look)
			return
		}
		_ = conn.Close()
		_ = str.Close()
	}
	idle.In(idleFor, look)
	defer idle.Stop()
	done := make(chan struct{})
	go func() { // target -> stream
		defer close(done)
		for {
			var gone error
			err := ferry.Datagram(conn, func(p []byte) {
				last.Store(time.Now().UnixNano())
				f.down.Add(uint64(len(p)))
				gone = str.SendDatagram(p)
			})
			if err != nil {
				_ = str.Close() // the far end of the stream reads the end of the flow
				return
			}
			if gone != nil && !errors.Is(gone, rstream.ErrDatagramTooLarge) {
				return
			}
		}
	}()
	for { // stream -> target
		p, err := str.ReadDatagram()
		if err != nil {
			break
		}
		last.Store(time.Now().UnixNano())
		f.up.Add(uint64(len(p)))
		_, _ = conn.Write(p) // a datagram the target's host refuses is lost, as UDP's are
	}
	_ = conn.Close()
	_ = str.Close()
	<-done
}

// dialTarget connects where a stream asks to go, resolving names here at the
// server. It will not connect to the server's own loopback, link-local or
// unspecified addresses: a stream is someone else's request, and those are the
// server's private business. Nor, unless clients are to reach each other, to
// an inner address a client holds.
func (s *Server) dialTarget(network string) func(context.Context, string) (net.Conn, error) {
	if dial := s.cfg.Dial; dial != nil {
		return func(ctx context.Context, addr string) (net.Conn, error) { return dial(ctx, network, addr) }
	}
	d := net.Dialer{Timeout: streamDialTimeout, Control: func(n, address string, c syscall.RawConn) error {
		if err := refuseLocalTarget(n, address, c); err != nil {
			return err
		}
		if ap, err := netip.ParseAddrPort(address); err == nil && s.hub != nil && !s.cfg.ClientToClient && s.hub.holds(ap.Addr().Unmap()) {
			return fmt.Errorf("refusing a stream to %v, a client's address: -client-to-client lets it through", ap.Addr())
		}
		return nil
	}}
	return func(ctx context.Context, addr string) (net.Conn, error) { return d.DialContext(ctx, network, addr) }
}

func refuseLocalTarget(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	a := ap.Addr().Unmap()
	if a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return fmt.Errorf("refusing a stream to %v", a)
	}
	return nil
}

// closeStreams ends every stream connection (the server stopping), and returns once
// their clients have been told.
func (s *Server) closeStreams() {
	s.streamMu.Lock()
	conns := make([]*serverStreams, 0, len(s.streamConns))
	for _, st := range s.streamConns {
		conns = append(conns, st)
	}
	s.streamMu.Unlock()
	for _, st := range conns {
		st.conn.Close()
	}
	for _, st := range conns {
		<-st.conn.Ended()
	}
}

// ---- client ----

// clientStreams is a client's stream connection, bound to the server it was
// made with.
type clientStreams struct {
	conn   *rstream.Conn
	token  uint32
	server string
	path   streamPaths
	room   []byte // sendStream's
}

// streamPaths is the paths a stream connection's packets may go on, each with its
// account, as the connection reads them each turn. A link it has not gone by
// before is made to keep accounts: asked for reports of what this end sends, and
// to wake the connection when one has come. The connection's goroutine
// alone uses it.
type streamPaths struct {
	link  *link.Link
	leave func()        // the link wakes the connection no more
	none  *cc.Estimator // for when there is no link: an account that hears nothing
	ids   []uint8
	conn  atomic.Pointer[rstream.Conn]
}

// wake has the connection take a turn, once there is one: the account is
// first read while the connection is being made.
func (p *streamPaths) wake() {
	if c := p.conn.Load(); c != nil {
		c.Wake()
	}
}

func (p *streamPaths) of(l *link.Link, room []rstream.Path) (paths []rstream.Path, most int) {
	if l == nil {
		if p.none == nil {
			p.none = cc.New()
		}
		return append(room, rstream.Path{Account: p.none}), 1
	}
	if l != p.link {
		p.over()
		p.link = l
		l.WantReports(link.ReportEvery) // and between those, one with each of the connection's own (ReportNow)
		p.leave = l.OnReport(p.wake)
	}
	var doubt uint32
	p.ids, most, doubt = l.StreamPaths(p.ids[:0])
	for _, id := range p.ids {
		room = append(room, rstream.Path{ID: id, Account: l.Account(id), Doubt: doubt&(1<<id) != 0})
	}
	return room, most
}

// over is for a connection that has ended: its link outlives it by minutes, or days,
// and held all it had under way, 39 MB of a download at 300 Mbit/s and 240 ms.
func (p *streamPaths) over() {
	if p.leave != nil {
		p.leave()
	}
}

// StreamsAvailable says whether the current session carries streams.
func (c *Client) StreamsAvailable() bool {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	return l != nil && l.Has(crypto.CapStream)
}

// DatagramsAvailable says whether the session carries UDP as datagrams on
// streams (crypto.CapDatagram).
func (c *Client) DatagramsAvailable() bool {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	return l != nil && l.Has(crypto.CapStream) && l.Has(crypto.CapDatagram)
}

// ErrDatagramTooLarge is what SendDatagram returns for a datagram that does
// not fit in one of the connection's packets: lost, as one past a path's MTU
// would be, and the flow goes on.
var ErrDatagramTooLarge = rstream.ErrDatagramTooLarge

// DatagramFlow is a stream opened to carry UDP (OpenUDP).
type DatagramFlow interface {
	SendDatagram(p []byte) error
	ReadDatagram() ([]byte, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// OpenUDP opens a stream for datagrams to addr (host:port), to which the
// server keeps a UDP socket.
func (c *Client) OpenUDP(addr string) (DatagramFlow, error) {
	if !c.DatagramsAvailable() {
		return nil, ErrNoStreams
	}
	return c.open(udpPrefix + addr)
}

func (c *Client) open(addr string) (s *rstream.Stream, err error) {
	for range 2 { // the first may end just then: a rest has (restStreams)
		cs := c.streamConn()
		if cs == nil {
			return nil, ErrNoStreams
		}
		if s, err = cs.conn.Open(addr); !errors.Is(err, rstream.ErrClosed) {
			break
		}
	}
	return s, err
}

// OpenStream opens a stream to addr (host:port), which the server connects to.
// It returns at once: what is written goes out with the request, and a target
// the server cannot reach shows as a reset on the first Read.
func (c *Client) OpenStream(addr string) (net.Conn, error) {
	if !c.StreamsAvailable() {
		return nil, ErrNoStreams
	}
	return c.open(addr)
}

// StreamsOpen counts the streams open on the client's stream connection.
func (c *Client) StreamsOpen() int {
	c.streamMu.Lock()
	cs := c.streams
	c.streamMu.Unlock()
	if cs == nil {
		return 0
	}
	select {
	case <-cs.conn.Done():
		return 0
	default:
	}
	return cs.conn.Stats().Streams
}

// streamConn returns the stream connection for the current server, starting
// one if there is none (or the one there was belongs to another server).
func (c *Client) streamConn() *clientStreams {
	server := c.currentServer().String()
	c.streamMu.Lock()
	defer c.streamMu.Unlock()
	if c.streams != nil {
		select {
		case <-c.streams.conn.Done():
			c.streams = nil
		default:
			if c.streams.server == server {
				return c.streams
			}
			c.streams.conn.Drop() // another server knows nothing of these streams
			c.streams = nil
		}
	}
	var tb [4]byte
	if _, err := rand.Read(tb[:]); err != nil {
		return nil
	}
	tb[0], tb[3] = tb[0]|0x80, byte(c.token)+1 // which last byte alone names it, most of the time (link.tokens), and none is 0
	c.token = binary.BigEndian.Uint32(tb[:])
	cs := &clientStreams{token: c.token, server: server}
	overhead := 0
	c.mu.Lock()
	if c.link != nil {
		overhead, _ = c.link.StreamOverhead()
	}
	c.mu.Unlock()
	has := func(cap crypto.Caps) func() bool {
		return func() bool {
			l := c.currentLink()
			return l != nil && l.Has(cap)
		}
	}
	cs.conn = rstream.New(rstream.Config{
		Client:    true,
		Send:      func(path uint8, p []byte, filler bool) error { return c.sendStream(cs, path, p, filler) },
		MaxPacket: func() int { return c.maxStreamPacket(cs) },
		Overhead:  overhead,
		Paths: func(room []rstream.Path) ([]rstream.Path, int) {
			l := c.currentLink()
			c.tendFlows(l)
			return cs.path.of(l, room)
		},
		Reporting: func(path uint8, again bool) {
			if l := c.currentLink(); l != nil {
				l.ReportNow(path, again)
			}
		},
		Reads312:     has(crypto.Cap312),
		Reads310:     has(crypto.Cap310),
		Reserve:      c.streamReserve(),
		IdleTimeout:  streamIdle,
		Keepalive:    c.streamBeat,
		Heard:        c.heardAt,
		TailRepair:   !c.cfg.NoTailRepair,
		StreamWindow: c.cfg.StreamWindow,
		ConnWindow:   c.cfg.ConnWindow,
		SendBuffer:   c.cfg.StreamSendBuffer,
		Learned:      c.learned[server],
		Carried:      &c.onStreams,
		Logf:         c.cfg.logf,
	})
	cs.path.conn.Store(cs.conn)
	c.streams = cs
	go func() {
		<-cs.conn.Ended()
		cs.path.over()
		c.streamMu.Lock()
		defer c.streamMu.Unlock()
		if c.streams == cs {
			c.streams = nil
		}
		c.learned = map[string]rstream.Learned{server: cs.conn.Learned()}
	}()
	traceStream(c.cfg.logf, "to the exit", cs.conn)
	return cs
}

// currentLink is the session's link as it is now; nil between sessions.
func (c *Client) currentLink() *link.Link {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.link
}

func (c *Client) maxStreamPacket(cs *clientStreams) int {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return 0
	}
	n := l.MaxStreamPayload(cs.token)
	if c.behindHello() {
		n -= max(l.Params().MaxWire+mimic.EarlyOverhead-mimic.DefaultShape.Datagram, 0)
	}
	return n
}

func (c *Client) sendStream(cs *clientStreams, path uint8, p []byte, filler bool) error {
	now := time.Now()
	c.mu.Lock()
	l, tun := c.link, c.tun
	c.lastTX = now
	c.mu.Unlock()
	if l == nil {
		return ErrNoStreams
	}
	w, err := l.AppendStream(cs.room[:0], path, cs.token, p, filler, now)
	if err != nil {
		return err
	}
	cs.room = w
	c.up.Add(uint64(len(p)))
	if bw, ok := tun.(bareWire); ok {
		_, err = bw.writeBare(w) // the wire is a chain's: its hops repair no stream packet
		return err
	}
	_, err = tun.Write(w)
	return err
}

// onStream hands a stream packet from the server to the stream connection.
func (c *Client) onStream(ev link.Event) {
	if bare, ok := c.app.(barePort); ok {
		bare.bareIn(ev.Token, ev.Data) // not a stream of this client's: payload its application carries, sent bare
		return
	}
	c.streamMu.Lock()
	cs := c.streams
	c.streamMu.Unlock()
	if cs != nil && cs.token == ev.Token {
		c.down.Add(uint64(len(ev.Data)))
		cs.conn.ReceiveOn(ev.Path, ev.Data)
	}
}

// streamsAfterHandshake keeps the stream connection on the new session: a ping
// on it tells the server where to answer now. A session with another server
// (failover), or one without streams, ends it.
func (c *Client) streamsAfterHandshake() {
	server := c.currentServer().String()
	ok := c.StreamsAvailable()
	c.streamMu.Lock()
	cs := c.streams
	if cs != nil && (cs.server != server || !ok) {
		c.streams = nil
	}
	c.streamMu.Unlock()
	if cs == nil {
		return
	}
	if cs.server != server || !ok {
		cs.conn.Drop()
		return
	}
	cs.conn.Ping()
}

// closeStreams ends the client's stream connection, and returns once the server has
// been told.
func (c *Client) closeStreams() {
	c.streamMu.Lock()
	cs := c.streams
	c.streams = nil
	c.streamMu.Unlock()
	switch {
	case cs == nil:
	case c.resting():
		cs.conn.Drop()
	default:
		cs.conn.Close()
		<-cs.conn.Ended()
	}
}
