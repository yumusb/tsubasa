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
	"cmp"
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
	streamIdle        = 2 * time.Minute  // a stream connection nothing has arrived on for this long is closed, where the two do not wait longer (streamsWait)
	streamKeepalive   = 50 * time.Second // and its client pings it no less often while streams are open (streamBeat)

	resetDialFailed byte = 1
	resetNotGiven   byte = 5 // it is for something its opener may not have (asked.go)
)

// streamsWait is how long the stream connection of a client is kept, at either end, with nothing
// heard of the other.
func streamsWait(l *link.Link) time.Duration {
	if l != nil && l.Has(crypto.CapWaits) {
		return keptFor
	}
	return streamIdle
}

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
	cur  atomic.Pointer[serverSession] // the session the client last sent a stream packet on; nil: it is one that goes on (hold.go), and the client is not back
	path streamPaths
	key  *serverKey
	from netip.Addr   // where the client was when it opened the connection
	told atomic.Int32 // the width what it was told of the path was found at, until it has gone by it; -1: told nothing

	// Of one that goes on (hold.go):
	overhead  int
	before312 bool          // its client is of before 312
	waits     time.Duration // streamsWait, as it was

	// Used by the connection's goroutine alone, for SendBatch.
	batch *batchWriter
	wire  streamWireBudget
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
		if !rstream.Begins(ev.Data) {
			// One that this server has given up, or that a program before it had. (Taken for
			// a new one it could wait for its beginning until either end took it for idle.)
			if w, err := ss.link.AppendStream(nil, ev.Path, ev.Token, rstream.Farewell(), true, time.Now()); err == nil {
				peer, _ := ss.snapshot()
				_, _ = s.writeTo(ss, w, peer)
			}
			return
		}
		if st = s.newServerStreams(ctx, k, ss, ev.Token); st == nil {
			return
		}
	}
	if st.goesOn(ss) == nil {
		s.isBack(st, ss, ev.Path)
	}
	st.conn.ReceiveOn(ev.Path, ev.Data)
}

// goesOn has the connection be with ss, and returns what it was with. Its client is waited
// for on that session, and on the one before no longer.
func (st *serverStreams) goesOn(ss *serverSession) (was *serverSession) {
	if was = st.cur.Swap(ss); was != ss {
		if was != nil {
			was.comesBack.Store(false)
		}
		ss.comesBack.Store(true)
	}
	return was
}

// link is that of the session the client is on; nil while it has none.
func (st *serverStreams) link() *link.Link {
	if ss := st.cur.Load(); ss != nil {
		return ss.link
	}
	return nil
}

// onDatagram hands a stream's datagram that came as a packet to its stream connection. The first
// of one may be there before anything else of it, and waits for that.
func (s *Server) onDatagram(ss *serverSession, token uint32, stream uint64, p []byte) {
	k := streamKey{ss.key, token}
	s.streamMu.Lock()
	st := s.streamConns[k]
	if past := ss.past.Load(); st == nil && (past == nil || past.streamKey != k) {
		ss.early.add(token, stream, p)
	}
	s.streamMu.Unlock()
	if st != nil {
		st.conn.Datagram(stream, p)
	}
}

// early is what has come of a stream connection's datagrams before it was there (streamMu): of the
// latest, and some of them.
type early struct {
	token uint32
	of    []earlyDatagram
}

type earlyDatagram struct {
	stream uint64
	p      []byte
}

func (e *early) add(token uint32, stream uint64, p []byte) {
	if e.token != token {
		e.token, e.of = token, nil
	}
	if len(e.of) < 64 {
		e.of = append(e.of, earlyDatagram{stream, p})
	}
}

// A stream's datagram goes as a packet of the tunnel's (crypto.CapDatagramPacket): there it is
// repaired, put in order and not held back, as any other. It is told from an IP packet by its
// first byte. To an older peer, and from an end that holds packets to a rate (-cc), it goes in the
// stream connection's own packets.
const datagramByte = 0x01 // then token u32 | the stream's number, a varint | the datagram

func datagramPacket(token uint32, stream uint64, p []byte) []byte {
	b := append(make([]byte, 0, 5+binary.MaxVarintLen64+len(p)), datagramByte)
	return append(binary.AppendUvarint(binary.BigEndian.AppendUint32(b, token), stream), p...)
}

func parseDatagramPacket(pkt []byte) (token uint32, stream uint64, p []byte, ok bool) {
	if len(pkt) < 6 || pkt[0] != datagramByte {
		return 0, 0, nil, false
	}
	stream, n := binary.Uvarint(pkt[5:])
	return binary.BigEndian.Uint32(pkt[1:]), stream, pkt[5+max(n, 0):], n > 0
}

// tooLong says of a packet of QUIC that it is to be lost: it would go in two, or be cut at the
// other end, where it is an IP packet with a header of ipHead bytes, for an adapter that has room
// for as much as one of the tunnel's packets holds. None is ever to be cut (RFC 9000, 14), and its
// sender finds out by the loss how long they may be: else all of a download went in two pieces
// each. Any other datagram is cut.
func tooLong(l *link.Link, p []byte) bool {
	const quicBit, always, ipHead = 0x40, 1200, 28
	return len(p) > always && p[0]&quicBit != 0 && !l.Whole(len(p)+ipHead)
}

// datagramOf is a stream's datagram as packets of l's, sealed: none where it is to be lost. ok:
// it goes so.
func (c Config) datagramOf(l *link.Link, token uint32, stream uint64, p []byte) (wires [][]byte, ok bool) {
	if c.CC || !l.Has(crypto.CapDatagramPacket) {
		return nil, false
	}
	if tooLong(l, p) {
		return nil, true
	}
	wires, err := l.Encode(datagramPacket(token, stream, p))
	return wires, err == nil
}

func (s *Server) sendDatagrams(ss *serverSession, token uint32, stream uint64, ps [][]byte) bool {
	if ss == nil {
		return true // nobody is there
	}
	ss.sent.Add(1)
	out, took := s.together(), true
	for _, p := range ps {
		var wires [][]byte
		if wires, took = s.cfg.datagramOf(ss.link, token, stream, p); !took {
			break
		}
		out.add(ss, wires)
	}
	out.send()
	return took
}

func (c *Client) sendDatagrams(token uint32, stream uint64, ps [][]byte) bool {
	c.lastTX.now()
	c.mu.Lock()
	l, tun := c.link, c.tun
	c.mu.Unlock()
	if l == nil {
		return false
	}
	for _, p := range ps {
		wires, ok := c.cfg.datagramOf(l, token, stream, p)
		if !ok {
			return false
		}
		c.up.Add(uint64(len(p)))
		c.inPackets.Add(uint64(len(p)))
		for _, w := range wires {
			if _, err := tun.Write(w); err != nil {
				break
			}
		}
	}
	return true
}

// newServerStreams starts the stream connection for a token not seen before
// (or returns the one another packet just started); nil: the server stands still.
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
	if st == nil && s.holding.Err() == nil {
		if s.streamConns == nil {
			s.streamConns = make(map[streamKey]*serverStreams)
		}
		st = &serverStreams{batch: newBatchWriter(s.conn), key: ss.key, from: addr}
		st.told.Store(int32(level))
		st.goesOn(ss)
		cfg := s.streamConfig(st, token)
		cfg.Overhead, _ = ss.link.StreamOverhead()
		cfg.Resume, cfg.Learned = resume, ss.lastLearned()
		s.begin(ctx, k, st, rstream.New(cfg))
		if ss.early.token == token {
			for _, d := range ss.early.of {
				st.conn.Datagram(d.stream, d.p)
			}
		}
		ss.early = early{}
	}
	return st
}

// begin has a client's stream connection be served (streamMu).
func (s *Server) begin(ctx context.Context, k streamKey, st *serverStreams, conn *rstream.Conn) {
	st.conn = conn
	st.path.conn.Store(conn)
	s.streamConns[k] = st
	go s.acceptStreams(ctx, k, st)
	traceStream(s.cfg.logf, fmt.Sprintf("to %v", st.from), conn)
}

func (s *Server) streamConfig(st *serverStreams, token uint32) rstream.Config {
	cfg := rstream.Config{
		Send: func(path uint8, p []byte, filler bool) error { return s.sendStream(st, path, token, p, filler) },
		Datagrams: func(stream uint64, ps [][]byte) bool {
			return s.sendDatagrams(st.cur.Load(), token, stream, ps)
		},
		MaxPacket: func() int {
			if l := st.link(); l != nil {
				if !l.Has(crypto.CapProbed) {
					return l.MaxStreamPayloadAt(token, int(st.wire.limit.Load()))
				}
				return l.MaxStreamPayload(token)
			}
			return 0
		},
		Owed: func() int {
			if l := st.link(); l != nil {
				return l.Owed()
			}
			return 0
		},
		Paths: func(room []rstream.Path) ([]rstream.Path, int) { return st.path.of(st.link(), room) },
		Reporting: func(path uint8, again bool) {
			if l := st.link(); l != nil {
				l.ReportNow(path, again)
			}
		},
		Reads312: func() bool {
			l := st.link()
			return l == nil && !st.before312 || l != nil && l.Has(crypto.Cap312)
		},
		Reads310: func() bool {
			l := st.link()
			return l != nil && l.Has(crypto.Cap310)
		},
		Reserve:     s.streamReserve(st),
		IdleTimeout: cmp.Or(st.waits, streamsWait(st.link())),
		Heard: func() (at time.Time) {
			if ss := st.cur.Load(); ss != nil {
				at = ss.heardAt()
			}
			return at
		},
		TailRepair:   !s.cfg.NoTailRepair,
		StreamWindow: s.cfg.StreamWindow,
		ConnWindow:   s.cfg.ConnWindow,
		SendBuffer:   s.cfg.StreamSendBuffer,
		Logf:         s.cfg.logf,
	}
	if st.batch != nil {
		cfg.SendBatch = func(path uint8, pkts [][]byte, filler []bool) error {
			return s.sendStreamBatch(st, path, token, pkts, filler)
		}
	}
	return cfg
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
	if ss == nil || ss.resting() {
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
	_, err = s.put(ss, w, peer)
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
	if ss == nil || ss.resting() {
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
		if _, ok := wayOf(to); ok {
			_, _ = s.put(ss, w[wrapRoom:], to)
			continue
		}
		w = ss.shaper(s.underTCP(to)).WrapIn(w, wrapRoom)
		st.wires, st.addrs = append(st.wires, w), append(st.addrs, to)
	}
	if len(st.addrs) == 0 {
		return firstErr
	}
	to := st.addrs[0]
	legacyUDP := !ss.link.Has(crypto.CapProbed) && !s.underTCP(to)
	if legacyUDP {
		st.wire.observe(now, to, ss.link, path, len(st.wires))
	}
	if err := st.batch.write(st.wires, st.addrs, ss.link.PeerAnnounced(crypto.Cap312)); err != nil {
		if legacyUDP && errors.Is(err, syscall.EMSGSIZE) {
			st.wire.tooLarge(now, to, st.wires)
		}
		return err
	}
	if err := st.batch.takeRefusal(); err != nil {
		if legacyUDP && errors.Is(err, syscall.EMSGSIZE) {
			st.wire.tooLarge(now, to, st.wires)
		}
		s.cfg.logf("UDP segmentation refused (%v), stream wire limit %d", err, st.wire.limit.Load())
	}
	if n := st.batch.takeLong(); n > 0 {
		s.fits(ss.link, st.addrs[n-1])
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
		if errors.Is(err, rstream.ErrHalted) {
			return // it goes on elsewhere
		}
		if err != nil {
			break
		}
		go s.serveStream(ctx, str, k.key.name)
	}
	st.conn.Close()
	<-st.conn.Ended()
	st.path.over()
	s.keepPath(st)
	ss := st.cur.Load()
	if ss != nil {
		ss.learn(st.conn)
	}
	s.streamMu.Lock()
	if s.streamConns[k] == st {
		delete(s.streamConns, k)
		if ss != nil { // else its client is not back
			ss.leaves(k)
		}
	}
	s.streamMu.Unlock()
}

func (s *Server) serveStream(ctx context.Context, str *rstream.Stream, user string) {
	ctx = context.WithValue(ctx, userOf{}, user)
	out := func(network string) func(context.Context, string) (net.Conn, error) {
		if x := s.cfg.Mesh; x != nil {
			if w := x.clients.Load(); w != nil {
				return func(ctx context.Context, addr string) (net.Conn, error) { return w.dial(ctx, network, addr) }
			}
		}
		return s.dialTarget(network)
	}
	if target, ok := strings.CutPrefix(str.Addr(), udpPrefix); ok {
		dial := s.udpDial
		if dial == nil {
			dial = out("udp")
		}
		s.serveDatagrams(ctx, wholeDatagrams{str}, target, user, func(ctx context.Context) (net.Conn, error) { return dial(ctx, target) })
		return
	}
	dial := s.streamDial
	if dial == nil {
		dial = out("tcp")
	}
	s.serveTCP(ctx, str, user, func(ctx context.Context) (net.Conn, error) { return dial(ctx, str.Addr()) })
}

// serveTCP joins a stream to the connection it was opened for, which dial makes.
func (s *Server) serveTCP(ctx context.Context, str *rstream.Stream, user string, dial func(context.Context) (net.Conn, error)) {
	if !s.begins() {
		return
	}
	defer s.joined.Done()
	if conn, ok := s.dialled(ctx, str.Addr(), str.Reset, dial); ok {
		s.splice(s.openFlow(&flow{user: user, kind: "tcp", to: str.Addr(), str: str, conn: conn}))
	}
}

// dialled is what a stream to target is for, or the stream is reset.
func (s *Server) dialled(ctx context.Context, target string, reset func(byte), dial func(context.Context) (net.Conn, error)) (net.Conn, bool) {
	ctx, cancel := context.WithTimeout(ctx, streamDialTimeout)
	defer cancel()
	defer context.AfterFunc(s.holding, cancel)()
	conn, err := dial(ctx)
	if err == nil {
		return conn, true
	}
	if s.holding.Err() != nil {
		return nil, false // the next program makes it
	}
	if n, due := s.streamFails.count(time.Now()); due {
		s.cfg.logf("%d stream connection(s) failed, the latest to %q: %v", n, target, err)
	}
	code := resetDialFailed
	if errors.Is(err, errNotGiven) {
		code = resetNotGiven
	}
	reset(code)
	return nil, false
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

// someDatagrams is the datagrams of a stream: a client's, each in a packet, or those
// between two nodes (datagrams).
type someDatagrams interface {
	stream() *rstream.Stream
	next() ([]byte, error)
	SendDatagrams(ps [][]byte) error
	Reset(code byte)
	Close() error
}

type wholeDatagrams struct{ *rstream.Stream }

func (d wholeDatagrams) stream() *rstream.Stream { return d.Stream }
func (d wholeDatagrams) next() ([]byte, error)   { return d.ReadDatagram() }

func (d wholeDatagrams) SendDatagrams(ps [][]byte) error {
	err := d.Stream.SendDatagrams(ps)
	if errors.Is(err, rstream.ErrDatagramTooLarge) {
		err = nil
	}
	return err
}

// serveDatagrams keeps a UDP socket to target, which dial makes, for a stream opened
// to it, and carries datagrams between the two until the stream closes or the flow has
// been idle for udpFlowIdle.
func (s *Server) serveDatagrams(ctx context.Context, str someDatagrams, target, user string, dial func(context.Context) (net.Conn, error)) {
	if !s.begins() {
		return
	}
	defer s.joined.Done()
	if conn, ok := s.dialled(ctx, udpPrefix+target, str.Reset, dial); ok {
		s.ferries(str, s.openFlow(&flow{user: user, kind: "udp", to: target, str: str.stream(), conn: conn}))
	}
}

// ferries carries the datagrams of a flow until its stream closes, it has been idle for
// udpFlowIdle, or the server stands still.
func (s *Server) ferries(str someDatagrams, f *flow) {
	conn := f.conn
	ferry.MakeRoom(conn)
	ferry.Together(conn)
	if f.left != nil {
		_, _ = conn.Write(f.left)
		f.left = nil
	}
	var last lastly
	last.now()
	idleFor := s.udpIdle
	if idleFor == 0 {
		idleFor = udpFlowIdle
	}
	var idle due.Timer
	var look func()
	look = func() {
		if left := idleFor - last.since(); left > 0 {
			idle.In(left, look)
			return
		}
		_ = conn.Close()
		_ = str.Close()
	}
	idle.In(idleFor, look)
	defer idle.Stop()
	done := make(chan bool)
	go func() { // target -> stream
		for {
			var gone error
			err := ferry.Datagrams(conn, func(ps [][]byte) {
				last.now()
				for _, p := range ps {
					f.down.Add(uint64(len(p)))
				}
				gone = str.SendDatagrams(ps)
			})
			still := stands(err)
			if err != nil && !still {
				_ = str.Close() // the far end of the stream reads the end of the flow
			}
			if err != nil || gone != nil {
				done <- still
				return
			}
		}
	}()
	var err error
	for { // stream -> target
		var p []byte
		if p, err = str.next(); err != nil {
			break
		}
		last.now()
		f.up.Add(uint64(len(p)))
		if _, werr := conn.Write(p); stands(werr) { // a datagram the target's host refuses is lost, as UDP's are
			f.left, err = p, werr
			break
		}
	}
	if !stands(err) {
		_ = conn.Close()
		_ = str.Close()
	}
	if <-done && stands(err) {
		return
	}
	_ = conn.Close()
	_ = str.Close()
	s.closeFlow(f)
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

// splice joins a flow's stream to its connection until they are over, or the server stands
// still.
func (s *Server) splice(f *flow) {
	if !ferry.JoinUntil(counted{f.str, f}, f.conn, stands) {
		s.closeFlow(f)
	}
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

// StreamStats returns the local sender's last snapshot and the configured
// receive windows, without opening a connection or starting a measurement.
func (c *Client) StreamStats() (rstream.Stats, uint64, uint64) {
	c.streamMu.Lock()
	cs := c.streams
	c.streamMu.Unlock()
	if cs == nil {
		return rstream.Stats{}, 0, 0
	}
	conn := cs.connWindow
	if conn == 0 {
		conn = 32 << 20
	}
	return cs.conn.Stats(), cs.streamTop, conn
}

// clientStreams is a client's stream connection, bound to the server it was
// made with.
type clientStreams struct {
	streamWindow, streamTop, connWindow uint64
	conn                                *rstream.Conn
	token                               uint32
	server                              string
	path                                streamPaths
	room                                []byte // sendStream's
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
	cs.streamWindow, cs.connWindow = c.cfg.StreamWindow, c.cfg.ConnWindow
	cs.streamTop = cs.streamWindow
	if cs.streamTop == 0 && cs.connWindow != 0 {
		cs.streamTop = cs.connWindow / 2
	}
	overhead := 0
	if l := c.currentLink(); l != nil {
		overhead, _ = l.StreamOverhead()
		if selectWindows := c.cfg.ClientWindows; selectWindows != nil {
			cs.streamWindow, cs.connWindow = selectWindows(l.HandshakeRTT())
			if cs.streamWindow == 0 {
				cs.streamWindow = min(cs.connWindow/4, 4<<20)
			}
			cs.streamTop = max(cs.connWindow/2, cs.streamWindow)
		}
	}
	has := func(cap crypto.Caps) func() bool {
		return func() bool {
			l := c.currentLink()
			return l != nil && l.Has(cap)
		}
	}
	cs.conn = rstream.New(rstream.Config{
		Client:    true,
		Send:      func(path uint8, p []byte, filler bool) error { return c.sendStream(cs, path, p, filler) },
		Datagrams: func(stream uint64, ps [][]byte) bool { return c.sendDatagrams(cs.token, stream, ps) },
		MaxPacket: func() int { return c.maxStreamPacket(cs) },
		Owed: func() int {
			if l := c.currentLink(); l != nil {
				return l.Owed()
			}
			return 0
		},
		Overhead: overhead,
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
		Reads312:       has(crypto.Cap312),
		Reads310:       has(crypto.Cap310),
		Reserve:        c.streamReserve(),
		IdleTimeout:    streamsWait(c.currentLink()),
		Keepalive:      c.streamBeat,
		Heard:          c.heardAt,
		TailRepair:     !c.cfg.NoTailRepair,
		AdaptiveCredit: c.cfg.ClientWindows != nil,
		StreamWindow:   cs.streamWindow,
		ConnWindow:     cs.connWindow,
		SendBuffer:     c.cfg.StreamSendBuffer,
		Learned:        c.learned[server],
		Carried:        &c.onStreams,
		Logf:           c.cfg.logf,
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
	c.lastTX.now()
	c.mu.Lock()
	l, tun := c.link, c.tun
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
