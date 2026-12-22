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
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"
)

const (
	streamDialTimeout = 10 * time.Second
	streamIdle        = 2 * time.Minute  // a stream connection nothing has arrived on for this long is closed
	streamKeepalive   = 20 * time.Second // and its client pings it this often while streams are open

	resetDialFailed byte = 1
	resetTarget     byte = 3 // the target's connection failed or was reset
)

// ErrNoStreams says the session cannot carry streams: the server does not take
// them, or there is no session yet.
var ErrNoStreams = errors.New("relay: the server does not take streams")

// ErrOldStreams is the ErrNoStreams of a server of 1.0.0-rc.2: it takes that
// release's streams, whose packets are not the ones this build reads.
var ErrOldStreams = fmt.Errorf("%w this build reads: it is 1.0.0-rc.2 to rc.2.5, and both ends need 1.0.0-rc.3 or later", ErrNoStreams)

// noStreams is why the current session carries no streams.
func (c *Client) noStreams() error {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l != nil && l.PeerAnnounced(crypto.CapOldStream) && !l.Has(crypto.CapStream) {
		return ErrOldStreams
	}
	return ErrNoStreams
}

// ---- server ----

type streamKey struct {
	key   *serverKey
	token uint32
}

const (
	segmentMaxLoss = 0.05 // packet loss above which batches go unsegmented
)

// serverStreams is one client's stream connection on a server.
type serverStreams struct {
	conn *rstream.Conn
	cur  atomic.Pointer[serverSession] // the session the client last sent a stream packet on

	// Used by the connection's goroutine alone, for SendBatch.
	batch    *batchWriter
	wires    [][]byte
	addrs    []*net.UDPAddr
	sealBufs [][]byte
	wrapBufs [][]byte
}

func (st *serverStreams) ensureBatchBufs(n int) {
	for len(st.sealBufs) < n {
		st.sealBufs = append(st.sealBufs, make([]byte, 0, maxDatagram))
		st.wrapBufs = append(st.wrapBufs, make([]byte, 0, maxDatagram))
	}
}

// onStream hands a stream packet to its client's stream connection, starting
// one for a token not seen before.
func (s *Server) onStream(ctx context.Context, ss *serverSession, ev link.Event) {
	s.onStreamPooled(ctx, ss, ev, nil)
}

func (s *Server) onStreamPooled(ctx context.Context, ss *serverSession, ev link.Event, buf *rstream.RecvBuf) {
	if !s.cfg.Streams {
		rstream.PutRecvBuf(buf)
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
		st = s.newServerStreams(ctx, k, ss, ev.Token)
	}
	st.cur.Store(ss)
	st.conn.ReceivePooled(ev.Data, buf)
}

// newServerStreams starts the stream connection for a token not seen before
// (or returns the one another packet just started).
func (s *Server) newServerStreams(ctx context.Context, k streamKey, ss *serverSession, token uint32) *serverStreams {
	var addr netip.Addr
	if peer, _ := ss.snapshot(); peer != nil {
		addr = peer.AddrPort().Addr().Unmap()
	}
	resume, level := s.recallPath(ss.key, addr, time.Now())
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	st := s.streamConns[k]
	if st == nil {
		if s.streamConns == nil {
			s.streamConns = make(map[streamKey]*serverStreams)
		}
		st = &serverStreams{batch: newBatchWriter(s.conn)}
		st.cur.Store(ss)
		var sendBatch func([][]byte) error
		if st.batch != nil {
			sendBatch = func(pkts [][]byte) error { return s.sendStreamBatch(st, token, pkts) }
		}
		st.conn = rstream.New(rstream.Config{
			Client:       false,
			Send:         func(p []byte) error { return s.sendStream(st, token, p) },
			SendBatch:    sendBatch,
			MaxPacket:    func() int { return st.cur.Load().link.MaxStreamPayload() },
			InitialRTT:   ss.link.MinRTT(),
			Reserve:      s.streamReserve(st),
			Arrived:      func() (uint64, uint64) { return st.cur.Load().link.Arrived() },
			IdleTimeout:  streamIdle,
			TailRepair:   !s.cfg.NoTailRepair,
			StreamWindow: s.cfg.StreamWindow,
			ConnWindow:   s.cfg.ConnWindow,
			SendBuffer:   s.cfg.StreamSendBuffer,
			Resume:       resume,
			Logf:         s.cfg.logf,
		})
		s.streamConns[k] = st
		go s.acceptStreams(ctx, k, st)
		go s.watchPath(ss.key, addr, level, st.conn)
		traceStream(s.cfg.logf, fmt.Sprintf("to %v", addr), st.conn)
	}
	return st
}

func (s *Server) sendStream(st *serverStreams, token uint32, p []byte) error {
	ss := st.cur.Load()
	st.ensureBatchBufs(1)
	w, err := ss.link.EncodeStreamTo(st.sealBufs[0], token, p)
	if err != nil {
		return err
	}
	ss.sent.Add(1)
	peer, _ := ss.snapshot()
	w, peer = s.outboundTo(ss, w, peer, st.wrapBufs[0])
	if bw, ok := s.conn.(bareWriter); ok {
		_, err = bw.writeBareToUDP(w, peer) // the wire is a chain's: its hops repair no stream packet
		return err
	}
	_, err = s.conn.WriteToUDP(w, peer)
	return err
}

// sendStreamBatch seals stream packets and sends them in one system call.
func (s *Server) sendStreamBatch(st *serverStreams, token uint32, pkts [][]byte) error {
	ss := st.cur.Load()
	ss.sent.Add(1)
	peer, _ := ss.snapshot()
	st.wires, st.addrs = st.wires[:0], st.addrs[:0]
	st.ensureBatchBufs(len(pkts))
	var firstErr error
	for i, p := range pkts {
		w, err := ss.link.EncodeStreamTo(st.sealBufs[i], token, p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		w, a := s.outboundTo(ss, w, peer, st.wrapBufs[i])
		st.wires = append(st.wires, w)
		st.addrs = append(st.addrs, a)
	}
	// Segmented runs go only while the connection loses few packets: a run
	// is lost whole where a queueing discipline drops it or a burst takes
	// it, and on a path losing many, repairs and recovery count on packets
	// lost one by one (on a netem path losing a fifth, runs of 8 cost a tenth
	// of the rate and 64 kB responses' p90 went from 510 to 800 ms; at 1 %
	// they cost nothing measurable).
	loss := st.conn.PacketLoss()
	maxSeg := 0
	if loss < 0.005 {
		maxSeg = gsoMaxSegmentsClean
	} else if loss < segmentMaxLoss {
		maxSeg = gsoMaxSegments
	}
	if err := st.batch.write(st.wires, st.addrs, maxSeg); err != nil {
		return err
	}
	if err := st.batch.takeRefusal(); err != nil {
		s.cfg.logf("UDP segmentation offload refused (%v): sending stream packets one message each", err)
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
		go s.serveStream(ctx, str)
	}
	st.conn.Close()
	s.streamMu.Lock()
	if s.streamConns[k] == st {
		delete(s.streamConns, k)
	}
	s.streamMu.Unlock()
}

func (s *Server) serveStream(ctx context.Context, str *rstream.Stream) {
	if target, ok := strings.CutPrefix(str.Addr(), udpPrefix); ok {
		s.serveUDP(ctx, str, target)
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
	spliceStream(str, conn)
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
func (s *Server) serveUDP(ctx context.Context, str *rstream.Stream, target string) {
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
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	idleFor := s.udpIdle
	if idleFor == 0 {
		idleFor = udpFlowIdle
	}
	idle := func() bool { return time.Since(time.Unix(0, last.Load())) >= idleFor }
	tick := min(idleFor/4, 10*time.Second)
	done := make(chan struct{})
	go func() { // target -> stream
		defer close(done)
		buf := make([]byte, 65535)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(tick))
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && !idle() {
					continue
				}
				_ = str.Close() // the far end of the stream reads the end of the flow
				return
			}
			last.Store(time.Now().UnixNano())
			if err := str.SendDatagram(buf[:n]); err != nil && !errors.Is(err, rstream.ErrDatagramTooLarge) {
				return
			}
		}
	}()
	for { // stream -> target
		_ = str.SetReadDeadline(time.Now().Add(tick))
		p, err := str.ReadDatagram()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && !idle() {
				continue
			}
			break
		}
		last.Store(time.Now().UnixNano())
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

// spliceStream copies both ways between a stream and a TCP connection,
// passing a half-close on as one and an error as a reset.
func spliceStream(str *rstream.Stream, conn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // stream -> target
		defer wg.Done()
		if _, err := io.Copy(conn, str); err != nil {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0) // the target sees a reset, as the stream was
			}
			_ = conn.Close()
			return
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = conn.Close()
		}
	}()
	go func() { // target -> stream
		defer wg.Done()
		if _, err := io.Copy(str, conn); err != nil {
			str.Reset(resetTarget)
			return
		}
		_ = str.CloseWrite()
	}()
	wg.Wait()
	_ = str.Close()
	_ = conn.Close()
}

// closeStreams ends every stream connection (the server stopping).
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
}

// ---- client ----

// clientStreams is a client's stream connection, bound to the server it was
// made with.
type clientStreams struct {
	conn   *rstream.Conn
	token  uint32
	server string

	// Used by the connection's send goroutine alone for zero-alloc Send/SendBatch.
	sealBufs [][]byte
	wires    [][]byte
}

func (cs *clientStreams) ensureSealBufs(n int) {
	for len(cs.sealBufs) < n {
		cs.sealBufs = append(cs.sealBufs, make([]byte, 0, maxDatagram))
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
		return nil, c.noStreams()
	}
	cs := c.streamConn()
	if cs == nil {
		return nil, ErrNoStreams
	}
	return cs.conn.Open(udpPrefix + addr)
}

// OpenStream opens a stream to addr (host:port), which the server connects to.
// It returns at once: what is written goes out with the request, and a target
// the server cannot reach shows as a reset on the first Read.
func (c *Client) OpenStream(addr string) (net.Conn, error) {
	if !c.StreamsAvailable() {
		return nil, c.noStreams()
	}
	cs := c.streamConn()
	if cs == nil {
		return nil, ErrNoStreams
	}
	return cs.conn.Open(addr)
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
			c.streams.conn.Close() // another server knows nothing of these streams
			c.streams = nil
		}
	}
	var tb [4]byte
	if _, err := rand.Read(tb[:]); err != nil {
		return nil
	}
	cs := &clientStreams{token: binary.BigEndian.Uint32(tb[:]), server: server}
	initRTT := time.Duration(0)
	c.mu.Lock()
	if c.link != nil {
		// With no measured round trip, the handshake's: without either a
		// stream's first probe timeout is the default's 900 ms, on any path.
		if initRTT = c.link.MinRTT(); initRTT == 0 {
			initRTT = c.link.HandshakeRTT()
		}
	}
	c.mu.Unlock()
	cs.conn = rstream.New(rstream.Config{
		Client:       true,
		Send:         func(p []byte) error { return c.sendStream(cs, p) },
		SendBatch:    func(pkts [][]byte) error { return c.sendStreamBatch(cs, pkts) },
		MaxPacket:    c.maxStreamPacket,
		InitialRTT:   initRTT,
		Reserve:      c.streamReserve(),
		Arrived:      c.arrived,
		IdleTimeout:  streamIdle,
		Keepalive:    streamKeepalive,
		TailRepair:   !c.cfg.NoTailRepair,
		StreamWindow: c.cfg.StreamWindow,
		ConnWindow:   c.cfg.ConnWindow,
		SendBuffer:   c.cfg.StreamSendBuffer,
		Logf:         c.cfg.logf,
	})
	c.streams = cs
	traceStream(c.cfg.logf, "to the exit", cs.conn)
	return cs
}

// arrived is the current session's count of the server's packets.
func (c *Client) arrived() (got, of uint64) {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return 0, 0
	}
	return l.Arrived()
}

func (c *Client) maxStreamPacket() int {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return 0
	}
	return l.MaxStreamPayload()
}

func (c *Client) sendStream(cs *clientStreams, p []byte) error {
	c.mu.Lock()
	l, tun := c.link, c.tun
	c.lastTX = time.Now()
	c.mu.Unlock()
	if l == nil {
		return ErrNoStreams
	}
	cs.ensureSealBufs(1)
	w, err := l.EncodeStreamTo(cs.sealBufs[0], cs.token, p)
	if err != nil {
		return err
	}
	c.up.Add(uint64(len(p)))
	if bw, ok := tun.(bareWire); ok {
		_, err = bw.writeBare(w) // the wire is a chain's: its hops repair no stream packet
		return err
	}
	_, err = tun.Write(w)
	return err
}

func (c *Client) sendStreamBatch(cs *clientStreams, pkts [][]byte) error {
	if len(pkts) == 0 {
		return nil
	}
	if len(pkts) == 1 {
		return c.sendStream(cs, pkts[0])
	}
	c.mu.Lock()
	l, tun := c.link, c.tun
	c.lastTX = time.Now()
	c.mu.Unlock()
	if l == nil {
		return ErrNoStreams
	}
	cs.ensureSealBufs(len(pkts))
	cs.wires = cs.wires[:0]
	var totalBytes uint64
	var firstErr error
	for i, p := range pkts {
		w, err := l.EncodeStreamTo(cs.sealBufs[i], cs.token, p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		totalBytes += uint64(len(p))
		cs.wires = append(cs.wires, w)
	}
	c.up.Add(totalBytes)
	if bw, ok := tun.(bareWire); ok {
		for _, w := range cs.wires {
			if _, err := bw.writeBare(w); err != nil {
				clear(cs.wires)
				return err
			}
		}
		clear(cs.wires)
		return firstErr
	}
	if bw, ok := tun.(batchWire); ok {
		err := bw.WriteBatch(cs.wires)
		clear(cs.wires)
		if err != nil {
			return err
		}
		return firstErr
	}
	for _, w := range cs.wires {
		if _, err := tun.Write(w); err != nil {
			clear(cs.wires)
			return err
		}
	}
	clear(cs.wires)
	return firstErr
}

// onStream hands a stream packet from the server to the stream connection.
func (c *Client) onStream(ev link.Event) {
	c.onStreamPooled(ev, nil)
}

func (c *Client) onStreamPooled(ev link.Event, buf *rstream.RecvBuf) {
	if bare, ok := c.app.(barePort); ok {
		rstream.PutRecvBuf(buf)
		bare.bareIn(ev.Token, ev.Data) // not a stream of this client's: payload its application carries, sent bare
		return
	}
	c.streamMu.Lock()
	cs := c.streams
	c.streamMu.Unlock()
	if cs != nil && cs.token == ev.Token {
		c.down.Add(uint64(len(ev.Data)))
		cs.conn.ReceivePooled(ev.Data, buf)
		return
	}
	rstream.PutRecvBuf(buf)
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
		cs.conn.Close()
		return
	}
	cs.conn.Ping()
}

func (c *Client) closeStreams() {
	c.streamMu.Lock()
	cs := c.streams
	c.streams = nil
	c.streamMu.Unlock()
	if cs != nil {
		cs.conn.Close()
	}
}
