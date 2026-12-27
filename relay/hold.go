// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/gob"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/cc"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/netstack"
)

// A server that begins anew, as another version or with other settings, goes on with what
// is open through it.
//
// It stands still first: nothing more is read, of its clients, of a stream or of the socket
// one is joined to, and each stream connection is kept as it is between two turns
// (rstream.Frozen). That and the sockets, which are the system's and outlive the program, are
// all that goes on (Held). The sessions do not: whoever has one is told at once that it is
// over (link.Farewell) and asks for another, and what it has open, which is of no session,
// goes on there. It asks while the program begins: the sockets that are listened on go on
// too, where the system lets them, and the question waits in one.
//
// That word is a datagram and may be lost, and then the client would find out by the
// silence, a second or more. So the server writes it more than once, and leaves what it did
// not send: the next has it for whoever still speaks on a session of before, which it
// cannot read.
//
// A port of this machine's own that a node came for is joined to the TCP of the adapter's
// stack, which ends with the program. The system's end of that does not, nor does the
// adapter, and the next stack takes up the other (netstack.Own). What else is open in the
// program itself is cut: what clients have by way of another node (ClientsOut) or come
// through a chain for (Carried), and what this machine's own programs have open to others.

// Held is what a server that stands still leaves the next to go on with, beside the
// sockets.
type Held struct {
	Conns        []heldConn
	Paths        []heldPath
	Peers        []heldPeer
	Halves, Over map[mesh.ID]uint32 // of the names of the talks (Mesh)
	Listens      int                // how many of the sockets, the last of them, it listened on
}

// heldPeer is where somebody had a session, by one path of it.
type heldPeer struct {
	At      netip.AddrPort
	PSK     []byte
	As      dress
	Short   bool
	SID     uint32
	Letters [][]byte // that the session is over, sealed
}

type heldConn struct {
	PSK       []byte  // of the client whose it is; of a node's,
	Node      mesh.ID // the node, and
	Half      uint32  // its half of the name of what the two have
	Token     uint32
	From      netip.Addr
	Overhead  int
	Before312 bool
	Waits     time.Duration
	Rate      *cc.Resume // what a node's path carried; a client's is by its address (Held.Paths)
	Conn      *rstream.Frozen
	Flows     []heldFlow
}

type heldFlow struct {
	Stream         uint64
	User, Kind, To string
	Opened         time.Time
	Up, Down       uint64
	Left           []byte
	Socket         int            // which of the sockets, or
	Own            *netstack.Kept // a port of this machine's own
}

type heldPath struct {
	PSK []byte
	Of  netip.Prefix
	R   cc.Resume
	Age time.Duration
}

// begins says that a stream may be joined to a connection, or that the server stands still.
func (s *Server) begins() bool {
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	if s.holding.Err() != nil {
		return false
	}
	s.joined.Add(1)
	return true
}

// stand ends the wait for the flow's connection, to read or to write.
func (f *flow) stand() { _ = f.conn.SetDeadline(time.Unix(1, 0)) }

// stands says whether an end of a flow is that it stands still.
func stands(err error) bool {
	return errors.Is(err, rstream.ErrHalted) || errors.Is(err, os.ErrDeadlineExceeded)
}

// Hold has the server stand still, and returns what the next goes on with (GoOn). What is
// left to do is to end Run.
func (s *Server) Hold() (*Held, []net.Conn) {
	s.taking.Lock() // Run may be at it
	left := s.left
	s.left = nil
	s.taking.Unlock()
	s.flowMu.Lock()
	s.hold()
	for f := range s.flows {
		f.stand()
	}
	s.flowMu.Unlock()
	s.reads.Wait()
	s.leave()
	if x := s.cfg.Mesh; x != nil {
		x.endBeside()
	}
	s.farewell()

	listens := listeningOn(s.conn)
	if left != nil { // nothing of it has been taken up
		left.h.Listens = len(listens)
		return left.h, append(left.socks, listens...)
	}
	h := &Held{Peers: s.heldPeers(), Listens: len(listens)}
	conns := map[*rstream.Conn]*heldConn{}
	s.streamMu.Lock()
	open := slices.Collect(maps.Values(s.streamConns))
	for k, st := range s.streamConns {
		c := &heldConn{PSK: k.key.psk, Token: k.token, From: st.from, Overhead: st.overhead, Before312: st.before312, Waits: st.waits}
		if l := st.link(); l != nil {
			c.Overhead, _ = l.StreamOverhead()
			c.Before312, c.Waits = !l.Has(crypto.Cap312), streamsWait(l)
		}
		conns[st.conn] = c
	}
	s.streamMu.Unlock()
	for _, st := range open {
		s.keepPath(st)
	}
	s.streamMu.Lock()
	for k, m := range s.pathMem {
		h.Paths = append(h.Paths, heldPath{k.key.psk, k.pfx, m.r, time.Since(m.at)})
	}
	s.streamMu.Unlock()
	if x := s.cfg.Mesh; x != nil {
		x.holds(h, conns)
	}
	for c := range conns {
		c.Halt()
	}
	s.joined.Wait()

	var socks []net.Conn
	for f := range s.flows { // nobody else has them any more
		c := conns[f.str.Conn()]
		h := heldFlow{Stream: f.str.ID(), User: f.user, Kind: f.kind, To: f.to, Opened: f.opened, Up: f.up.Load(), Down: f.down.Load(), Left: f.left, Socket: -1}
		switch conn := f.conn.(type) {
		case *net.TCPConn, *net.UDPConn:
			if c != nil {
				h.Socket = len(socks)
				socks = append(socks, conn)
			}
		case *netstack.Own:
			if k, unread, ok := conn.Keep(); ok && c != nil {
				_, _ = f.str.Write(unread)
				h.Own, h.Down = &k, h.Down+uint64(len(unread))
				h.Left, h.Up = append(k.Out, h.Left...), h.Up-uint64(len(k.Out)) // what is written there again
				k.Out = nil
			}
		}
		if h.Socket >= 0 || h.Own != nil {
			c.Flows = append(c.Flows, h)
			continue
		}
		f.str.Cut()
		_ = f.conn.Close()
	}
	for conn, c := range conns {
		if c.Conn = conn.Freeze(); c.Conn != nil {
			h.Conns = append(h.Conns, *c)
			continue
		}
		c.cut(socks) // it had ended
	}
	return h, append(socks, listens...)
}

// heldPeers is who has a session, each with the farewells that are left for the next program
// to send.
func (s *Server) heldPeers() (all []heldPeer) {
	const letters = 8
	for _, ss := range s.live() {
		peer, _ := ss.snapshot()
		at := map[netip.AddrPort]int{}
		for range letters {
			for _, w := range ss.link.Farewell(true) {
				w, to := s.outbound(ss, w, peer)
				if _, way := wayOf(to); to == nil || way || s.underTCP(to) { // a flow of segments is this program's
					continue
				}
				i, is := at[to.AddrPort()]
				if !is {
					i = len(all)
					at[to.AddrPort()] = i
					all = append(all, heldPeer{At: to.AddrPort(), PSK: ss.key.psk, As: ss.as, Short: ss.short, SID: ss.link.ID()})
				}
				all[i].Letters = append(all[i].Letters, w)
			}
		}
	}
	return all
}

// wasPeer is a heldPeer in the program that goes on.
type wasPeer struct {
	worn
	sid     uint32
	letters [][]byte
	sent    atomic.Int32
}

// wasHere answers what somebody still says on a session of before.
func (s *Server) wasHere(conn packetWire, pkt []byte, addr *net.UDPAddr, underTCP bool) bool {
	all := s.were.Load()
	if all == nil || underTCP {
		return false
	}
	for _, was := range (*all)[addr.AddrPort()] {
		if sid, ok := was.shaper(false).PeekSID(pkt); ok && sid == was.sid {
			if n := int(was.sent.Add(1)); n <= len(was.letters) {
				_, _ = conn.WriteToUDP(was.letters[n-1], addr)
			}
			return true
		}
	}
	return false // who came from there asks for another by now
}

// left is what a server is given to go on with, until it takes that up.
type left struct {
	h     *Held
	socks []net.Conn
	taken func()
}

// GoOn has the server take up, as soon as it runs, what one before it stood still with: h,
// and the sockets; and say so.
func (s *Server) GoOn(h *Held, socks []net.Conn, taken func()) {
	were := map[netip.AddrPort][]*wasPeer{}
	for _, p := range h.Peers {
		key := s.keys.having(p.PSK)
		if key != nil {
			s.hint(p.At, worn{key, p.As, p.Short}) // the next that comes from its address is tried under its key first
		} else { // a node's, which the ring has once the map is read
			key = newServerKey(s.cfg, Peer{PSK: p.PSK}, 0)
		}
		were[p.At] = append(were[p.At], &wasPeer{worn: worn{key, p.As, p.Short}, sid: p.SID, letters: p.Letters})
	}
	s.were.Store(&were) // until the first reap
	s.left = &left{h, socks, taken}
}

func (s *Server) takeUp(ctx context.Context) {
	s.taking.Lock()
	defer s.taking.Unlock()
	if s.left == nil {
		return
	}
	h, socks := s.left.h, s.left.socks
	defer s.left.taken()
	s.left = nil
	if x := s.cfg.Mesh; x != nil {
		x.goOn(h, socks)
	}
	now := time.Now()
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if s.streamConns == nil {
		s.streamConns = make(map[streamKey]*serverStreams)
	}
	if s.pathMem == nil {
		s.pathMem = make(map[pathKey]pathMemory)
	}
	for _, p := range h.Paths {
		if key := s.keys.having(p.PSK); key != nil {
			s.pathMem[pathKey{key, p.Of}] = pathMemory{p.R, now.Add(-p.Age)}
		}
	}
	for i := range h.Conns {
		c := &h.Conns[i]
		key := s.keys.having(c.PSK)
		if key == nil || !s.cfg.Streams {
			if c.PSK != nil || s.cfg.Mesh == nil {
				c.cut(socks) // it is a client no longer
			}
			continue
		}
		st := &serverStreams{batch: newBatchWriter(s.conn), key: key, from: c.From, overhead: c.Overhead, before312: c.Before312, waits: c.Waits}
		st.told.Store(-1)
		cfg := s.streamConfig(st, c.Token)
		cfg.Overhead = c.Overhead
		conn, open := rstream.Thaw(cfg, c.Conn)
		s.begin(ctx, streamKey{key, c.Token}, st, conn)
		s.rejoin(c, open, socks, func(str *rstream.Stream) someDatagrams { return wholeDatagrams{str} },
			func(str *rstream.Stream) { s.serveStream(ctx, str, key.name) })
	}
}

// cut lets go of what a connection that does not go on was joined to.
func (c *heldConn) cut(socks []net.Conn) {
	for _, f := range c.Flows {
		if f.Socket >= 0 {
			_ = socks[f.Socket].Close()
		}
	}
}

// rejoin joins the streams of a connection that goes on to their sockets. One that had been
// accepted and no more is served as if it had just come, and what is joined to nothing any
// more is over.
func (s *Server) rejoin(c *heldConn, open []*rstream.Stream, socks []net.Conn, udp func(*rstream.Stream) someDatagrams, serve func(*rstream.Stream)) {
	flows := map[uint64]*heldFlow{}
	for i := range c.Flows {
		flows[c.Flows[i].Stream] = &c.Flows[i]
	}
	for _, str := range open {
		h := flows[str.ID()]
		var conn net.Conn
		switch {
		case h == nil:
		case h.Own != nil:
			conn = s.cfg.Mesh.ownAgain(*h.Own)
		default:
			conn = socks[h.Socket]
		}
		switch {
		case conn != nil && s.begins():
			_ = conn.SetDeadline(time.Time{})
			f := &flow{user: h.User, kind: h.Kind, to: h.To, opened: h.Opened, str: str, conn: conn, left: h.Left}
			f.up.Store(h.Up)
			f.down.Store(h.Down)
			s.openFlow(f)
			go func() {
				defer s.joined.Done()
				if f.kind == "udp" {
					s.ferries(udp(str), f)
				} else {
					s.splice(f)
				}
			}()
		case h == nil && str.Fresh():
			go serve(str)
		case h == nil && str.Over(): // its flow was over, and the last of it is on its way
		default:
			str.Cut()
		}
	}
}

// isBack: the client of a connection that goes on has a session again. The path it comes by
// begins at the rate that it was left at.
func (s *Server) isBack(st *serverStreams, ss *serverSession, path uint8) {
	peer, _ := ss.snapshot()
	if peer == nil {
		return
	}
	if r, level := s.recallPath(st.key, peer.AddrPort().Addr(), time.Now()); r != nil {
		st.told.Store(int32(level))
		ss.link.Account(path).Resume(*r)
	}
}

// Write writes h for the next program, and lets go of it as it does: there may be a good
// deal of it, and it is in memory twice.
func (h *Held) Write(to *gob.Encoder) error {
	conns := h.Conns
	h.Conns = nil
	if err := errors.Join(to.Encode(h), to.Encode(len(conns))); err != nil {
		return err
	}
	for i := range conns {
		if err := to.Encode(&conns[i]); err != nil {
			return err
		}
		conns[i] = heldConn{}
	}
	return nil
}

// Read reads what Write wrote.
func (h *Held) Read(from *gob.Decoder) error {
	var n int
	if err := from.Decode(h); err != nil {
		return err
	}
	if err := from.Decode(&n); err != nil {
		return err
	}
	for range n {
		var c heldConn
		if err := from.Decode(&c); err != nil {
			return err
		}
		h.Conns = append(h.Conns, c)
	}
	return nil
}

// Listened gives this program those of the sockets that the one before listened on: who
// listens where one of them is (ListenUDP) has that one, with what has come to it since. It
// returns the rest.
func (h *Held) Listened(socks []net.Conn) []net.Conn {
	n := len(socks) - h.Listens
	listened.Lock()
	defer listened.Unlock()
	listened.at = map[string][]*net.UDPConn{}
	for _, c := range socks[n:] {
		if u, ok := c.(*net.UDPConn); ok {
			at := listenPlace(u.LocalAddr().(*net.UDPAddr))
			listened.at[at] = append(listened.at[at], u)
		}
	}
	return socks[:n]
}

var listened struct {
	sync.Mutex
	at map[string][]*net.UDPConn
}

// listenPlace is an address to listen at, one that is open to all by its port alone.
func listenPlace(a *net.UDPAddr) string {
	ap := a.AddrPort()
	if !ap.Addr().IsValid() || ap.Addr().Unmap().IsUnspecified() {
		return strconv.Itoa(a.Port)
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
}

// takesListened is one of those that is at addr, nil if none is.
func takesListened(addr string) *net.UDPConn {
	listened.Lock()
	defer listened.Unlock()
	if len(listened.at) == 0 {
		return nil
	}
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil
	}
	at := listenPlace(a)
	l := listened.at[at]
	if len(l) == 0 {
		return nil
	}
	listened.at[at] = l[1:]
	_ = l[0].SetReadDeadline(time.Time{})
	return l[0]
}

// noneListens closes what nobody has taken.
func noneListens() {
	listened.Lock()
	defer listened.Unlock()
	for _, l := range listened.at {
		for _, c := range l {
			_ = c.Close()
		}
	}
	listened.at = nil
}
