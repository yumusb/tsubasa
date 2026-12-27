// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/mesh"
)

// A way by another node.
//
// The session between two nodes is theirs alone. Its datagrams, sealed under
// their keys, may go straight, or to a third node, which hands them on as they
// are (frame.TypeVia): that is one more path of the session, measured and chosen
// as any other, and a node can no more read what it hands on than a router can. To
// the end that made the session such a path is one more address of the other end
// (byWay); to the other, one more address its client comes from.
//
// The node between keeps nothing: each datagram is a head flit, and names the node
// it is for, and, handed on, the one it is from. It goes on only by a path that
// ends at that node (link.EncodeVia), so nothing is handed on twice.

// byWay is the address that stands for a way by node r.
func byWay(r mesh.ID) netip.AddrPort {
	var a [16]byte
	copy(a[:], "\xfdvia")
	copy(a[8:], r[:])
	return netip.AddrPortFrom(netip.AddrFrom16(a), 1)
}

func isWay(a netip.AddrPort) bool {
	_, ok := wayOf(net.UDPAddrFromAddrPort(a))
	return ok
}

func wayOf(addr *net.UDPAddr) (r mesh.ID, ok bool) {
	if addr == nil || len(addr.IP) != net.IPv6len || string(addr.IP[:8]) != "\xfdvia\x00\x00\x00\x00" {
		return r, false
	}
	return mesh.ID(addr.IP[8:]), true
}

// hand has node r hand a datagram on to another.
func (x *Mesh) hand(r, to mesh.ID, how uint8, datagram []byte) (int, error) {
	if s := (*x.direct.Load())[r]; s == nil {
		return 0, link.ErrNoWay
	} else if w, err := s.link.EncodeVia(to, how, datagram); err != nil {
		return 0, err
	} else {
		s.send(w)
	}
	return len(datagram), nil
}

// came takes a datagram that came from a node to go on, or that it handed on.
func (x *Mesh) came(from mesh.ID, ev link.Event) {
	other := mesh.ID(ev.Node)
	switch {
	case ev.How&frame.ViaPassedOn == 0:
		if !x.hands.Load() || !x.between(from, other) {
			return
		}
		if n, err := x.hand(other, from, ev.How|frame.ViaPassedOn, ev.Data); err == nil { // else lost: there is no way
			x.handed.Add(uint64(n))
		}
	case ev.How&frame.ViaToMaker == 0:
		x.server.byWay(x.ctx, from, other, ev.Data)
	default:
		x.wmu.Lock()
		wires := x.wires[wayTo{by: from, to: other}]
		x.wmu.Unlock()
		for _, w := range wires { // of the sessions with that node it is one's, and the others make nothing of it
			offer(w.in, ev.Data, "from a node, by way of another")
		}
	}
}

// between says whether this node hands on what one node has for another: of a guest's and for
// one, what is of a node that it has to do with.
func (x *Mesh) between(a, b mesh.ID) bool {
	guests := *x.guests.Load()
	if len(guests) == 0 {
		return true
	}
	for _, g := range [][2]mesh.ID{{a, b}, {b, a}} {
		if with, is := guests[g[0]]; is && !slices.Contains(with, g[1]) {
			return false
		}
	}
	return true
}

// byWay takes a datagram of node a's that r handed on. Its session is the
// server's as any is; nothing wraps the datagram, inside r's.
func (s *Server) byWay(ctx context.Context, r, a mesh.ID, pkt []byte) {
	if len(pkt) < 4 {
		return
	}
	addr := net.UDPAddrFromAddrPort(byWay(r))
	if sid := binary.BigEndian.Uint32(pkt); sid != 0 {
		s.mu.Lock()
		ss := s.sessions[sid]
		s.mu.Unlock()
		if ss != nil && ss.key.node == a {
			s.handle(ctx, pkt, addr, ss, nil)
		}
		return
	}
	if i := slices.IndexFunc(s.keys.list(), func(k *serverKey) bool { return k.node == a && !k.removed.Load() }); i >= 0 {
		s.accept(ctx, pkt, addr, worn{key: s.keys.list()[i], as: veiled}) // as the rest of its paths will be
	}
}

// wayTo is a way to a node by another.
type wayTo struct{ by, to mesh.ID }

// wayConn is a client's wire to a node by way of another. What the node between
// cannot be given is lost, as on any wire.
type wayConn struct {
	chanConn
	x *Mesh
	wayTo
}

func (x *Mesh) openWay(to, by mesh.ID) wireConn {
	c := &wayConn{chanConn{in: make(chan []byte, carryQueue), closed: make(chan struct{})}, x, wayTo{by, to}}
	x.wmu.Lock()
	x.wires[c.wayTo] = append(slices.Clone(x.wires[c.wayTo]), c)
	x.wmu.Unlock()
	return c
}

func (c *wayConn) Write(b []byte) (int, error) {
	if _, err := c.x.hand(c.by, c.to, 0, b); err != nil && err != link.ErrNoWay {
		c.x.flaw(c.by, err)
	}
	return len(b), nil
}

func (c *wayConn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.x.wmu.Lock()
		defer c.x.wmu.Unlock()
		left := slices.DeleteFunc(slices.Clone(c.x.wires[c.wayTo]), func(o *wayConn) bool { return o == c })
		if c.x.wires[c.wayTo] = left; len(left) == 0 {
			delete(c.x.wires, c.wayTo)
		}
	})
	return nil
}

// wayRoom is what a datagram is longer by when it goes by way of a node: the
// session's with that node, what wraps it, and the frame.
const wayRoom = 80

// ofNode is c for a session between nodes, whose datagrams may go so.
func (c Config) ofNode() Config {
	c.MaxWire, c.wayRoom = c.MaxWire-wayRoom, wayRoom
	return c
}

// maxWays is the most nodes a session is held a way by.
const maxWays = 2

// ways is the nodes a session with another may go by way of, the quickest first by
// the map: those that hand on and have a path of their own to both.
func (x *Mesh) ways(to mesh.ID) (by []netip.AddrPort) {
	type way struct {
		by   mesh.ID
		cost time.Duration
	}
	var all []way
	direct := *x.direct.Load()
	for _, n := range x.m.Nodes() {
		there, ok1 := x.m.Way(x.m.Self(), n.ID)
		on, ok2 := x.m.Way(n.ID, to)
		if n.ID == to || n.Cert.Can&mesh.Relay == 0 || direct[n.ID] == nil || !ok1 || !ok2 || there.Via || on.Via {
			continue
		}
		all = append(all, way{n.ID, there.RTT + on.RTT + time.Duration((there.Loss+on.Loss)*float64(link.WayLossCost))})
	}
	slices.SortFunc(all, func(a, b way) int { return int(a.cost - b.cost) })
	for _, w := range all[:min(len(all), maxWays)] {
		by = append(by, byWay(w.by))
	}
	return by
}
