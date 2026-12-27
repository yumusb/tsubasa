// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/netstack"
)

// This machine's programs, and the other nodes.
//
// A program knows other machines by addresses, and by nothing that a stream is opened
// to. So the system sends to the adapter what is for an address inside, or for one on a
// network behind a node, and a TCP stack ends it there (FromHere): of what a program
// connects to, or sends datagrams to, it opens the like at the node. And what a node
// opens to a program here the same stack opens to the program, from that node's address
// inside (asked.go): the program sees who it is, and so does the firewall before it. No
// packet of either crosses, so that what is lost between the two is the talk's to
// repair, and neither end's TCP hears of it.

// Adapter is where the system and this machine's programs are reached.
type Adapter struct {
	Addr  netip.Addr // the programs' own on it; IPv4
	MTU   int
	Write func([]byte) error // a packet for the system; several may call it at once
}

// insideNets is what an adapter's packets may be for: the nodes' addresses, and the
// networks behind them that this node may reach and is not on.
type insideNets struct {
	nodes map[netip.Addr]mesh.ID
	nets  []netip.Prefix
	all   []netip.Prefix  // both, for the system's routes
	exit  bool            // this node is an exit
	given map[ending]bool // of a guest: all that it may have
}

// ending is what a packet of TCP or UDP is to.
type ending struct {
	udp bool
	at  netip.AddrPort
}

func (in *insideNets) has(a netip.Addr) bool {
	_, is := in.nodes[a]
	return is || slices.ContainsFunc(in.nets, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (x *Mesh) netsInside(nodes []mesh.Node, me mesh.Node) *insideNets {
	in := &insideNets{nodes: map[netip.Addr]mesh.ID{}, exit: me.Cert.Can&(mesh.Exit|mesh.Revoked) == mesh.Exit}
	if me.Cert.Can&mesh.Revoked != 0 {
		return in
	}
	for _, n := range nodes {
		if n.ID == me.ID || !n.In.IsValid() || !x.m.Deal(me.ID, n.ID) {
			continue
		}
		if me.Cert.Guest() { // what it was given, and no network: it has its own at home, maybe by the same addresses
			if in.given == nil {
				in.given = map[ending]bool{}
			}
			has := false
			for _, g := range me.Cert.Only {
				if g.Of != n.ID {
					continue
				}
				has = true
				what, udp := strings.CutPrefix(g.What, udpPrefix)
				if port, own := strings.CutPrefix(what, ":"); own {
					what = netip.AddrPortFrom(n.In, 0).Addr().String() + ":" + port
				}
				a, err := netip.ParseAddrPort(what)
				if err != nil {
					continue // it is what goes out by it
				}
				if p := netip.PrefixFrom(a.Addr(), a.Addr().BitLen()); a.Addr() != n.In && !slices.Contains(in.nets, p) {
					if x.isOn(p, me) {
						continue
					}
					in.nets = append(in.nets, p)
				}
				in.given[ending{udp, a}] = true
			}
			if !has {
				continue
			}
		}
		in.nodes[n.In] = n.ID
		in.all = append(in.all, netip.PrefixFrom(n.In, n.In.BitLen()))
		for _, p := range n.Cert.Behind {
			if me.Cert.Can&mesh.Open != 0 && !slices.Contains(in.nets, p) && !x.isOn(p, me) {
				in.nets = append(in.nets, p)
			}
		}
	}
	in.all = append(in.all, in.nets...)
	return in
}

// isOn says whether this machine is itself on a network, or in front of it.
func (x *Mesh) isOn(p netip.Prefix, me mesh.Node) bool {
	if slices.ContainsFunc(me.Cert.Behind, p.Overlaps) {
		return true
	}
	addrs, _ := net.InterfaceAddrs()
	return slices.ContainsFunc(addrs, func(a net.Addr) bool {
		on, err := netip.ParsePrefix(a.String())
		return err == nil && on.Addr() != x.Adapter.Addr && p.Contains(on.Addr().Unmap())
	})
}

// opensAdapter has the stack run, until what it returns is called.
func (x *Mesh) opensAdapter() (stop func(), err error) {
	a := x.Adapter
	if !a.Addr.IsValid() {
		return func() {}, nil
	}
	e, err := netstack.New(uint32(a.MTU), nodesDialer{x}, a.Write)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(x.ctx)
	go e.Run(ctx)
	x.engine.Store(e)
	return func() { cancel(); e.Close() }, nil
}

// Has says whether a packet the adapter was given is for another node, or for what is behind
// one, and whether what it is to there is this one's to have: of two networks with the same
// machine that one is to be asked.
func (x *Mesh) Has(pkt []byte) (is, may bool) {
	_, dst, ok := innerIPs(pkt)
	in := x.inside.Load()
	if !ok || !in.has(dst) {
		return false, false
	}
	head, proto := 40, pkt[6]
	if dst.Is4() {
		head, proto = int(pkt[0]&15)*4, pkt[9]
	}
	if in.given == nil || proto != 6 && proto != 17 || len(pkt) < head+4 {
		return true, in.given == nil
	}
	return true, in.given[ending{proto == 17, netip.AddrPortFrom(dst, binary.BigEndian.Uint16(pkt[head+2:]))}]
}

// Inside is the node whose address inside a is.
func (x *Mesh) Inside(a netip.Addr) (id mesh.ID, ok bool) {
	id, ok = x.inside.Load().nodes[a]
	return id, ok
}

// FromHere takes a packet the adapter was given, if it is for another node or for what
// is behind one.
func (x *Mesh) FromHere(pkt []byte) bool {
	src, dst, ok := innerIPs(pkt)
	if !ok || !x.inside.Load().has(dst) {
		return false
	}
	proto := pkt[6] // IPv6's; behind other headers it is not looked for
	if dst.Is4() {
		proto = pkt[9]
	}
	switch e := x.engine.Load(); {
	case e == nil:
	case proto == 6 || proto == 17:
		e.Inject(pkt)
	case dst.Is4():
		if to, _, ok := x.holder(dst); ok {
			x.sendWhole(to, src, slices.Clone(pkt))
		}
	}
	return true
}

// nodesDialer opens what a program does at the node it is for.
type nodesDialer struct{ x *Mesh }

func (d nodesDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	to, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	id, behind, ok := d.x.holder(to.Addr())
	if !ok {
		return nil, fmt.Errorf("relay: %v is no node's", to.Addr())
	}
	what := addr
	if !behind {
		what = ":" + strconv.Itoa(int(to.Port()))
	}
	return d.x.Dial(ctx, id, network, what)
}

// Dial opens a connection to something a node has (asked.go), over TCP or UDP.
func (x *Mesh) Dial(ctx context.Context, to mesh.ID, network, what string) (net.Conn, error) {
	if network != "udp" {
		return x.Open(ctx, to, what)
	}
	s, err := x.Open(ctx, to, udpPrefix+what)
	if err != nil {
		return nil, err
	}
	return &datagrams{s: s.(datagramStream)}, nil
}

// holder is the node an address is reached by: of several that it is behind, the one the
// way to is the quickest.
func (x *Mesh) holder(a netip.Addr) (to mesh.ID, behind, ok bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	ids, behind := x.m.At(a)
	best := time.Duration(-1)
	for _, id := range ids {
		if x.near[id] == nil && ok {
			continue
		}
		way, _ := x.m.Way(x.m.Self(), id)
		if took := way.RTT; best < 0 || x.near[id] != nil && took < best {
			to, ok = id, true
			if x.near[id] != nil {
				best = took
			}
		}
	}
	return to, behind, ok
}

// Packets of no connection.
//
// What is neither TCP nor UDP -- a ping, mostly -- goes whole, as a datagram on one
// stream the two nodes have for that (whole), which the first to need it opens. The
// addresses in it are those inside, which every node reads the same; the adapter's own
// stands for this node's on this side of it.

const (
	wholeOnes  = "ip:" // what that stream is opened to
	wholeIdle  = 2 * time.Minute
	wholeQueue = 64
)

// sendWhole sends an IPv4 packet from src to a node, whose it is from then on.
func (x *Mesh) sendWhole(to mesh.ID, src netip.Addr, pkt []byte) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if me := x.m.Inside(x.m.Self()); src == x.Adapter.Addr {
		readdress(pkt[12:16], me, pkt)
	}
	out := x.whole[to]
	if out == nil {
		out = x.newWhole(to, func(ctx context.Context) (net.Conn, error) { return x.Open(ctx, to, wholeOnes) })
	}
	offer(out, pkt, "of no connection, for a node")
}

// newWhole is the queue of a stream for whole packets to a node, which open makes (mu).
func (x *Mesh) newWhole(to mesh.ID, open func(context.Context) (net.Conn, error)) chan []byte {
	out := make(chan []byte, wholeQueue)
	x.whole[to] = out
	go func() {
		defer func() {
			x.mu.Lock()
			defer x.mu.Unlock()
			if x.whole[to] == out {
				delete(x.whole, to)
			}
		}()
		ctx, cancel := context.WithTimeout(x.ctx, streamDialTimeout)
		c, err := open(ctx)
		cancel()
		if err != nil {
			return
		}
		defer c.Close()
		s, over := &datagrams{s: c.(datagramStream)}, make(chan struct{})
		var last lastly
		last.now()
		go func() {
			defer close(over)
			for {
				p, err := s.ReadDatagram()
				if err != nil {
					return
				}
				last.now()
				x.tookWhole(to, p)
			}
		}()
		idle := time.NewTimer(wholeIdle)
		defer idle.Stop()
		for {
			select {
			case p := <-out:
				last.now()
				if s.SendDatagram(p) == net.ErrClosed {
					return
				}
			case <-idle.C:
				left := wholeIdle - last.since()
				if left <= 0 {
					return
				}
				idle.Reset(left)
			case <-over:
				return
			case <-x.ctx.Done():
				return
			}
		}
	}()
	return out
}

// tookWhole takes a packet that a node sent whole: for this machine, or for what is
// beyond it. An answer to what this one asked is taken whatever else the node may have.
func (x *Mesh) tookWhole(from mesh.ID, pkt []byte) {
	src, dst, ok := innerIPs(pkt)
	if !ok || !dst.Is4() || !x.Adapter.Addr.IsValid() || pkt[9] == 6 || pkt[9] == 17 {
		return
	}
	x.mu.Lock()
	me, theirs := x.m.Inside(x.m.Self()), x.m.Inside(from)
	kind := mesh.OutOfIt
	switch {
	case dst == me:
		kind = mesh.ItsOwn
	case x.isBehind(dst):
		kind = mesh.BehindIt
	case !open(dst):
		ok = false
	}
	ok = ok && (src == theirs && x.m.May(from, kind, wholeOnes) || dst == me && isAnswer(pkt) && (src == theirs || !x.inside.Load().has(src)))
	x.mu.Unlock()
	if !ok {
		return
	}
	if dst == me {
		readdress(pkt[16:20], x.Adapter.Addr, pkt)
	}
	_ = x.Adapter.Write(pkt)
}

// isAnswer: an ICMP message that answers one, or says what became of a packet.
func isAnswer(pkt []byte) bool {
	hdr := int(pkt[0]&0x0f) * 4
	if pkt[9] != 1 || binary.BigEndian.Uint16(pkt[6:])&0x1fff != 0 || len(pkt) <= hdr {
		return false
	}
	kind := pkt[hdr]
	return kind == 0 || kind == 3 || kind == 11
}

// readdress puts an address in the place of one in an IPv4 packet's header, and has the
// header's checksum follow (RFC 1624). In a packet that is of neither TCP nor UDP
// nothing else covers it.
func readdress(at []byte, a netip.Addr, pkt []byte) {
	b := a.As4()
	sum := uint32(^binary.BigEndian.Uint16(pkt[10:]))
	for i := 0; i < 4; i += 2 {
		sum += uint32(^binary.BigEndian.Uint16(at[i:])) + uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	copy(at, b[:])
	binary.BigEndian.PutUint16(pkt[10:], ^uint16(sum))
}
