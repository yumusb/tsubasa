// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/rand"
	"maps"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/deadline"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/mesh"
)

// Two nodes behind routers of their own, meeting.
//
// Such a router lets in what comes from where something has just gone, to the
// port that went from, and nothing else. So a node that nobody can send to first
// goes to the others from one socket, its door: the one its server reads. The
// router shows it to all of them at one address and port, each tells it what that
// is (link.SayFrom), and it says so in its word, with its IPv6 address, which no
// router changes. Two that have their session by way of a third then send to each
// other's doors, both at once: what either sends opens its own router to the
// other. For the one that made the session that is one more way to try, held as
// the others are (Config.further); the other sends something now and then while
// the session is in use and has no path of its own (opens).
//
// A router that shows one socket at another port to each it sends to cannot be met
// so: the node then says nothing of where it is seen, and stays by way of others.
//
// Behind one router two go to each other on the network there, also where one of them can
// be sent to from outside, its router forwarding a port: the way out and in again is the
// longer one, where there is one at all.

// lateDoor is the wire of a node that is no server: nothing until it is opened,
// which it is when there is somebody to meet and not before, for a system may ask
// the person at the screen about a socket anyone can send to.
type lateDoor struct {
	deadline deadline.Deadline
	opened   chan struct{}
	c        atomic.Pointer[net.UDPConn]

	mu   sync.Mutex
	here net.IP         // where this machine went out from when it was opened
	to   netip.AddrPort // on its way there
	port int            // as it was asked for
	shut bool
}

// open opens the door, on the way this machine goes to to by; to a port that its
// router forwards, if that is not 0. A door opened where this machine is no longer
// is opened anew: a socket is bound to the way out there was.
func (d *lateDoor) open(cfg Config, to netip.AddrPort, port int) error {
	here, _, err := cfg.wayOut(net.UDPAddrFromAddrPort(to))
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	was := d.c.Load()
	if d.shut || was != nil && isHere(d.here) && (port == 0 || port == was.LocalAddr().(*net.UDPAddr).Port) {
		return nil
	}
	lc := net.ListenConfig{}
	if cfg.Control != nil {
		lc.Control = func(network, _ string, c syscall.RawConn) error { return cfg.Control(network, to.String(), c) }
	}
	at := "" // any address there is, of either family
	if here.IsLoopback() {
		at = here.String()
	}
	pc, err := lc.ListenPacket(context.Background(), "udp", net.JoinHostPort(at, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	c := pc.(*net.UDPConn)
	setUDPBuffers(c)
	if !marksItself {
		uncut(c, false)
	}
	d.here, d.to, d.port = here, to, port
	d.c.Store(c)
	select {
	case <-d.deadline.Passed(): // moved while there was another
		_ = c.SetReadDeadline(time.Now())
	default:
	}
	if was != nil {
		return was.Close()
	}
	close(d.opened)
	return nil
}

// follows opens the door anew if this machine goes out from elsewhere now, and says whether
// it did: what others had made with this node goes to where it was.
func (d *lateDoor) follows(cfg Config) bool {
	d.mu.Lock()
	here, to, port := d.here, d.to, d.port
	d.mu.Unlock()
	return here != nil && !isHere(here) && d.open(cfg, to, port) == nil
}

// isHere says whether ip is one of this machine's addresses.
func isHere(ip net.IP) bool {
	addrs, err := net.InterfaceAddrs()
	return err != nil || slices.ContainsFunc(addrs, func(a net.Addr) bool {
		n, ok := a.(*net.IPNet)
		return ok && n.IP.Equal(ip)
	})
}

func (d *lateDoor) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	select {
	case <-d.opened:
	case <-d.deadline.Passed():
		return 0, nil, os.ErrDeadlineExceeded
	}
	for {
		c := d.c.Load()
		if n, a, err := c.ReadFromUDP(b); err == nil || c == d.c.Load() {
			return n, a, err
		}
	}
}

func (d *lateDoor) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if c := d.c.Load(); c != nil {
		return c.WriteToUDP(b, addr)
	}
	return 0, net.ErrClosed
}

func (d *lateDoor) SetReadDeadline(t time.Time) error {
	d.deadline.Set(t)
	if c := d.c.Load(); c != nil {
		return c.SetReadDeadline(t)
	}
	return nil
}

func (d *lateDoor) LocalAddr() net.Addr {
	if c := d.c.Load(); c != nil {
		return c.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (d *lateDoor) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.shut = true
	if c := d.c.Load(); c != nil {
		return c.Close()
	}
	return nil
}

// aim has the door ready for what goes to to.
func (x *Mesh) aim(to netip.AddrPort) error {
	if d, ok := x.server.conn.(*lateDoor); ok {
		return d.open(x.cfg, to, 0)
	}
	return nil
}

// doorConn is a client's wire from the door to one address.
type doorConn struct {
	chanConn
	x    *Mesh
	to   *net.UDPAddr
	veil *obfs.Obfuscator // the node's there
}

// fromDoor is a wire from the door to addr, for a session under psk.
func (x *Mesh) fromDoor(addr *net.UDPAddr, psk []byte) (wireConn, error) {
	to := flowKey(addr)
	if err := x.aim(to); err != nil {
		return nil, err
	}
	c := &doorConn{chanConn{in: make(chan []byte, carryQueue), closed: make(chan struct{})}, x, addr, obfs.New(psk, obfs.ModeTLS)}
	x.wmu.Lock()
	x.setDoors(to, append(slices.Clone((*x.doors.Load())[to]), c))
	x.wmu.Unlock()
	return c, nil
}

// setDoors makes conns the wires from the door to an address (wmu).
func (x *Mesh) setDoors(to netip.AddrPort, conns []*doorConn) {
	all := maps.Clone(*x.doors.Load())
	if all[to] = conns; len(conns) == 0 {
		delete(all, to)
	}
	x.doors.Store(&all)
}

func (c *doorConn) Write(b []byte) (int, error) { return c.x.server.conn.WriteToUDP(b, c.to) }

func (c *doorConn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.x.wmu.Lock()
		to := flowKey(c.to)
		c.x.setDoors(to, slices.DeleteFunc(slices.Clone((*c.x.doors.Load())[to]), func(o *doorConn) bool { return o == c }))
		c.x.wmu.Unlock()
	})
	return nil
}

// atDoor takes a datagram the server has read that is for a session of this node's
// own making. One of a session the server has, or that would begin one, is not.
func (x *Mesh) atDoor(pkt []byte, addr *net.UDPAddr) bool {
	doors := *x.doors.Load()
	if len(doors) == 0 {
		return false
	}
	conns := doors[flowKey(addr)]
	if len(conns) == 0 {
		return false
	}
	for _, veil := range [...]wireShaper{conns[0].veil, conns[0].veil.Short()} {
		if sid, ok := veil.PeekSID(pkt); ok {
			x.server.mu.Lock()
			its := sid == 0 || x.server.sessions[sid] != nil
			x.server.mu.Unlock()
			if its {
				return false
			}
		}
	}
	for _, c := range conns { // of an old session and a new one: the other makes nothing of it
		offer(c.in, append([]byte(nil), pkt...), "for a session from this node's door")
	}
	return true
}

// reach says where this node is reached, as it stands: where anyone can send to it,
// or, if that is nowhere, its door, as the others see it; and in either case, if it has
// another address on the network it is on, as those behind the same router can.
func (x *Mesh) reach(now time.Time) {
	place := slices.Clip(x.at)
	near, _ := x.atHome(false)
	if len(place) == 0 && len(x.m.Node(x.m.Self()).Cert.At) == 0 {
		seen, ok := agreed(x.seen)
		if len(x.seen) == 0 && x.seenAt.IsValid() {
			seen, ok = x.seenAt, true
		}
		if ok {
			place = append(place, mesh.Place{Addr: seen, Seen: true})
			if near.IsValid() && near.Addr() != seen.Addr() {
				place = append(place, mesh.Place{Addr: near, Near: true})
			}
		}
		if at, ok := x.atHome(true); ok {
			place = append(place, mesh.Place{Addr: at, Seen: true})
		}
	} else if near.IsValid() && !open(near.Addr()) && !near.Addr().IsLoopback() {
		place = append(place, mesh.Place{Addr: near, Near: true})
	}
	if !slices.Equal(place, x.place) {
		x.place = place
		x.m.Reached(place, now)
	}
}

// agreed is where most of those who see a door say that it is, if more than one says
// that or nobody anything else. Those on this side of the router, who see it where
// only they can, have no say if there are others.
func agreed(seen map[mesh.ID]netip.AddrPort) (at netip.AddrPort, ok bool) {
	outside := false
	for _, a := range seen {
		outside = outside || open(a.Addr())
	}
	say := map[netip.AddrPort]int{}
	for _, a := range seen {
		if open(a.Addr()) || !outside {
			say[a]++
		}
	}
	for a, n := range say {
		if n > say[at] || n == say[at] && a.Compare(at) < 0 {
			at = a
		}
	}
	return at, say[at] > 1 || len(say) == 1
}

// opens is where something is to be sent now to have this node's router let in the
// nodes that try to meet it: those whose session is theirs to make, is in use, and
// goes by way of others alone. It says when more is.
func (x *Mesh) opens(now time.Time) (to []netip.AddrPort, next time.Time) {
	for id, n := range x.near {
		s := n.spoken()
		if _, straight := s.link.Direct(); s.mine || straight || !s.link.Busy() {
			continue
		}
		at := n.opened.Add(openEvery)
		if !now.Before(at) {
			n.opened, at = now, now.Add(openEvery)
			to = append(to, x.meet(id)...)
		}
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	return to, next
}

// openEvery is how often a router is had let another node in, which it does for
// half a minute at the least.
const openEvery = 10 * time.Second

// knock rings a doorbell nobody answers, to open this side's router to a: what it sends
// is too short to be anything of ours, and is passed over where it arrives.
func (x *Mesh) knock(a netip.AddrPort) {
	if x.aim(a) != nil {
		return // there is no way there from here
	}
	b := make([]byte, 8+mrand.IntN(9))
	_, _ = rand.Read(b)
	_, _ = x.server.conn.WriteToUDP(b, net.UDPAddrFromAddrPort(a))
}

// meet is where a node that cannot be sent to first may be met: at its door as
// others see it; and any, if this node seems to be behind the same router, on the
// network there. (Two may share an address and no network: a provider's router
// stands before those of many homes.)
func (x *Mesh) meet(id mesh.ID) (at []netip.AddrPort) {
	n := x.m.Node(id)
	reached := len(reachedAt(n)) > 0
	mine := outside(x.m.Node(x.m.Self()))
	for _, a := range x.from {
		mine = append(mine, a)
	}
	if x.seenAt.IsValid() {
		mine = append(mine, x.seenAt.Addr())
	}
	same := slices.ContainsFunc(outside(n), func(a netip.Addr) bool { return slices.Contains(mine, a) })
	for _, p := range n.Said.At {
		if p.Seen && !reached || p.Near && same {
			at = append(at, p.Addr)
		}
	}
	for _, p := range x.foundAt(id) {
		if (!p.Near || behindOne(x.foundAt(id), mine)) && !slices.Contains(at, p.Addr) {
			at = append(at, p.Addr)
		}
	}
	return at
}

// behindOne says whether places are of a machine that has one of the addresses in mine outside too.
func behindOne(at []mesh.Place, mine []netip.Addr) bool {
	return slices.ContainsFunc(at, func(p mesh.Place) bool { return !p.Near && slices.Contains(mine, p.Addr.Addr()) })
}

// outside is the addresses that a node has outside, its own or its router's.
func outside(n mesh.Node) (at []netip.Addr) {
	for _, a := range n.Cert.At {
		at = append(at, a.Addr())
	}
	for _, p := range n.Said.At {
		if !p.Near {
			at = append(at, p.Addr.Addr())
		}
	}
	return at
}

// meets says that a is where the node a client is for is to be met.
func (c Config) meets(a netip.AddrPort) bool {
	if c.Mesh == nil {
		return false
	}
	c.Mesh.mu.Lock()
	defer c.Mesh.mu.Unlock()
	return slices.Contains(c.Mesh.meet(c.node), a)
}
