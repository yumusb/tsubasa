// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
)

// PortSet is a server's sockets when it listens on several ports, or at
// several addresses, as one.
//
// A flow through the network is the pair of its addresses and the pair of its
// ports, and routers that spread load choose its way by all four. A client
// with several sockets to a server's one port has as many flows, differing in
// one port. With several ports at the server a client's flow can differ in
// the other too, and (measured on a real path) it is the pair that decides:
// no local port and no far port was good with every partner.
//
// Any port takes handshakes and the packets of any session: a session is
// found by what its packets say, not by where they arrive. What the set adds
// is where an answer leaves from, which has to be the port the flow came to.
// So it remembers, for each client address and port, which of its sockets
// that flow reaches. A flow is taken at its word once a datagram of it has
// authenticated (confirm); before that, only for as long as no authenticated
// one says otherwise, which is what a handshake's answer needs and all that a
// forged source address can move.
//
// The address an answer leaves from is the same matter. A socket open to
// every address of a machine answers from the address its routes choose,
// which on a machine with several need not be the one the client sent to;
// and a client hears only the address it sent to. So where the address is
// left open, each address the machine would not choose of itself has a
// socket of its own beside the open one (localAddresses), and a flow is
// answered from the socket it came to: from that address.
//
// A flow that came to the first socket need not be remembered while none is:
// one not known is answered from the first. So a server whose clients all
// come to its first port, at the address it would answer from anyway, looks
// nothing up.
type PortSet struct {
	socks []*net.UDPConn // one for each port and address: answers leave from these
	twins []twin         // more at the same places, to read from (widen)
	own   int            // addresses with a socket of their own on each port

	mu    sync.RWMutex
	via   map[netip.AddrPort]portVia
	known atomic.Int32 // how many flows via holds
}

// twin is a further socket where socks[of] is, sharing what arrives there.
type twin struct {
	c  *net.UDPConn
	of int
}

type portVia struct {
	sock uint8
	sure bool  // an authenticated datagram came this way
	at   int64 // when last seen, Unix seconds, to within viaFresh
}

const (
	viaFresh = 30               // seconds between the updates of an entry's time
	viaLife  = 10 * time.Minute // an entry not seen for this long is dropped
)

// maxSocks is how many sockets a set counts (portVia.sock).
const maxSocks = 256

// ListenPorts listens as ListenUDP does, on one port or on a range of them
// given as HOST:FIRST-LAST; and where HOST leaves the address open, at each
// address localAddresses names besides. A range, or several addresses, is
// one wire to a server: see PortSet.
func ListenPorts(addr string, reusePort bool) (packetWire, error) {
	host, a, b, ranged, err := listenRange(addr)
	if err != nil {
		return nil, err
	}
	own := localAddresses(host)
	if !ranged {
		_, port, _ := net.SplitHostPort(addr)
		if a, _ = net.LookupPort("udp", port); a == 0 || len(own) == 0 {
			return ListenUDP(addr, reusePort) // any port, or the one socket: nothing to keep together
		}
		b = a
	}
	if (1+len(own))*(b-a+1) > maxSocks {
		own = nil // more than a set counts: the open sockets alone, as it was
	}
	set := &PortSet{via: make(map[netip.AddrPort]portVia), own: len(own)}
	for p := a; p <= b; p++ {
		port := strconv.Itoa(p)
		c, err := ListenUDP(net.JoinHostPort(host, port), reusePort)
		if err != nil {
			set.Close()
			return nil, err
		}
		set.socks = append(set.socks, c)
		if len(own) > 0 && !reusePort {
			// Bound alone, so that a second server on the port is refused
			// as it always was; then let share it with the sockets below.
			letShare(c)
		}
		for _, l := range own {
			// An address that cannot be had is the open socket's, as it was.
			if c, err := ListenUDP(net.JoinHostPort(l.String(), port), true); err == nil {
				set.socks = append(set.socks, c)
			}
		}
	}
	return set, nil
}

// localAddresses is the machine's addresses that get a socket of their own
// where host leaves the address open (an open socket takes both families,
// whichever it was written as): every address but the one of each family
// the machine sends from of its own choice, which the open socket answers
// from as it is. None where sockets cannot share a port (sharedBind).
//
// What stays as it was: an address the machine comes by later, and a client
// at the address of the machine's own choice that a nearer route than the
// default leads back to.
func localAddresses(host string) []netip.Addr {
	if !sharedBind {
		return nil
	}
	if ip, err := netip.ParseAddr(host); host != "" && (err != nil || !ip.IsUnspecified()) {
		return nil
	}
	ifa, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	return addressesBut(ifa, ownSource("udp4", "192.0.2.1:9"), ownSource("udp6", "[2001:db8::1]:9"))
}

// ownSource is the address the machine sends from to a place only its
// default route leads to: asked of its routes, and nothing is sent.
func ownSource(network, far string) netip.Addr {
	c, err := net.Dial(network, far)
	if err != nil {
		return netip.Addr{} // no way out for this family
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// addressesBut is the addresses among ifa that a far client can send to,
// but for own.
func addressesBut(ifa []net.Addr, own ...netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range ifa {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if ip = ip.Unmap(); !ok || !ip.IsGlobalUnicast() || slices.Contains(own, ip) {
			continue // loopback and link-local are answered as sent to
		}
		out = append(out, ip)
	}
	return out
}

// widen gives each of the set's sockets n-1 twins, for the kernel to spread
// what arrives there over (Config.Workers): as many as can be had.
func (p *PortSet) widen(n int) {
	for of, c := range p.socks {
		for i := 1; i < n; i++ {
			more, err := ListenUDP(c.LocalAddr().String(), true)
			if err != nil {
				break
			}
			p.twins = append(p.twins, twin{more, of})
		}
	}
}

// listenRange reads a listen address of one port, or of a range of them as
// HOST:FIRST-LAST; ranged says which.
func listenRange(addr string) (host string, first, last int, ranged bool, err error) {
	host, ports, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, 0, false, err
	}
	a, b, ranged := strings.Cut(ports, "-")
	if !ranged {
		return host, 0, 0, false, nil
	}
	first, err1 := strconv.Atoi(a)
	last, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil || first < 1 || last > 65535 || first > last {
		return "", 0, 0, false, fmt.Errorf("relay: listen %q: a range of ports is FIRST-LAST, each from 1 to 65535", addr)
	}
	if last-first+1 > frame.MaxPorts {
		return "", 0, 0, false, fmt.Errorf("relay: listen %q: %d ports, and a client is told of %d at most", addr, last-first+1, frame.MaxPorts)
	}
	return host, first, last, true, nil
}

// listeners is the set's sockets, each as a wire that reads its own socket
// and writes through the set.
func (p *PortSet) listeners() []packetWire {
	out := make([]packetWire, 0, len(p.socks)+len(p.twins))
	for i, c := range p.socks {
		out = append(out, &portSock{set: p, c: c, i: i})
	}
	for _, t := range p.twins {
		out = append(out, &portSock{set: p, c: t.c, i: t.of})
	}
	return out
}

// ports is the ports the set listens on.
func (p *PortSet) ports() []uint16 {
	var out []uint16
	for _, c := range p.socks {
		if port := uint16(c.LocalAddr().(*net.UDPAddr).Port); !slices.Contains(out, port) {
			out = append(out, port)
		}
	}
	return out
}

func flowKey(addr *net.UDPAddr) netip.AddrPort {
	ap := addr.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// note records which socket a flow came to. sure says a datagram of it has
// authenticated; one that has not moves nothing that one has.
func (p *PortSet) note(addr *net.UDPAddr, sock int, sure bool) {
	if sock == 0 && p.known.Load() == 0 {
		return // answered from the first, as any flow not known is
	}
	flow, now := flowKey(addr), time.Now().Unix()
	p.mu.RLock()
	v, ok := p.via[flow]
	p.mu.RUnlock()
	if ok && int(v.sock) == sock && (v.sure || !sure) && now-v.at < viaFresh {
		return // as it was
	}
	if ok && v.sure && !sure && int(v.sock) != sock {
		return // not on the word of a datagram that has proved nothing
	}
	p.mu.Lock()
	p.via[flow] = portVia{sock: uint8(sock), sure: sure || (ok && v.sure && int(v.sock) == sock), at: now}
	p.known.Store(int32(len(p.via)))
	p.mu.Unlock()
}

// sockFor is the socket that reaches a flow: the one it came to, or the first.
func (p *PortSet) sockFor(addr *net.UDPAddr) int {
	if p.known.Load() == 0 {
		return 0
	}
	p.mu.RLock()
	v, ok := p.via[flowKey(addr)]
	p.mu.RUnlock()
	if !ok {
		return 0
	}
	return int(v.sock)
}

// prune drops the flows not seen for viaLife.
func (p *PortSet) prune(now time.Time) {
	cut := now.Add(-viaLife).Unix()
	p.mu.Lock()
	for k, v := range p.via {
		if v.at < cut {
			delete(p.via, k)
		}
	}
	p.known.Store(int32(len(p.via)))
	p.mu.Unlock()
}

// ReadFromUDP reads the first socket: a server reads each through listeners.
func (p *PortSet) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	return p.socks[0].ReadFromUDP(b)
}

// WriteToUDP sends from the socket the flow at addr came to.
func (p *PortSet) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return p.socks[p.sockFor(addr)].WriteToUDP(b, addr)
}

func (p *PortSet) SetReadDeadline(t time.Time) error {
	var err error
	for _, c := range p.all() {
		if e := c.SetReadDeadline(t); e != nil && err == nil {
			err = e
		}
	}
	return err
}

func (p *PortSet) all() []*net.UDPConn {
	out := slices.Clone(p.socks)
	for _, t := range p.twins {
		out = append(out, t.c)
	}
	return out
}

func (p *PortSet) LocalAddr() net.Addr { return p.socks[0].LocalAddr() }

func (p *PortSet) Close() error {
	var err error
	for _, c := range p.all() {
		if e := c.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

// portSock is one socket of a set, as the wire a receive loop reads: c, and
// what comes to it is answered from the set's socket i.
type portSock struct {
	set *PortSet
	c   *net.UDPConn
	i   int
}

func (s *portSock) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, addr, err := s.c.ReadFromUDP(b)
	if err == nil {
		s.set.note(addr, s.i, false)
	}
	return n, addr, err
}

func (s *portSock) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return s.set.WriteToUDP(b, addr)
}
func (s *portSock) SetReadDeadline(t time.Time) error { return s.c.SetReadDeadline(t) }
func (s *portSock) LocalAddr() net.Addr               { return s.c.LocalAddr() }
func (s *portSock) Close() error                      { return nil } // the set's to close

// confirm takes a flow at its word: a datagram of it, read from this socket,
// has authenticated.
func (s *portSock) confirm(addr *net.UDPAddr) { s.set.note(addr, s.i, true) }
