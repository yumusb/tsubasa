// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/faketcp"
	"github.com/AFK-in-RL/tsubasa/internal/sitestack"
	"github.com/AFK-in-RL/tsubasa/link"
)

// This file plugs the fake-TCP wire (internal/faketcp) into the relay's UDP-style
// datagram path: a client dials it as a wireConn, a server adapts its per-peer
// listener to the packetWire the Server reads/writes. The transport is selected by
// Config.Transport == "faketcp"; everything above (FEC, window shaping, the
// resequencer) is unchanged — fake-TCP only changes how a datagram reaches the wire.

// fakeTCPWireOverhead is how many more bytes fake-TCP's IP+TCP framing (40) costs
// over IP+UDP (28). The client trims MaxWire by this so a fake-TCP datagram stays
// within the same path MTU a UDP datagram would.
const fakeTCPWireOverhead = 12

func (c Config) linkConfig() Config {
	if c.Transport == "faketcp" {
		c.MaxWire -= fakeTCPWireOverhead
	}
	return c
}

// ipv6More is how much longer an IP header is over IPv6. A datagram is as much shorter
// there. As long as over IPv4 it came to the 1500 bytes of an Ethernet frame, and a line
// that goes over PPPoE, as many at home do, passes 1492: nothing of full length arrived
// until the ends had found that out, two seconds of a download.
const ipv6More = 20

// overIPv6 says whether what goes to a goes over IPv6.
func overIPv6(a netip.AddrPort) bool { return a.Addr().Unmap().Is6() }

// overIPv6 says whether a session with the server at addr goes over IPv6, or may come to.
func (c Config) overIPv6(addr *net.UDPAddr) bool {
	return overIPv6(placeAt(addr)) || slices.ContainsFunc(c.also(addr), overIPv6)
}

// on is c for a wire of one kind where c.Transport is auto: under TCP headers,
// or not.
func (c Config) on(underTCP bool) Config {
	if c.Transport == "auto" {
		c.auto = true
		if c.Transport = "udp"; underTCP {
			c.Transport = "faketcp"
		}
	}
	return c
}

// size gives l, and its server, the sizes the path was calibrated to or those
// it was configured with, less what IPv6 takes, and TCP headers while a path is under them.
func (c *Client) size(l *link.Link, tun wireConn, underTCP bool) {
	c.mu.Lock()
	win, most := c.cfg.Win, c.cfg.MaxWire
	if c.shorter {
		most -= ipv6More
	}
	if c.haveCalib {
		win, most = c.calWin, c.calMaxW
	}
	c.mu.Unlock()
	if underTCP {
		most -= fakeTCPWireOverhead
	}
	if err := l.SetWindow(win, most); err != nil {
		c.cfg.logf("self-shape rejected: %v", err)
	}
	if tun != nil {
		tellTo(tun, l.EncodeShapeCfg(win, most))
	}
}

func randU32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("faketcp: random bytes: " + err.Error())
	}
	return binary.BigEndian.Uint32(b[:])
}

func toAddrPort(a *net.UDPAddr) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(a.IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(a.Port))
}

func toUDPAddr(ap netip.AddrPort) *net.UDPAddr {
	return &net.UDPAddr{IP: ap.Addr().AsSlice(), Port: int(ap.Port())}
}

// dialFakeTCPWire is dialFakeTCP: a variable, so that a test can give a wire of
// its own where raw sockets are not to be had.
var dialFakeTCPWire = dialFakeTCP

// dialFakeTCP brings up a client fake-TCP wire to server from the source IP of
// the route to it; isn is from Config.synISN.
func dialFakeTCP(server *net.UDPAddr, timeout time.Duration, isn uint32) (wireConn, error) {
	probe, err := net.Dial("udp", server.String()) // no packet sent; just resolves the source IP
	if err != nil {
		return nil, fmt.Errorf("faketcp: route to %v: %w", server, err)
	}
	local := probe.LocalAddr().(*net.UDPAddr)
	_ = probe.Close()
	lip, ok := netip.AddrFromSlice(local.IP)
	if !ok {
		return nil, fmt.Errorf("faketcp: bad local ip %v", local.IP)
	}
	return faketcp.Dial(lip.Unmap(), 0, toAddrPort(server), isn, timeout)
}

// faketcpServerConn adapts a faketcp.WirePacketConn (netip.AddrPort-addressed) to
// the packetWire the Server uses (*net.UDPAddr-addressed).
type faketcpServerConn struct {
	l           faketcp.WirePacketConn
	first, last int  // the ports it listens on
	six         bool // over IPv6

	// Whom the last datagram was from: so is the next, as a rule. One goroutine reads at a time.
	from netip.AddrPort
	addr *net.UDPAddr
}

// ports is the ports the listener takes flows on, as a server tells a client.
func (f *faketcpServerConn) ports() []uint16 {
	out := make([]uint16, 0, f.last-f.first+1)
	for p := f.first; p <= f.last; p++ {
		out = append(out, uint16(p))
	}
	return out
}

func (f *faketcpServerConn) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, ap, err := f.l.ReadFrom(b)
	if err != nil {
		return n, nil, err
	}
	if f.addr == nil || ap != f.from {
		f.from, f.addr = ap, toUDPAddr(ap)
	}
	return n, f.addr, nil
}

func (f *faketcpServerConn) WriteToUDP(b []byte, a *net.UDPAddr) (int, error) {
	return f.l.WriteTo(b, toAddrPort(a))
}

func (f *faketcpServerConn) SetReadDeadline(t time.Time) error { return f.l.SetReadDeadline(t) }
func (f *faketcpServerConn) LocalAddr() net.Addr               { return &net.UDPAddr{Port: f.first} }
func (f *faketcpServerConn) Close() error                      { return f.l.Close() }

// toSite hands a stranger's fake-TCP packet, under a look, to a stack made at
// the first of them that answers as the site would and carries the flow there
// (sitestack), its packets marked as a Linux server's (faketcp.LinuxLook).
func (s *Server) toSite(raw []byte) {
	s.siteMu.Lock()
	if s.site == nil && !s.siteDone {
		face := faketcp.NewLinuxLook()
		st, err := sitestack.New(s.cfg.LookTarget, func(p []byte) error { return s.toStranger(face.Out(p)) })
		if err != nil {
			s.siteDone = true // said once; strangers then find the port closed
			s.siteMu.Unlock()
			s.cfg.logf("server: strangers' fake-TCP flows cannot be carried to %s: %v", s.cfg.LookTarget, err)
			return
		}
		s.site = st
		s.cfg.logf("server: strangers' fake-TCP flows are carried to %s", s.cfg.LookTarget)
	}
	st := s.site
	s.siteMu.Unlock()
	if st != nil {
		st.Inject(raw)
	}
}

// closeSite ends the strangers' stack, and stops another being made.
func (s *Server) closeSite() {
	s.siteMu.Lock()
	st := s.site
	s.site, s.siteDone = nil, true
	s.siteMu.Unlock()
	if st != nil {
		st.Close()
	}
}

// toStranger puts a whole IP packet on the wire of its address family.
func (s *Server) toStranger(pkt []byte) error {
	for _, f := range s.fakes {
		if a, ok := f.l.(admitter); ok && f.six == (pkt[0]>>4 == 6) {
			return a.SendRaw(pkt)
		}
	}
	return faketcp.ErrUnsupported
}

// admitter is a fake-TCP listener that can be told whose SYNs it answers, and
// send what answers a stranger (faketcp.Listener on Linux).
type admitter interface {
	Admit(admit func(isn uint32, from netip.AddrPort) bool, stranger func(raw []byte))
	SendRaw(pkt []byte) error
}

// admit has the listener, where it can be told, answer as its own only the
// SYNs gate admits; the rest go to stranger.
func (f *faketcpServerConn) admit(gate *synGate, stranger func(raw []byte)) {
	if a, ok := f.l.(admitter); ok {
		a.Admit(func(isn uint32, from netip.AddrPort) bool { return gate.admit(isn, from, time.Now()) }, stranger)
	}
}

// ListenFakeTCP opens a fake-TCP server wire on addr (host:port, or
// host:first-last for a range of ports, as ListenPorts takes), ready to pass
// to NewTunServer / NewMultiTunServer in place of a UDP socket. It is over IPv4 and
// IPv6 where the host leaves that open, as a UDP socket is.
func ListenFakeTCP(addr string) (packetWire, error) {
	host, first, last, ranged, err := listenRange(addr)
	if err != nil {
		return nil, fmt.Errorf("faketcp: %w", err)
	}
	if ranged {
		addr = net.JoinHostPort(host, strconv.Itoa(first))
	}
	ap, err := parseFakeTCPListenAddr(addr)
	if err != nil {
		return nil, err
	}
	if !ranged {
		first, last = int(ap.Port()), int(ap.Port())
	}
	set := &PortSet{via: make(map[netip.AddrPort]portVia)}
	for _, six := range []bool{false, true} {
		open := ap.Addr().IsUnspecified()
		if !open && six != ap.Addr().Is6() {
			continue
		}
		l, err := faketcp.ListenPorts(uint16(first), uint16(last), randU32(), six)
		if err != nil && open && six {
			break // a host without IPv6
		}
		if err != nil {
			return nil, err
		}
		set.fakes = append(set.fakes, &faketcpServerConn{l: l, first: first, last: last, six: six})
	}
	if len(set.fakes) == 1 {
		return set.fakes[0], nil
	}
	return set, nil
}

func parseFakeTCPListenAddr(addr string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(normalizeListen(addr))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: %w", addr, err)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: port 0 is not supported", addr)
	}
	return ap, nil
}

// ListenWire opens the server wire for the given transport: a UDP socket ("" /
// "udp"), a fake-TCP listener ("faketcp"), or both on the same ports as one
// ("auto"). reusePort asks for SO_REUSEPORT on the UDP socket so Config.Workers
// > 1 can open sibling receive sockets (Linux); it is ignored for fake-TCP.
func ListenWire(addr, transport string, reusePort bool) (packetWire, error) {
	if transport == "faketcp" {
		return ListenFakeTCP(addr)
	}
	udp, err := ListenPorts(addr, reusePort) // one port, or a range of them
	if err != nil || transport != "auto" {
		return udp, err
	}
	fake, err := ListenFakeTCP(addr)
	if err != nil {
		udp.Close()
		return nil, err
	}
	return JoinFakeTCP(udp, fake), nil
}

// normalizeListen turns a ":port" or "host:port" listen string into a parseable
// AddrPort (":443" -> "0.0.0.0:443").
func normalizeListen(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return "0.0.0.0" + addr
	}
	return addr
}
