// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/faketcp"
	"github.com/AFK-in-RL/tsubasa/internal/sitestack"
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

// calibratedMaxWire adjusts a calibration result (measured on calFakeTCP's wire)
// for the wire the fresh session actually uses, so the datagram stays within the
// path MTU after a transport switch. Without this, a UDP-measured calMaxW replayed
// onto a fake-TCP session is 12 B too large (fragments on a tight MTU), and a
// fake-TCP-measured one replayed onto UDP needlessly wastes 12 B.
func calibratedMaxWire(calMaxW int, calFakeTCP, curFakeTCP bool) int {
	w := calMaxW
	if calFakeTCP {
		w += fakeTCPWireOverhead // undo the trim baked into the fake-TCP measurement
	}
	if curFakeTCP {
		w -= fakeTCPWireOverhead // re-apply it for this session's fake-TCP wire
	}
	return w
}

func randU32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("faketcp: random bytes: " + err.Error())
	}
	return binary.BigEndian.Uint32(b[:])
}

// ephemeralPort picks a high source port for the client's fake-TCP flow.
func ephemeralPort() uint16 { return 0x8000 | uint16(randU32()&0x7fff) }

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
// the route to it and a random source port; isn is from Config.synISN.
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
	return faketcp.Dial(lip.Unmap(), ephemeralPort(), toAddrPort(server), isn, timeout)
}

// faketcpServerConn adapts a faketcp.WirePacketConn (netip.AddrPort-addressed) to
// the packetWire the Server uses (*net.UDPAddr-addressed).
type faketcpServerConn struct {
	l           faketcp.WirePacketConn
	first, last int // the ports it listens on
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
	return n, toUDPAddr(ap), nil
}

func (f *faketcpServerConn) WriteToUDP(b []byte, a *net.UDPAddr) (int, error) {
	return f.l.WriteTo(b, toAddrPort(a))
}

func (f *faketcpServerConn) SetReadDeadline(t time.Time) error { return f.l.SetReadDeadline(t) }
func (f *faketcpServerConn) LocalAddr() net.Addr               { return &net.UDPAddr{Port: f.first} }
func (f *faketcpServerConn) Close() error                      { return f.l.Close() }

// toSite hands a stranger's fake-TCP packets, under a look, to a stack made at
// the first of them that answers as the site would and carries the flow there
// (sitestack), its packets marked as a Linux server's (faketcp.LinuxLook).
func (s *Server) toSite(ft *faketcpServerConn) func([]byte) {
	return func(raw []byte) {
		s.siteMu.Lock()
		if s.site == nil && !s.siteDone {
			face := faketcp.NewLinuxLook()
			st, err := sitestack.New(s.cfg.LookTarget, func(p []byte) error { return ft.sendRaw(face.Out(p)) })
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

// sendRaw puts a whole IPv4 packet on the listener's wire.
func (f *faketcpServerConn) sendRaw(pkt []byte) error {
	if a, ok := f.l.(admitter); ok {
		return a.SendRaw(pkt)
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
// to NewTunServer / NewMultiTunServer in place of a UDP socket.
func ListenFakeTCP(addr string) (packetWire, error) {
	host, first, last, ranged, err := listenRange(normalizeListen(addr))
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
	l, err := faketcp.ListenPorts(uint16(first), uint16(last), randU32())
	if err != nil {
		return nil, err
	}
	return &faketcpServerConn{l: l, first: first, last: last}, nil
}

func parseFakeTCPListenAddr(addr string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(normalizeListen(addr))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: %w", addr, err)
	}
	if !ap.Addr().Is4() {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: IPv4 only", addr)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("faketcp: listen addr %q: port 0 is not supported", addr)
	}
	return ap, nil
}

// RunDualUDPFakeTCPServer serves VPN clients over BOTH a UDP socket and a fake-TCP
// listener at once, sharing one TUN through a single demultiplexing hub — so a
// transport=auto client can move between UDP and fake-TCP at the *same* exit.
// Each client needs a distinct inner address; when a client makes its session
// again on the other wire, the hub re-homes its inner address onto the new
// session, so replies follow it. Returns when ctx is cancelled.
func RunDualUDPFakeTCPServer(ctx context.Context, udp, ftcp packetWire, dev tunDevice, cfg Config) error {
	hub := newTunHub(dev)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go hub.run(runCtx)
	udpCfg := cfg
	udpCfg.Transport = "udp"
	ftCfg := cfg
	ftCfg.Transport = "faketcp"
	udpSrv := newMultiTunServerHub(udp, hub, udpCfg)
	ftSrv := newMultiTunServerHub(ftcp, hub, ftCfg)
	alsoCarried(runCtx, hub, udpCfg)
	return runServerPair(runCtx, "UDP", udpSrv.Run, "fake-TCP", ftSrv.Run)
}

// ListenWire opens the server wire for the given transport: a UDP socket
// ("" / "udp") or a fake-TCP listener ("faketcp"). Both satisfy the Server's
// socket. reusePort asks for SO_REUSEPORT on the UDP socket so Config.Workers > 1
// can open sibling receive sockets (Linux); it is ignored for fake-TCP. (The dual UDP+TCP server needs a concrete *net.UDPConn — use ListenUDP
// directly for that.)
func ListenWire(addr, transport string, reusePort bool) (packetWire, error) {
	if transport == "faketcp" {
		return ListenFakeTCP(addr)
	}
	return ListenPorts(addr, reusePort) // one port, or a range of them
}

// normalizeListen turns a ":port" or "host:port" listen string into a parseable
// AddrPort (":443" -> "0.0.0.0:443").
func normalizeListen(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return "0.0.0.0" + addr
	}
	return addr
}
