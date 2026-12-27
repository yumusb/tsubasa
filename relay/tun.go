// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/tun"
)

// tunApp is the VPN-mode application side of a Client: a TUN device. ReadPacket /
// WritePacket carry raw IP packets to/from the kernel, so a whole IP flow (TCP,
// UDP, ICMP) rides the tunnel. The inner TCP keeps its own end-to-end retransmit
// while tsubasa stays unreliable (FEC, no retransmit) -- TCP over a FEC-improved
// lossy link, no TCP-over-TCP meltdown.
type tunApp struct {
	dev *tun.Device
	buf []byte
	v6  *tun.Refuser6 // non-nil: IPv6 is refused here, not tunnelled (Config.BlockIPv6)

	inner   []netip.Prefix        // Config.Inner
	servers func(netip.Addr) bool // Config.Servers
}

func (t *tunApp) ReadPacket() ([]byte, error) {
	if t.buf == nil {
		t.buf = make([]byte, maxDatagram)
	}
	for {
		n, err := t.dev.Read(t.buf)
		if err != nil {
			return nil, woken(t.dev, err)
		}
		if t.v6 != nil && n > 0 && t.buf[0]>>4 == 6 {
			if reply := t.v6.Refuse(t.buf[:n], time.Now()); reply != nil {
				_, _ = t.dev.Write(reply)
			}
			continue
		}
		if !linkTalk(t.buf[:n]) && !t.forServer(t.buf[:n]) {
			return t.buf[:n], nil
		}
	}
}

// forServer is whether a packet out of the adapter is for one of the tunnel's servers, and not
// from the adapter's own address: from there it is a program's, that the routes let in.
func (t *tunApp) forServer(p []byte) bool {
	if t.servers == nil {
		return false
	}
	var from, to netip.Addr
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		from, to = netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
	case len(p) >= 40 && p[0]>>4 == 6:
		from, to = netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40]))
	default:
		return false
	}
	return !slices.ContainsFunc(t.inner, func(own netip.Prefix) bool { return own.Addr() == from }) && t.servers(to)
}

// WakeRead ends the wait of a ReadPacket under way.
func (t *tunApp) WakeRead() { _ = t.dev.SetReadDeadline(time.Now()) }

// TunPacketIO is dev as a client's application side, as cfg has it: its
// Router sees every packet, and with BlockIPv6 its IPv6 is refused there.
func TunPacketIO(dev *tun.Device, cfg Config) PacketIO {
	app := newTunApp(dev, cfg)
	if cfg.Router != nil {
		return &routedApp{inner: app, r: cfg.Router}
	}
	return app
}

// newTunApp is the TUN application side for cfg.
func newTunApp(dev *tun.Device, cfg Config) *tunApp {
	t := &tunApp{dev: dev, inner: cfg.Inner, servers: cfg.Servers}
	if cfg.BlockIPv6 {
		t.v6 = &tun.Refuser6{}
	}
	return t
}

func (t *tunApp) WritePacket(pkt []byte) error { _, err := t.dev.Write(pkt); return err }
func (t *tunApp) Close() error                 { return t.dev.Close() }

// routedApp wraps a tunApp with a PacketRouter for per-app routing. On read it
// asks the router how to handle each packet, skipping packets it diverts
// out-of-band (direct flows) and tunnelling the rest; on write it lets the
// router undo any rewrite (DNS steering) before the packet reaches the TUN.
// Used only when Config.Router is set — otherwise the bare tunApp is used and
// the path is identical to before.
type routedApp struct {
	inner *tunApp
	r     PacketRouter
}

func (a *routedApp) ReadPacket() ([]byte, error) {
	for {
		pkt, err := a.inner.ReadPacket()
		if err != nil {
			return nil, err // includes errUpTimeout — propagate so the loop re-checks ctx
		}
		if a.r.RouteOutbound(pkt) {
			return pkt, nil
		}
		// Handled out-of-band (e.g. sent out the physical NIC); read the next.
	}
}

func (a *routedApp) WritePacket(pkt []byte) error {
	if !a.r.RouteInbound(pkt) {
		return nil // the router has it
	}
	return a.inner.WritePacket(pkt)
}

func (a *routedApp) Close() error { return a.inner.Close() }
func (a *routedApp) WakeRead()    { a.inner.WakeRead() }

// NewTunClientVia is NewTunClient for a client that reaches its server through
// a chain of relays which carries its session (NewCarriedClientVia).
func NewTunClientVia(dev *tun.Device, relays []*net.UDPAddr, hop, cfg Config, keepalive time.Duration) *Client {
	return NewCarriedClientVia(TunPacketIO(dev, cfg), relays, hop, cfg, keepalive)
}

// NewTunClient is a VPN-mode client: it reads/writes IP packets on dev (instead
// of a local UDP socket) and tunnels them to the server(s). Handshake,
// calibration, FEC, CC, multi-route failover and the scorecard are all identical
// to NewClient -- only the application side differs.
func NewTunClient(dev *tun.Device, servers []*net.UDPAddr, cfg Config, keepalive time.Duration) *Client {
	return &Client{app: TunPacketIO(dev, cfg), servers: cloneServers(servers), cfg: cfg, keepalive: keepalive, obf: cfg.newObf(), silence: make(chan *link.Link, 1)}
}

// tunUpstream is the VPN-mode server upstream (an upConn): decoded client IP
// packets are written to the TUN device (the kernel then routes/NATs them out),
// and reply packets are read back. Close is a no-op -- the device is owned by the
// caller for the server's lifetime.
type tunUpstream struct {
	dev *tun.Device
	buf []byte
}

func (t *tunUpstream) WriteApp(app []byte) error { _, err := t.dev.Write(app); return err }

func (t *tunUpstream) ReadApp() ([]byte, error) {
	if t.buf == nil {
		t.buf = make([]byte, maxDatagram)
	}
	for {
		n, err := t.dev.Read(t.buf)
		if err != nil {
			return nil, woken(t.dev, err)
		}
		if !linkTalk(t.buf[:n]) {
			return t.buf[:n], nil
		}
	}
}

// linkTalk reports whether an IPv6 packet is what a system says to a link of its own accord: that it
// looks for a router, again and again, and which groups it is in. At the tunnel's other end is
// neither a router nor anybody who asked.
func linkTalk(p []byte) bool {
	const icmp6, options, at = 58, 0, 40
	if len(p) <= at || p[0]>>4 != 6 || p[24] != 0xff {
		return false
	}
	if p[6] == icmp6 {
		return p[at] == 133
	}
	// Of groups it says behind eight bytes of options.
	return p[6] == options && len(p) > at+8 && p[at] == icmp6 && (p[at+8] == 131 || p[at+8] == 132 || p[at+8] == 143)
}

// more is ReadApp of a packet that is there.
func (t *tunUpstream) more() ([]byte, bool) {
	for {
		if n, ok := t.dev.More(t.buf); !ok || !linkTalk(t.buf[:n]) {
			return t.buf[:n], ok
		}
	}
}

func (t *tunUpstream) Close() error { return nil }

// WakeRead ends the wait of a ReadApp under way, or of the next.
func (t *tunUpstream) WakeRead() { _ = t.dev.SetReadDeadline(time.Now()) }

// NewTunServer is a VPN-mode server: it terminates tsubasa sessions and forwards
// the decoded IP packets onto dev, reading replies back. This constructor is
// intentionally single-client because all sessions share one device reader;
// use NewMultiTunServer when inner-IP demultiplexing is required.
func NewTunServer(conn packetWire, dev *tun.Device, cfg Config) *Server {
	s := NewServer(conn, nil, cfg)
	up := &tunUpstream{dev: dev}
	s.newUpstream = func(context.Context, uint32) (upConn, error) { return up, nil }
	s.single = true
	return s
}
