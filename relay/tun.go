// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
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
}

func (t *tunApp) ReadPacket() ([]byte, error) {
	if t.buf == nil {
		t.buf = make([]byte, maxDatagram)
	}
	_ = t.dev.SetReadDeadline(time.Now().Add(time.Second))
	for {
		n, err := t.dev.Read(t.buf)
		if err != nil {
			if isTimeout(err) {
				return nil, errUpTimeout
			}
			return nil, err
		}
		if t.v6 != nil && n > 0 && t.buf[0]>>4 == 6 {
			if reply := t.v6.Refuse(t.buf[:n], time.Now()); reply != nil {
				_, _ = t.dev.Write(reply)
			}
			continue // the deadline set above still bounds the wait
		}
		return t.buf[:n], nil
	}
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
	t := &tunApp{dev: dev}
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
	dev  *tun.Device
	buf  []byte
	left int // reads until the deadline is set again
}

func (t *tunUpstream) WriteApp(app []byte) error { _, err := t.dev.Write(app); return err }

func (t *tunUpstream) ReadApp() ([]byte, error) {
	if t.buf == nil {
		t.buf = make([]byte, maxDatagram)
	}
	// The deadline lets the caller look up once a second when nothing comes.
	// Set for every packet it was a clock read and a timer moved for each;
	// set every so many, a slow trickle runs into the old one now and then,
	// which costs the caller a turn of its loop.
	if t.left == 0 {
		_ = t.dev.SetReadDeadline(time.Now().Add(time.Second))
		t.left = 64
	}
	t.left--
	n, err := t.dev.Read(t.buf)
	if err != nil {
		t.left = 0
		if isTimeout(err) {
			return nil, errUpTimeout
		}
		return nil, err
	}
	return t.buf[:n], nil
}

func (t *tunUpstream) Close() error { return nil }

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
