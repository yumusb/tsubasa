// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
)

// PacketIO is a Client's application side: the source and sink of what it
// carries. A proxy client reads and writes a local UDP socket (udpApp), a VPN
// client a TUN device (TunPacketIO); the SOCKS/HTTP inbound supplies a
// netstack-backed one (no TUN). ReadPacket waits for a packet. It returns
// ErrNoPacket when it is woken (ReadWaker), or, where it cannot be, now and then,
// and is called again unless the client has ended. Any other error is a failure
// of the application side.
type PacketIO interface {
	ReadPacket() ([]byte, error)
	WritePacket(pkt []byte) error
	Close() error
}

// ReadWaker is a PacketIO whose ReadPacket, waiting for a packet, can be made
// to return ErrNoPacket at once (and the next one too, if none is waiting). A
// client that ends does so.
type ReadWaker interface{ WakeRead() }

// WakeAtEnd has a read of app's return once ctx has ended. The caller defers
// what it returns.
func WakeAtEnd(ctx context.Context, app PacketIO) (stop func() bool) {
	if w, ok := app.(ReadWaker); ok {
		return context.AfterFunc(ctx, w.WakeRead)
	}
	return func() bool { return true }
}

// ErrNoPacket is what a PacketIO's ReadPacket returns when it has none to give.
var ErrNoPacket = errUpTimeout

// NewPacketClient is a VPN-mode UDP client over a custom packet source/sink
// (instead of a TUN device) — used by the SOCKS inbound, whose netstack
// originates the IP packets carried over the tunnel.
func NewPacketClient(app PacketIO, servers []*net.UDPAddr, cfg Config, keepalive time.Duration) *Client {
	if _, ok := app.(barePort); ok {
		cfg.bare = true // it carries for others: what they send bare goes on bare (carry.go)
	}
	return &Client{app: app, servers: cloneServers(servers), cfg: cfg, keepalive: keepalive, obf: cfg.newObf(), silence: make(chan *link.Link, 1)}
}

// Transport is a tunnel's client as the control plane drives it: a *Client, or what has
// several of them.
type Transport interface {
	Start(ctx context.Context) error
	Stats() Stats
	Hops() []link.HopStatus
	ActiveServer() int
	ServerCount() int
	SwitchTo(i int) error
}
