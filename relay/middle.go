// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
)

// Middle is a chained relay node: it terminates a downstream tsubasa session (as
// a Server) and, per session, is a Client of the next hop, splicing application
// payloads between them. Each segment keeps its own sizing / FEC / CC, so
// nothing is shared end-to-end except the payload -- and because every segment
// is unreliable (pace + FEC, never retransmit) the nesting cannot meltdown the
// way nested reliable tunnels do.
//
//	client ──tsubasa──▶ Middle(node1) ──tsubasa──▶ Middle(node2) ──tsubasa──▶ Server(node3) ──udp──▶ upstream
//
// A Middle tells the session below, when it asks, how its own segment and
// every one further on are doing; the client at the origin assembles the
// per-hop picture, and asks for as long as somebody looks at it.
type Middle struct {
	srv       *Server
	next      []*net.UDPAddr
	upCfg     Config
	keepalive time.Duration

	passedBare atomic.Uint64 // payloads passed on bare, either way
}

// middleKeepalive is a client's own default keepalive: without one, a chain
// that sits idle loses its session at the next hop.
const middleKeepalive = 15 * time.Second

// NewMiddle builds a middle node. conn is the already-listening downstream socket
// (faces the client side); next is the next hop's tsubasa-server address. downCfg
// shapes/keys the downstream session; upCfg shapes/keys the upstream segment (the
// two segments may use different windows, FEC and PSKs). Both segments always
// measure, since link-aware reporting needs per-hop RTT/loss/bandwidth.
func NewMiddle(conn packetWire, next *net.UDPAddr, downCfg, upCfg Config) *Middle {
	return NewMiddleTo(conn, []*net.UDPAddr{next}, downCfg, upCfg)
}

// NewMiddleTo is NewMiddle with several addresses of the next hop: its client
// uses one at a time and goes to the next when the one in use falls silent, as
// a client with several servers does.
func NewMiddleTo(conn packetWire, next []*net.UDPAddr, downCfg, upCfg Config) *Middle {
	m := &Middle{next: cloneServers(next), upCfg: upCfg, keepalive: middleKeepalive}
	m.upCfg.Measure = true                  // the segment onward is measured, for whoever asks how it is doing
	downCfg.Measure = true                  // and the one below, so that its client can measure its hop
	downCfg.relays = true                   // the hops beyond are told to a session below that asks
	m.upCfg.bare, downCfg.bare = true, true // what is sent bare is passed on bare (carry.go)
	m.srv = NewServer(conn, nil, downCfg)
	m.srv.newUpstream = func(ctx context.Context, sid uint32) (upConn, error) { return m.newHop(ctx, sid), nil }
	return m
}

// SetKeepalive overrides how often the node's client of the next hop says it
// is there when it has nothing to send (default 15s; 0 or less: never). Call
// before Run.
func (m *Middle) SetKeepalive(d time.Duration) { m.keepalive = d }

// Run serves until ctx is cancelled.
func (m *Middle) Run(ctx context.Context) error { return m.srv.Run(ctx) }

// hop is a downstream session's way on: a client of the next hop whose
// application is that session. up and back queue each way so that neither side
// blocks the other.
type hop struct {
	m      *Middle
	cli    *Client
	up     chan classed
	back   chan classed
	ctx    context.Context
	cancel context.CancelFunc
	down   atomic.Uint32 // the downstream session that has this hop: the one it was made for, or the one that took its place
}

// hopQueue is how many payloads wait each way: on the way up, also for the
// handshake with the next hop, which a session's first datagrams arrive before.
const hopQueue = 256

func (m *Middle) newHop(ctx context.Context, sid uint32) *hop {
	hctx, cancel := context.WithCancel(ctx)
	h := &hop{m: m, up: make(chan classed, hopQueue), back: make(chan classed, hopQueue), ctx: hctx, cancel: cancel}
	h.down.Store(sid)
	h.cli = NewPacketClient(h, m.next, m.upCfg, m.keepalive)
	go h.run()
	return h
}

// run makes the session with the next hop, in the background: the server's
// read loop, which made this hop, must not wait for a handshake.
func (h *hop) run() {
	if err := h.cli.Start(h.ctx); err != nil && h.ctx.Err() == nil {
		// Not closed before the next hop answered: it cannot be reached as it is set.
		h.m.upCfg.logf("next hop: %v: session %d goes no further", err, h.down.Load())
	}
}

// Hops is how the segment onward and those beyond it are doing, for the
// session below when it asks: whoever hears them counts each one further away.
func (h *hop) Hops() []link.HopStatus { return h.cli.Hops() }

// movedTo tells the hop that another downstream session has it now: the one
// that took the place of the session it was made for (Server.inPlaceOf).
func (h *hop) movedTo(sid uint32) { h.down.Store(sid) }

// WriteApp queues one decoded downstream payload for the next hop. It never
// blocks, so it cannot stall the Server's read loop.
func (h *hop) WriteApp(app []byte) error {
	offer(h.up, classed{b: append([]byte(nil), app...)}, "to the next hop")
	return nil
}

// bareUp is WriteApp for what the session below sent bare: it goes on bare.
func (h *hop) bareUp(channel uint32, pkt []byte) {
	h.m.passedBare.Add(1)
	offer(h.up, carriedPacket(pkt, channel, true), "to the next hop")
}

// ReadApp is the next payload from the next hop.
func (h *hop) ReadApp() ([]byte, error) { return asDatagram(h.nextBack()) }

func (h *hop) nextBack() (classed, error) { return takeClassed(h.back, nil, h.ctx.Done()) }

// ReadPacket is ReadApp's other side: what the client sends to the next hop.
func (h *hop) ReadPacket() ([]byte, error) { return asDatagram(h.nextOut()) }

func (h *hop) nextOut() (classed, error) { return takeClassed(h.up, nil, h.ctx.Done()) }

// WritePacket takes what the client decoded from the next hop.
func (h *hop) WritePacket(pkt []byte) error {
	offer(h.back, classed{b: pkt}, "to the hop below")
	return nil
}

// bareIn is WritePacket for what the next hop sent bare.
func (h *hop) bareIn(channel uint32, pkt []byte) {
	h.m.passedBare.Add(1)
	offer(h.back, carriedPacket(pkt, channel, true), "to the hop below")
}

// Close ends the hop: its client stops, and closes its wire.
func (h *hop) Close() error {
	h.cancel()
	return nil
}
