// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

const probeTimeout = 5 * time.Second

// Probe measures the handshake round-trip time to a tsubasa server: it sends a
// real Handshake-Init and times the validated Handshake-Resp. That both ranks a
// node by latency AND confirms it is reachable with the right PSK (a wrong PSK,
// or an unreachable/wrong server, just times out — the server stays silent to
// bad auth).
func Probe(ctx context.Context, addr string, cfg Config) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	deadline, _ := ctx.Deadline()
	raw, err := (&net.Dialer{Control: cfg.Control}).DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, err
	}
	defer raw.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopCancel()
	// Bound DNS, dialing, writes and reads by the same operation budget.
	if err := raw.SetDeadline(deadline); err != nil {
		return 0, err
	}
	if cfg.lookQUIC() {
		// A node under the QUIC look takes sessions from that handshake alone. The
		// time is from the first flight to the session, a flight sent again and
		// its wait included: how long a dial to the node takes, as it is now.
		cfg.oneKey = !cfg.Hellos.Take(raw.RemoteAddr().String(), cfg.TwoKeys)
		sess, took, err := handshakeQUIC(raw, cfg)
		if err == nil && cfg.Hellos != nil {
			cfg.Hellos.answered(raw.RemoteAddr().String(), sess.PeerAnnounced(crypto.CapTwoKeys))
		}
		return took, err
	}

	// As the client makes its session: an init that goes unanswered is
	// followed by another, and the time is the answered one's round trip. No
	// session is wanted, and so no keys for it (Config.newInitiator).
	cfg.without |= crypto.CapPQ
	_, rtt, err := handshakeOver(wrapWire(raw, cfg, nil, false), cfg, handshakeRetry)
	return rtt, err
}

// ProbeVia is Probe for a server reached through a chain of relays, whose
// first is at addr: the chain's session is made under hop, as a client's
// would be, and the server's handshake through it is timed, as Probe times a
// direct one: the client's handshake, an init sent again where none is
// answered. Nothing is sent on the server's session after its answer.
func ProbeVia(ctx context.Context, addr *net.UDPAddr, hop, cfg Config) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	port := NewCarryPort()
	defer port.Close()
	chain := NewPacketClient(port, []*net.UDPAddr{addr}, hop, 0)
	if err := chain.Start(ctx); err != nil {
		return 0, err
	}
	defer func() { cancel(); chain.Wait() }()
	inner := carriedConfig(cfg)
	inner.MaxWire, _ = CarriedSizes(hop.MaxWire)
	wire, err := port.dial()
	if err != nil {
		return 0, err
	}
	defer wire.Close()
	inner.without |= crypto.CapPQ
	_, rtt, err := handshakeOver(wire, inner, handshakeRetry)
	return rtt, err
}
