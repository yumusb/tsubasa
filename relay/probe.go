// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

const probeTimeout = 5 * time.Second

// Probe measures the handshake round-trip time to a tsubasa server: it sends a
// real Handshake-Init and times the validated Handshake-Resp. That both ranks a
// node by latency AND confirms it is reachable with the right PSK (a wrong PSK,
// or an unreachable/wrong server, just times out — the server stays silent to
// bad auth). transport is "udp" or "tcp" (tcp may be TLS-wrapped via tlsConf).
func Probe(ctx context.Context, addr string, cfg Config, transport string, tlsConf *tls.Config) (time.Duration, error) {
	switch transport {
	case "", "udp", "tcp":
	default:
		return 0, fmt.Errorf("relay: unsupported probe transport %q", transport)
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	init, err := cfg.newInitiator()
	if err != nil {
		return 0, err
	}
	hello, err := init.Hello()
	if err != nil {
		return 0, err
	}
	deadline, _ := ctx.Deadline()
	network := "udp"
	if transport == "tcp" {
		network = "tcp"
	}
	raw, err := (&net.Dialer{Control: cfg.Control}).DialContext(ctx, network, addr)
	if err != nil {
		return 0, err
	}
	defer raw.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopCancel()
	// Bound DNS, dialing, TLS, writes and reads by the same operation budget.
	if err := raw.SetDeadline(deadline); err != nil {
		return 0, err
	}
	if transport != "tcp" && cfg.lookQUIC() {
		// A node under the QUIC look takes sessions from that handshake alone. The
		// time is from the first flight to the session, a flight sent again and
		// its wait included: how long a dial to the node takes, as it is now.
		_, took, err := handshakeQUIC(raw, cfg)
		return took, err
	}

	if transport == "tcp" && cfg.lookTLS() {
		// A node under the look takes sessions from the look's handshake alone.
		tmpl, err := mimic.ChromeTLS()
		if err != nil {
			return 0, err
		}
		if cfg.LookName == "" {
			return 0, errors.New("relay: the look needs the server name to ask for (LookName)")
		}
		start := time.Now()
		if _, _, err := mimic.TLSClientHandshake(raw, tmpl, cfg.PSK, cfg.LookName); err != nil {
			return 0, err
		}
		return time.Since(start), nil
	}
	if transport == "tcp" {
		var c net.Conn = raw
		if tlsConf != nil {
			tc := tls.Client(raw, tlsConf)
			if err := tc.HandshakeContext(ctx); err != nil {
				return 0, err
			}
			c = tc
		}
		sc := streamconn.New(c, maxDatagram)
		start := time.Now()
		if err := sc.WriteMsg(hello); err != nil {
			return 0, err
		}
		buf := make([]byte, maxDatagram)
		n, err := sc.ReadMsg(buf)
		if err != nil {
			return 0, err
		}
		if _, err := init.Finish(buf[:n]); err != nil {
			return 0, err
		}
		return time.Since(start), nil
	}

	// As the client makes its session: an init that goes unanswered is
	// followed by another, and the time is the answered one's round trip.
	_, rtt, err := handshakeOver(wrapWire(raw, cfg, nil), cfg)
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
	_, rtt, err := handshakeOver(wire, inner)
	return rtt, err
}
