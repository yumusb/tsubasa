// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func probeCfg() Config {
	return Config{
		PSK:     crypto.DerivePSK("node-probe test pre-shared key, long enough"),
		Win:     sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
	}
}

func TestProbeUDP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := probeCfg()
	upstream := startEcho(ctx, t)
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)
	addr := srvConn.LocalAddr().String()

	rtt, err := Probe(ctx, addr, cfg)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	// rtt can round to 0 on a fast loopback (Windows clock resolution); the
	// meaningful check is that the handshake validated (err==nil) and rtt is sane.
	if rtt < 0 || rtt > probeTimeout {
		t.Errorf("rtt = %v, out of range", rtt)
	}

	// Wrong PSK: the server stays silent (probe resistance) -> the probe times out.
	bad := cfg
	bad.PSK = crypto.DerivePSK("a completely different wrong pre-shared key here")
	bctx, bcancel := context.WithTimeout(ctx, 700*time.Millisecond)
	defer bcancel()
	if _, err := Probe(bctx, addr, bad); err == nil {
		t.Error("probe with the wrong PSK should fail (server is silent to bad auth)")
	}
}

// A probe goes as the client's handshake: an init lost on the way is
// followed by another, and the probe answers, with the round trip of the
// init that was answered.
func TestProbeSendsAgainWhereAnInitIsLost(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := probeCfg()
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	// Between the two, a path that loses the first datagram it is given.
	shim, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer shim.Close()
	toServer, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer toServer.Close()
	var client atomic.Pointer[net.UDPAddr]
	go func() {
		b := make([]byte, 2048)
		for first := true; ; first = false {
			n, from, err := shim.ReadFromUDP(b)
			if err != nil {
				return
			}
			client.Store(from)
			if !first {
				_, _ = toServer.Write(b[:n])
			}
		}
	}()
	go func() {
		b := make([]byte, 2048)
		for {
			n, err := toServer.Read(b)
			if err != nil {
				return
			}
			if c := client.Load(); c != nil {
				_, _ = shim.WriteToUDP(b[:n], c)
			}
		}
	}()
	pctx, pcancel := context.WithTimeout(ctx, 2*time.Second)
	defer pcancel()
	rtt, err := Probe(pctx, shim.LocalAddr().String(), cfg)
	if err != nil {
		t.Fatalf("a probe whose first init was lost: %v", err)
	}
	if rtt >= handshakeRetry {
		t.Errorf("rtt = %v: the wait for the lost init is counted", rtt)
	}
}

func TestProbeCancellationInterruptsIO(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	received := make(chan struct{})
	go func() { b := make([]byte, 4096); _, _, _ = c.ReadFrom(b); close(received) }()
	done := make(chan error, 1)
	go func() { _, err := Probe(ctx, c.LocalAddr().String(), probeCfg()); done <- err }()
	select {
	case <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("the probe did not reach the peer")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a cancelled probe succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("the probe ignored its cancellation while it waited for the peer")
	}
}
