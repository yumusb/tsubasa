// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/tls"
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

	rtt, err := Probe(ctx, addr, cfg, "udp", nil)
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
	if _, err := Probe(bctx, addr, bad, "udp", nil); err == nil {
		t.Error("probe with the wrong PSK should fail (server is silent to bad auth)")
	}
}

func TestProbeTCP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := probeCfg()
	upstream := startEcho(ctx, t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go NewStreamServer(ln, upstream, cfg).Run(ctx)

	rtt, err := Probe(ctx, ln.Addr().String(), cfg, "tcp", nil)
	if err != nil {
		t.Fatalf("tcp probe: %v", err)
	}
	if rtt < 0 || rtt > probeTimeout {
		t.Errorf("tcp rtt = %v, out of range", rtt)
	}
}

func TestProbeRejectsUnknownTransport(t *testing.T) {
	if _, err := Probe(context.Background(), "127.0.0.1:1", probeCfg(), "faketcp", nil); err == nil {
		t.Fatal("unknown probe transport should fail before falling back to UDP")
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
	rtt, err := Probe(pctx, shim.LocalAddr().String(), cfg, "udp", nil)
	if err != nil {
		t.Fatalf("a probe whose first init was lost: %v", err)
	}
	if rtt >= handshakeRetry {
		t.Errorf("rtt = %v: the wait for the lost init is counted", rtt)
	}
}

func TestProbeCancellationInterruptsIO(t *testing.T) {
	for _, transport := range []string{"udp", "tcp", "tls"} {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var addr string
			received := make(chan struct{})
			if transport == "udp" {
				c, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				addr = c.LocalAddr().String()
				go func() { b := make([]byte, 4096); _, _, _ = c.ReadFrom(b); close(received) }()
			} else {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				addr = ln.Addr().String()
				go func() {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					defer c.Close()
					b := make([]byte, 4096)
					_, _ = c.Read(b)
					close(received)
					// Stay silent until the probe closes the connection.
					_, _ = c.Read(b)
				}()
			}
			var tlsConf *tls.Config
			tp := transport
			if tp == "tls" {
				tp = "tcp"
				tlsConf = &tls.Config{ServerName: "localhost"}
			}
			done := make(chan error, 1)
			go func() { _, err := Probe(ctx, addr, probeCfg(), tp, tlsConf); done <- err }()
			select {
			case <-received:
			case <-time.After(2 * time.Second):
				t.Fatal("probe did not reach peer")
			}
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("cancelled probe succeeded")
				}
			case <-time.After(time.Second):
				t.Fatal("probe ignored cancellation while waiting for peer")
			}
		})
	}
}
