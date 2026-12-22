// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func prefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// peerHub is a hub server over a device that echoes every packet written to it
// back to the packet's source address, and clients that speak inner IP packets.
type peerHub struct {
	t    *testing.T
	ctx  context.Context
	addr *net.UDPAddr
	cfg  Config
	logs *syncBuffer
}

func newPeerHub(t *testing.T, ctx context.Context, cfg Config) *peerHub {
	t.Helper()
	dev := &swapEchoDevice{ch: make(chan []byte, 64), done: make(chan struct{})}
	t.Cleanup(func() { close(dev.done) })
	srv := udpListen(t)
	t.Cleanup(func() { srv.Close() })
	logs := &syncBuffer{}
	cfg.Logger = log.New(logs, "", 0)
	s := newMultiTunServerHub(srv, newTunHub(dev), cfg)
	s.hubExternal = false
	go s.Run(ctx)
	return &peerHub{t: t, ctx: ctx, addr: srv.LocalAddr().(*net.UDPAddr), cfg: cfg, logs: logs}
}

// client connects under psk and returns its application socket.
func (h *peerHub) client(psk []byte) *net.UDPConn {
	h.t.Helper()
	cfg := h.cfg
	cfg.PSK, cfg.Peers, cfg.Logger = psk, nil, nil
	local := udpListen(h.t)
	h.t.Cleanup(func() { local.Close() })
	if err := NewClient(local, h.addr, cfg, 0).Start(h.ctx); err != nil {
		h.t.Fatal(err)
	}
	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { app.Close() })
	return app
}

func sendInner(t *testing.T, app *net.UDPConn, src, payload string) {
	t.Helper()
	if _, err := app.Write(innerPkt(src, "8.8.8.8", []byte(payload))); err != nil {
		t.Fatal(err)
	}
}

// recvInner returns the payload of the next inner packet the client receives, or
// "" if none comes.
func recvInner(app *net.UDPConn, wait time.Duration) string {
	_ = app.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 2048)
	n, err := app.Read(buf)
	if err != nil || n < 20 {
		return ""
	}
	return string(buf[20:n])
}

func peerHubConfig(obfsOn bool) (cfg Config, alice, bob []byte) {
	alice, bob = crypto.DerivePSK("the key of alice, long enough"), crypto.DerivePSK("the key of bob, long enough")
	return Config{
		MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second, Obfs: obfsOn,
		Peers: []Peer{
			{Name: "alice", PSK: alice, AllowedIPs: prefixes("10.9.0.2/32")},
			{Name: "bob", PSK: bob, AllowedIPs: prefixes("10.9.0.3/32")},
		},
	}, alice, bob
}

// With a key of its own and its inner address bound to it, a client keeps its
// replies. Under one shared key, a single packet sent from another client's
// address moved every later reply for that address to the sender, for good.
func TestPeerCannotTakeAnothersInnerAddress(t *testing.T) {
	for _, obfsOn := range []bool{false, true} {
		name := "plain"
		if obfsOn {
			name = "obfs"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cfg, aliceKey, bobKey := peerHubConfig(obfsOn)
			h := newPeerHub(t, ctx, cfg)
			alice, bob := h.client(aliceKey), h.client(bobKey)

			sendInner(t, alice, "10.9.0.2", "alice-1")
			if got := recvInner(alice, 2*time.Second); got != "alice-1" {
				t.Fatalf("alice, from her own address, received %q", got)
			}
			sendInner(t, bob, "10.9.0.3", "bob-1")
			if got := recvInner(bob, 2*time.Second); got != "bob-1" {
				t.Fatalf("bob, from his own address, received %q", got)
			}

			// Bob sends from the address bound to alice. The packet goes nowhere:
			// neither of them sees its echo, and her replies stay hers.
			sendInner(t, bob, "10.9.0.2", "bob-as-alice")
			if got := recvInner(bob, 400*time.Millisecond); got != "" {
				t.Fatalf("bob received %q for a packet sent from the address bound to alice", got)
			}
			if got := recvInner(alice, 100*time.Millisecond); got != "" {
				t.Fatalf("the packet bob sent from her address was forwarded: alice received %q", got)
			}
			for i := 0; i < 3; i++ {
				sendInner(t, alice, "10.9.0.2", "alice-private")
				if got := recvInner(alice, 2*time.Second); got != "alice-private" {
					t.Fatalf("after the attempt alice received %q", got)
				}
				if got := recvInner(bob, 100*time.Millisecond); got != "" {
					t.Fatalf("bob received a reply meant for alice: %q", got)
				}
			}
			if !strings.Contains(h.logs.String(), `does not hold, the latest from peer "bob" as 10.9.0.2`) {
				t.Fatalf("the server did not say what it dropped:\n%s", h.logs.String())
			}
		})
	}
}

// A client served streams only has no inner address: whatever it sends as
// inner packets is dropped, from any address, while a client beside it is
// answered. A server that takes no streams refuses such a client: it could do
// nothing for it.
func TestAClientServedStreamsOnlySendsNoInnerPackets(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg, aliceKey, _ := peerHubConfig(false)
	carolKey := crypto.DerivePSK("the key of carol, long enough")
	cfg.Peers = append(cfg.Peers, Peer{Name: "carol", PSK: carolKey, StreamsOnly: true})
	cfg.Streams = true
	h := newPeerHub(t, ctx, cfg)
	alice, carol := h.client(aliceKey), h.client(carolKey)
	for _, from := range []string{"10.9.0.9", "10.9.0.2"} { // nobody's, and alice's
		sendInner(t, carol, from, "carol")
		if got := recvInner(carol, 400*time.Millisecond); got != "" {
			t.Fatalf("carol, served streams only, had an inner packet from %s echoed: %q", from, got)
		}
	}
	sendInner(t, alice, "10.9.0.2", "alice")
	if got := recvInner(alice, 2*time.Second); got != "alice" {
		t.Fatalf("alice, beside her, received %q", got)
	}
	if !strings.Contains(h.logs.String(), `inner packet(s) of a client served streams only, the latest from peer "carol"`) {
		t.Fatalf("the server did not say what it dropped:\n%s", h.logs.String())
	}

	cfg.Streams = false
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "takes no streams") {
		t.Fatalf("a client served streams only, by a server that takes none: %v", err)
	}
}

// The shared key still works beside peers, for any address no peer holds.
func TestSharedKeyCannotUseAPeersAddress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg, aliceKey, _ := peerHubConfig(true)
	cfg.PSK = crypto.DerivePSK("the shared key, long enough")
	h := newPeerHub(t, ctx, cfg)
	alice, guest := h.client(aliceKey), h.client(cfg.PSK)

	sendInner(t, alice, "10.9.0.2", "alice-1")
	if got := recvInner(alice, 2*time.Second); got != "alice-1" {
		t.Fatalf("alice, from her own address, received %q", got)
	}
	sendInner(t, guest, "10.9.0.9", "guest-1")
	if got := recvInner(guest, 2*time.Second); got != "guest-1" {
		t.Fatalf("the shared key, from a free address, received %q", got)
	}
	sendInner(t, guest, "10.9.0.2", "guest-as-alice")
	if got := recvInner(guest, 400*time.Millisecond); got != "" {
		t.Fatalf("the shared key used the address bound to alice and received %q", got)
	}
	sendInner(t, alice, "10.9.0.2", "alice-2")
	if got := recvInner(alice, 2*time.Second); got != "alice-2" {
		t.Fatalf("alice, after the attempt, received %q", got)
	}
}

// A server on the keys of its peers alone serves nobody else, and a refused key
// gets silence and a log line saying why.
func TestOnlyPeersAreServedAndARefusedKeyIsNamed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg, aliceKey, _ := peerHubConfig(false)
	retired := crypto.DerivePSK("the retired key of carol, long enough")
	cfg.Peers = append(cfg.Peers, Peer{Name: "carol", PSK: retired, Refuse: "this key was retired"})
	h := newPeerHub(t, ctx, cfg)

	for name, psk := range map[string][]byte{"a stranger": crypto.DerivePSK("the key of nobody, long enough"), "a refused key": retired} {
		init, err := crypto.NewInitiator(psk)
		if err != nil {
			t.Fatal(err)
		}
		hello, err := init.Hello()
		if err != nil {
			t.Fatal(err)
		}
		c, err := net.DialUDP("udp", nil, h.addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(hello); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		n, err := c.Read(make([]byte, 2048))
		c.Close()
		if err == nil {
			t.Fatalf("%s drew a %d-byte answer to its handshake", name, n)
		}
	}
	if !strings.Contains(h.logs.String(), `as peer "carol": this key was retired`) {
		t.Fatalf("the refusal was not logged with its reason:\n%s", h.logs.String())
	}
	alice := h.client(aliceKey)
	sendInner(t, alice, "10.9.0.2", "alice-1")
	if got := recvInner(alice, 2*time.Second); got != "alice-1" {
		t.Fatalf("alice, from her own address, received %q", got)
	}
}

// The stream transport enforces the same binding.
func TestPeerBindingHoldsOnTheStreamTransport(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg, aliceKey, bobKey := peerHubConfig(false)
	dev := &swapEchoDevice{ch: make(chan []byte, 64), done: make(chan struct{})}
	defer close(dev.done)
	udp := udpListen(t)
	defer udp.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = RunDualTunServer(ctx, udp, ln, dev, cfg) }()

	stream := func(psk []byte) *chanApp {
		ccfg := cfg
		ccfg.PSK, ccfg.Peers = psk, nil
		app := &chanApp{in: make(chan []byte, 8), out: make(chan []byte, 8)}
		if err := NewStreamClient(app, StreamDialer(ln.Addr().String(), nil), ccfg).Start(ctx); err != nil {
			t.Fatal(err)
		}
		return app
	}
	got := func(app *chanApp, wait time.Duration) string {
		select {
		case p := <-app.out:
			return string(p[20:])
		case <-time.After(wait):
			return ""
		}
	}
	alice, bob := stream(aliceKey), stream(bobKey)
	alice.in <- innerPkt("10.9.0.2", "8.8.8.8", []byte("alice-1"))
	if g := got(alice, 2*time.Second); g != "alice-1" {
		t.Fatalf("alice, from her own address, received %q", g)
	}
	bob.in <- innerPkt("10.9.0.2", "8.8.8.8", []byte("bob-as-alice"))
	if g := got(bob, 400*time.Millisecond); g != "" {
		t.Fatalf("bob received %q for a packet sent from the address bound to alice", g)
	}
	alice.in <- innerPkt("10.9.0.2", "8.8.8.8", []byte("alice-2"))
	if g := got(alice, 2*time.Second); g != "alice-2" {
		t.Fatalf("after the attempt alice received %q", g)
	}
}

// A client that comes back from another port of the same address -- each
// session it makes has a socket of its own -- has its key tried first, as one
// from the same port does: while the time for trying every key is spent, it is
// served all the same.
func TestAClientBackFromAnotherPortIsTriedUnderItsKeyFirst(t *testing.T) {
	for _, obfsOn := range []bool{false, true} {
		t.Run(fmt.Sprintf("obfs=%v", obfsOn), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cfg, _, bob := peerHubConfig(obfsOn)
			srvConn := udpListen(t)
			defer srvConn.Close()
			s := NewServer(srvConn, startEcho(ctx, t), cfg)
			go s.Run(ctx)
			ccfg := cfg
			ccfg.PSK, ccfg.Peers = bob, nil
			local := udpListen(t)
			defer local.Close()
			cli := NewClient(local, srvConn.LocalAddr().(*net.UDPAddr), ccfg, 0)
			if err := cli.Start(ctx); err != nil {
				t.Fatal(err)
			}
			s.keys.gate.mu.Lock()
			s.keys.gate.credit, s.keys.gate.at = -time.Hour, time.Now()
			s.keys.gate.mu.Unlock()
			d := cli.dialServer(0)
			if d.err != nil {
				t.Fatalf("every key's trial held back: the client's next session, from another port, was not made: %v", d.err)
			}
			d.tun.Close()
		})
	}
}

func TestPeersAreValidated(t *testing.T) {
	a, b := crypto.DerivePSK("key a, long enough"), crypto.DerivePSK("key b, long enough")
	base := Config{MaxWire: 1452, Policy: sizing.Auto}
	ok := base
	ok.Peers = []Peer{
		{Name: "a", PSK: a, AllowedIPs: prefixes("10.9.0.2/32")},
		{Name: "a", PSK: b, AllowedIPs: prefixes("10.9.0.2/32")}, // the same client under a second key
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("a server on the keys of its peers alone, one client under two keys: %v", err)
	}
	if err := base.Validate(); err == nil {
		t.Fatal("a config with neither a shared key nor peers validated")
	}
	many := base
	for i := 0; i <= maxPeers; i++ {
		many.Peers = append(many.Peers, Peer{Name: "p", PSK: crypto.DerivePSK(strings.Repeat("k", i+8))})
	}
	for name, peers := range map[string][]Peer{
		"two clients holding one address": {{Name: "a", PSK: a, AllowedIPs: prefixes("10.9.0.0/24")}, {Name: "b", PSK: b, AllowedIPs: prefixes("10.9.0.2/32")}},
		"two peers with one key":          {{Name: "a", PSK: a}, {Name: "b", PSK: a}},
		"a short key":                     {{Name: "a", PSK: a[:16]}},
		"a prefix with host bits":         {{Name: "a", PSK: a, AllowedIPs: []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr("10.9.0.2"), 24)}}},
		"too many peers":                  many.Peers,
	} {
		bad := base
		bad.Peers = peers
		if bad.Validate() == nil {
			t.Errorf("%s validated", name)
		}
	}
	shared := base
	shared.PSK, shared.Peers = a, []Peer{{Name: "a", PSK: a}}
	if shared.Validate() == nil {
		t.Error("a peer with the shared key validated")
	}
	// A client cannot run on peers alone.
	local := udpListen(t)
	defer local.Close()
	if err := NewClient(local, local.LocalAddr().(*net.UDPAddr), ok, 0).Start(context.Background()); err == nil {
		t.Error("a client started with no key of its own")
	}
}
