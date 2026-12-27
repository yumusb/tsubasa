// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// fakeDevice feeds the hub crafted "reply" packets and records writes.
type fakeDevice struct {
	reads chan []byte
	wrote chan []byte
	done  chan struct{}
}

func (d *fakeDevice) Read(p []byte) (int, error) {
	select {
	case pkt := <-d.reads:
		return copy(p, pkt), nil
	case <-d.done:
		return 0, net.ErrClosed
	}
}
func (d *fakeDevice) Write(p []byte) (int, error) {
	d.wrote <- append([]byte(nil), p...)
	return len(p), nil
}
func (d *fakeDevice) SetReadDeadline(time.Time) error { return nil }

func (d *fakeDevice) More(p []byte) (int, bool) {
	select {
	case pkt := <-d.reads:
		return copy(p, pkt), true
	default:
		return 0, false
	}
}

func ipPacket(src, dst string) []byte {
	p := make([]byte, 20)
	p[0] = 0x45
	p[3] = byte(len(p))
	copy(p[12:16], net.ParseIP(src).To4())
	copy(p[16:20], net.ParseIP(dst).To4())
	return p
}

func TestInnerIPs(t *testing.T) {
	src, dst, ok := innerIPs(ipPacket("1.2.3.4", "10.9.0.2"))
	if !ok || src != netip.MustParseAddr("1.2.3.4") || dst != netip.MustParseAddr("10.9.0.2") {
		t.Errorf("v4: src=%v dst=%v ok=%v", src, dst, ok)
	}
	// IPv6
	v6 := make([]byte, 40)
	v6[0] = 0x60
	copy(v6[8:24], net.ParseIP("2001:db8::1").To16())
	copy(v6[24:40], net.ParseIP("2001:db8::2").To16())
	src, dst, ok = innerIPs(v6)
	if !ok || src != netip.MustParseAddr("2001:db8::1") || dst != netip.MustParseAddr("2001:db8::2") {
		t.Errorf("v6: src=%v dst=%v ok=%v", src, dst, ok)
	}
	for _, bad := range [][]byte{nil, {0x45}, make([]byte, 10), {0x00}} {
		if _, _, ok := innerIPs(bad); ok {
			t.Errorf("innerIPs(%d bytes) should be !ok", len(bad))
		}
	}
	badV4 := ipPacket("1.2.3.4", "10.9.0.2")
	badV4[3]--
	if _, _, ok := innerIPs(badV4); ok {
		t.Error("innerIPs accepted an IPv4 packet with mismatched total length")
	}
	badV6 := append([]byte(nil), v6...)
	badV6[5] = 1
	if _, _, ok := innerIPs(badV6); ok {
		t.Error("innerIPs accepted an IPv6 packet with mismatched payload length")
	}
}

func TestTunHubDemux(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dev := &fakeDevice{reads: make(chan []byte, 8), wrote: make(chan []byte, 8), done: make(chan struct{})}
	defer func() { cancel(); close(dev.done) }()

	h := newTunHub(dev)
	a := make(chan []byte, 4)
	b := make(chan []byte, 4)
	h.register(netip.MustParseAddr("10.9.0.2"), "a", func(p []byte, _ *outgoing) { a <- bytes.Clone(p) })
	h.register(netip.MustParseAddr("10.9.0.3"), "b", func(p []byte, _ *outgoing) { b <- bytes.Clone(p) })
	go h.run(ctx)

	dev.reads <- ipPacket("1.1.1.1", "10.9.0.2") // -> a
	dev.reads <- ipPacket("2.2.2.2", "10.9.0.3") // -> b
	dev.reads <- ipPacket("3.3.3.3", "10.9.0.9") // no client -> dropped

	recv := func(name string, ch chan []byte, wantDst string) {
		t.Helper()
		select {
		case p := <-ch:
			if _, dst, _ := innerIPs(p); dst != netip.MustParseAddr(wantDst) {
				t.Errorf("%s: routed packet has dst %v, want %s", name, dst, wantDst)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s: no packet routed", name)
		}
	}
	recv("a", a, "10.9.0.2")
	recv("b", b, "10.9.0.3")

	// The unknown-destination packet must not have leaked into either client.
	select {
	case <-a:
		t.Error("a got an extra (unrouted) packet")
	case <-b:
		t.Error("b got an extra (unrouted) packet")
	case <-time.After(150 * time.Millisecond):
	}

	// After unregister, replies for that IP are dropped.
	h.unregister(netip.MustParseAddr("10.9.0.2"), "a")
	dev.reads <- ipPacket("1.1.1.1", "10.9.0.2")
	select {
	case <-a:
		t.Error("a got a packet after unregister")
	case <-time.After(150 * time.Millisecond):
	}
}

func TestHubUpstreamWritesToDevice(t *testing.T) {
	dev := &fakeDevice{reads: make(chan []byte, 1), wrote: make(chan []byte, 1), done: make(chan struct{})}
	up := &hubUpstream{h: newTunHub(dev)}
	pkt := ipPacket("10.9.0.2", "8.8.8.8")
	if err := up.WriteApp(pkt); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-dev.wrote:
		if _, dst, _ := innerIPs(got); dst != netip.MustParseAddr("8.8.8.8") {
			t.Errorf("device got dst %v, want 8.8.8.8", dst)
		}
	case <-time.After(time.Second):
		t.Fatal("WriteApp did not reach the device")
	}
}

// TestHubUnregisterOwnerChecked proves a stale session's unregister does not
// delete a route a newer session re-homed onto the same inner IP — the dual
// UDP+fake-TCP transport=auto switch case.
func TestHubUnregisterOwnerChecked(t *testing.T) {
	h := newTunHub(nil)
	ip := netip.MustParseAddr("10.9.0.2")
	h.register(ip, "sessionA", func([]byte, *outgoing) {})
	h.register(ip, "sessionB", func([]byte, *outgoing) {}) // B re-homes the same inner IP

	// A is reaped after B took over: must NOT delete B's live route.
	h.unregister(ip, "sessionA")
	h.mu.RLock()
	r, ok := h.byIP[ip]
	h.mu.RUnlock()
	if !ok || r.owner != "sessionB" {
		t.Fatal("reaping stale session A deleted re-homed session B's route")
	}

	// B's own unregister removes the route.
	h.unregister(ip, "sessionB")
	h.mu.RLock()
	_, ok = h.byIP[ip]
	h.mu.RUnlock()
	if ok {
		t.Fatal("B's own unregister should have removed the route")
	}
}

// endless is an adapter that always has another packet, for the first address.
type endless struct {
	fakeDevice
	of   [2]string
	read atomic.Int64
}

func (d *endless) Read(p []byte) (int, error) { n, _ := d.More(p); return n, nil }
func (d *endless) More(p []byte) (int, bool) {
	to := d.of[0]
	if d.read.Add(1) == 3 {
		to = d.of[1]
	}
	return copy(p, ipPacket("192.0.2.1", to)), true
}

type wireSaid struct {
	packetWire
	said chan struct{}
}

func (w wireSaid) WriteToUDP(b []byte, _ *net.UDPAddr) (int, error) {
	select {
	case w.said <- struct{}{}:
	default:
	}
	return len(b), nil
}

// The packet of one server's client goes although those for another's never end: two serve one
// adapter where one of them is for chains (Carried).
func TestNoPacketWaitsForTheAdapterToBeEmpty(t *testing.T) {
	d := &endless{of: [2]string{"10.9.0.2", "10.9.0.3"}}
	h := newTunHub(d)
	wires := []wireSaid{{said: make(chan struct{}, 1)}, {said: make(chan struct{}, 1)}}
	for i, w := range wires {
		s := &Server{conn: w}
		h.register(netip.MustParseAddr(d.of[i]), s, func(pkt []byte, out *outgoing) {
			t := out.of(s)
			t.wires, t.addrs = append(t.wires, pkt), append(t.addrs, nil)
			if len(t.wires) >= togetherMost {
				t.flush()
			}
		})
	}
	ctx, stop := context.WithCancel(t.Context())
	over := make(chan struct{})
	go func() { defer close(over); _ = h.run(ctx) }()
	select {
	case <-wires[1].said:
	case <-time.After(5 * time.Second):
		t.Errorf("it waits still, %d packets on", d.read.Load())
	}
	stop()
	<-over
}
