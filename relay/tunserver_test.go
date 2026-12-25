// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"
	"sync"
	"time"
)

// chanApp is an in-memory PacketIO for tests: push a datagram on `in`, read what
// the transport delivers back on `out`.
type chanApp struct {
	in  chan []byte
	out chan []byte

	once sync.Once
	wake chan struct{}
}

func (a *chanApp) woken() chan struct{} {
	a.once.Do(func() { a.wake = make(chan struct{}, 1) })
	return a.wake
}

func (a *chanApp) ReadPacket() ([]byte, error) {
	select {
	case p := <-a.in:
		return p, nil
	case <-a.woken():
		return nil, errUpTimeout
	case <-time.After(500 * time.Millisecond):
		return nil, errUpTimeout // lets the loop re-check ctx
	}
}

func (a *chanApp) WakeRead() {
	select {
	case a.woken() <- struct{}{}:
	default:
	}
}
func (a *chanApp) WritePacket(p []byte) error {
	a.out <- append([]byte(nil), p...)
	return nil
}
func (a *chanApp) Close() error { return nil }

// swapEchoDevice fakes a gateway TUN: each written IPv4 packet is echoed back
// with src/dst swapped, so it routes to the original sender's inner address —
// letting the dual server's hub demultiplex replies in a test.
type swapEchoDevice struct {
	ch   chan []byte
	done chan struct{}
}

func (d *swapEchoDevice) Write(p []byte) (int, error) {
	q := append([]byte(nil), p...)
	if len(q) >= 20 && q[0]>>4 == 4 {
		var t [4]byte
		copy(t[:], q[12:16])
		copy(q[12:16], q[16:20])
		copy(q[16:20], t[:])
	}
	select {
	case d.ch <- q:
	case <-d.done:
	}
	return len(p), nil
}
func (d *swapEchoDevice) Read(p []byte) (int, error) {
	select {
	case q := <-d.ch:
		return copy(p, q), nil
	case <-d.done:
		return 0, net.ErrClosed
	}
}
func (d *swapEchoDevice) SetReadDeadline(time.Time) error { return nil }

func innerPkt(src, dst string, payload []byte) []byte {
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	p[2], p[3] = byte(len(p)>>8), byte(len(p))
	p[9] = 17 // UDP (proto is irrelevant to the hub's inner-IP demux)
	copy(p[12:16], net.ParseIP(src).To4())
	copy(p[16:20], net.ParseIP(dst).To4())
	copy(p[20:], payload)
	return p
}
