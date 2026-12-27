// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
)

// The batch sender owns the samples. The stream builder reads only limit.
// All paths on a stream share one packet builder, so use one conservative
// ceiling, independent of the sizes negotiated on other connections.
type streamWireBudget struct {
	limit                          atomic.Int32
	peer                           netip.Addr
	refresh, sample, hold          time.Time
	route, budget, sent, bad, good int
}

func (w *streamWireBudget) observe(now time.Time, peer *net.UDPAddr, l *link.Link, path uint8, count int) {
	addr := peer.AddrPort().Addr().Unmap()
	if w.peer != addr {
		w.peer = addr
		w.route, w.budget, w.sent, w.bad, w.good = 0, 0, 0, 0, 0
		w.hold = time.Time{}
		w.refresh = time.Time{}
		w.sample = now.Add(time.Second)
		w.limit.Store(0)
	}
	w.sent += count
	if now.Before(w.sample) || w.sent < 256 {
		return
	}
	w.sent = 0
	w.sample = now.Add(time.Second)
	if !now.Before(w.refresh) {
		w.refresh = now.Add(time.Minute)
		w.route = routePayload(peer)
	}
	loss, known := l.Account(path).Loss()
	w.update(now, l.StreamWireLimit(), loss, known)
}

func (w *streamWireBudget) update(now time.Time, maximum int, loss float64, known bool) {
	if w.route > 0 {
		maximum = min(maximum, w.route)
	}
	if w.budget == 0 || w.budget > maximum {
		w.budget = maximum
	}
	if known && !now.Before(w.hold) {
		// Loss alone does not prove fragmentation. Try a bounded reduction
		// only after consecutive busy samples, then allow clean paths to grow.
		if loss >= 0.05 {
			w.bad++
		} else {
			w.bad = 0
		}
		if loss <= 0.01 {
			w.good++
		} else {
			w.good = 0
		}
		if w.bad >= 2 {
			w.budget = max(min(maximum, 1280-48), w.budget-64)
			w.bad = 0
			w.hold = now.Add(5 * time.Second)
		} else if w.good >= 5 {
			w.budget = min(maximum, w.budget+32)
			w.good = 0
		}
	}
	w.limit.Store(int32(w.budget))
}

func (w *streamWireBudget) tooLarge(now time.Time, peer *net.UDPAddr, bufs [][]byte) {
	largest := 0
	for _, b := range bufs {
		largest = max(largest, len(b))
	}
	w.route = routePayload(peer)
	next := w.route
	if next == 0 || next >= largest {
		next = max(1280-48, largest-64)
	}
	if w.budget > 0 {
		next = min(next, w.budget)
	}
	w.budget = next
	w.limit.Store(int32(next))
	w.hold = now.Add(10 * time.Second)
	w.refresh = now.Add(time.Minute)
	w.bad, w.good = 0, 0
}
