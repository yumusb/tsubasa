// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package news wakes whoever waits for something to have changed when it has,
// in place of looking again every so often. Telling reads one word while nobody
// waits, so it may be done for every packet.
package news

import "sync/atomic"

// News is told, and waited for. The zero value is ready, and nobody hears what
// a nil one is told.
type News struct{ next atomic.Pointer[chan struct{}] }

// Next is closed at the first Tell from now on. It is taken before what it is
// of is looked at: what changes during the look is then not missed.
func (n *News) Next() <-chan struct{} {
	for {
		if c := n.next.Load(); c != nil {
			return *c
		}
		c := make(chan struct{})
		if n.next.CompareAndSwap(nil, &c) {
			return c
		}
	}
}

// Tell rings the doorbell: something has changed, and whoever waits looks for what.
func (n *News) Tell() {
	if n == nil {
		return
	}
	if c := n.next.Load(); c != nil && n.next.CompareAndSwap(c, nil) {
		close(*c)
	}
}

// Watched says whether somebody waits.
func (n *News) Watched() bool { return n.next.Load() != nil }
