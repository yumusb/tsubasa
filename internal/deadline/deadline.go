// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package deadline is the read deadline of what is read from a channel. As a
// socket's, it ends a read that is under way: when it passes, and at once when
// it is moved to now.
package deadline

import (
	"sync"
	"time"
)

// A Deadline is when a wait gives up. The zero value never does.
type Deadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	passed chan struct{}
}

// Passed is closed once the deadline has passed. A wait takes it as it begins,
// and goes by the deadline as it is moved from then on.
func (d *Deadline) Passed() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.passed == nil {
		d.passed = make(chan struct{})
	}
	return d.passed
}

// Set moves the deadline to t. The zero time takes it away.
func (d *Deadline) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.passed // the timer has gone off, and is closing it
	}
	d.timer = nil
	if d.passed == nil {
		d.passed = make(chan struct{})
	}
	select {
	case <-d.passed: // for the waits before this
		d.passed = make(chan struct{})
	default:
	}
	switch left := time.Until(t); {
	case t.IsZero():
	case left <= 0:
		close(d.passed)
	default:
		passed := d.passed
		d.timer = time.AfterFunc(left, func() { close(passed) })
	}
}
