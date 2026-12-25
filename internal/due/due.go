// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package due has something done when the first of many things is due, and
// nothing while none is: in place of looking, every so often, for what has
// been kept long enough.
package due

import (
	"sync"
	"time"
)

// A Timer calls a function at the soonest of the times it was given since it
// last did. The zero value waits for the first.
type Timer struct {
	mu sync.Mutex
	at time.Time // when it is to; zero: it is not
	t  *time.Timer
}

// In has f called d from now, unless it is to be sooner. f is the same each
// time, and says when it is to be called next, by In, for what is not due yet.
func (t *Timer) In(d time.Duration, f func()) {
	at := time.Now().Add(d)
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case !t.at.IsZero() && !at.Before(t.at):
		return
	case t.t == nil:
		t.t = time.AfterFunc(d, func() {
			t.mu.Lock()
			t.at = time.Time{}
			t.mu.Unlock()
			f()
		})
	default:
		t.t.Reset(d)
	}
	t.at = at
}

// Stop has it called no more, until the next In.
func (t *Timer) Stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.t != nil {
		t.t.Stop()
	}
	t.at = time.Time{}
}
