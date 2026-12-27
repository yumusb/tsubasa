// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// What an arriving packet calls for -- a report, an answer, a naming -- is done by
// whoever took it, at once (EventAnswer). What an end has to say of itself goes
// at once too, unless it waits to be spoken to (Answered). Only what does not happen
// is waited for, and has a time: a question that is not answered, a declaration that
// is not named, a path that nothing keeps measured, a generation that does not fill,
// a packet that does not come. That time sets the session's alarm (By); whoever
// looks after the session sleeps until it goes off, and has a Round. Nothing is
// looked at to see whether it has changed, and a session with nothing to do is left
// alone.

const never = math.MaxInt64

// alarm goes off at the soonest time it was set for.
type alarm struct {
	from  time.Time    // what at is counted from
	at    atomic.Int64 // never: not set
	mu    sync.Mutex   // of the timer
	timer *time.Timer
}

func (a *alarm) init(now time.Time) {
	a.from, a.timer = now, time.NewTimer(never)
	a.at.Store(never)
}

func (a *alarm) by(t time.Time) {
	n := int64(t.Sub(a.from))
	if n >= a.at.Load() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if n < a.at.Load() {
		a.at.Store(n)
		a.timer.Reset(time.Until(t))
	}
}

// due is the soonest of the times it is told; zero for none.
type due struct{ time.Time }

func (d *due) by(t time.Time) {
	if d.IsZero() || t.Before(d.Time) {
		d.Time = t
	}
}

// onClock is the time n, in unix nanoseconds, by the clock now was read from. What was
// written down lies ahead only where the clock has been set back since: that is long ago.
func onClock(now time.Time, n int64) time.Time {
	d := time.Duration(n - now.UnixNano())
	if d > time.Second {
		d = -time.Hour
	}
	return now.Add(d)
}

// Alarm goes off when a Round is due.
func (l *Link) Alarm() <-chan time.Time { return l.alarm.timer.C }

// By has the alarm go off at t, if it was not to sooner.
func (l *Link) By(t time.Time) { l.alarm.by(t) }

// Round returns the datagrams that are due, and sets the alarm for the next.
func (l *Link) Round(now time.Time) [][]byte {
	l.alarm.at.Store(never) // what comes to be due from here on sets it again
	if l.PQPending() {
		return nil // nothing goes yet; the alarm goes off when the keys are there
	}
	var d due
	out := l.probes(now, &d)
	out = append(out, l.lengths(now)...)
	out = append(out, l.tell(now, &d)...)
	out = append(out, l.flush(now, &d)...)
	out = append(out, l.nackScan(now, &d)...)
	if !d.IsZero() {
		if soon := now.Add(time.Millisecond); d.Before(soon) {
			d.Time = soon // what was due and did not go
		}
		l.By(d.Time)
	}
	return out
}
