// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import "time"

// receiveCredit only affects future per-stream grants. Never retract credit
// already announced, or change the negotiated connection window.
type receiveCredit struct {
	at    time.Time
	read  uint64
	limit uint64
}

func (c *receiveCredit) update(now time.Time, rtt time.Duration, read, top, held uint64) {
	const floor = 4 << 20
	const ceiling = 24 << 20
	if top <= floor || rtt <= 0 {
		return
	}
	if top > ceiling {
		top = ceiling
	}
	if c.at.IsZero() || read < c.read {
		initial := max(uint64(8<<20), top/2)
		*c = receiveCredit{at: now, read: read, limit: min(top, initial)}
		return
	}
	// Evaluate over several RTTs to avoid reacting to one reordered burst.
	elapsed := now.Sub(c.at)
	if elapsed < max(4*rtt, 500*time.Millisecond) {
		return
	}
	payload := read - c.read
	c.at, c.read = now, read
	if payload < 1<<20 {
		return
	}
	// A reader that is keeping up leaves little unread data. A paused
	// reader must not cause the cap to grow, even if the sender fills it.
	readerKeepsUp := held <= max(uint64(4<<20), top*3/4)
	if readerKeepsUp {
		c.limit = min(top, c.limit+(8<<20))
	}
}
