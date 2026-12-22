// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import "time"

// Pacer is a token bucket that spaces a send stream out to a target byte rate.
// It is used by the relay to hold application datagrams to the path's rate
// under -cc: bursts are smoothed instead of slamming the bottleneck, and under
// sustained overload datagrams are shed (an unreliable tunnel must not build an
// unbounded queue). It is NOT goroutine-safe: one Pacer per send goroutine.
type Pacer struct {
	tokens   float64
	maxBurst float64
	last     time.Time

	held bool // the last datagram had to wait, or did not go

	now   func() time.Time    // the clock, and
	sleep func(time.Duration) // the wait: the runtime's, except under test
}

// Held says whether the datagram Pace was last asked about was held back:
// it waited for its turn, or was shed.
func (p *Pacer) Held() bool { return p.held }

// burstAllowance is how much sending time the bucket may hold. It is there for
// a sleep that wakes late to make up what came due meanwhile, and the runtime's
// sleeps overrun by about a millisecond; two is what quic-go's pacer allows
// (its minPacingDelay plus TimerGranularity). Held in time and not in bytes, it
// is the same small thing on a slow link as on a fast one: a fixed 64 KiB is
// six milliseconds at ten megabytes a second and a whole second at sixty
// kilobytes, sent at once after any pause that long. It is never less than
// the datagram in hand: see Pace.
const burstAllowance = 2 * time.Millisecond

// NewPacer returns a pacer allowing bursts of burstAllowance at the paced rate,
// and never more than maxBurst bytes (<=0 -> 64 KiB).
func NewPacer(maxBurst float64) *Pacer {
	if maxBurst <= 0 {
		maxBurst = 64 * 1024
	}
	return &Pacer{maxBurst: maxBurst, last: time.Now(), now: time.Now, sleep: time.Sleep}
}

// Pace admits one datagram of n bytes at the given rate (bytes/sec). rate <= 0
// means "no limit" (e.g. before the controller has an estimate) and admits
// immediately. Otherwise it sleeps up to maxWait to accumulate tokens; if more
// than maxWait would be needed it returns drop=true rather than add latency.
//
// A sleep runs over: the runtime wakes a sleeper about a millisecond late. The
// tokens are counted from the time that really passed, so what the overrun
// earned, up to burstAllowance, goes to the datagrams that follow. Counting
// only the sleep asked for would make every datagram wait out a sleep of its
// own, and cap the stream near a thousand datagrams a second whatever rate was
// asked. Time lost beyond the allowance -- a process descheduled for tens of
// milliseconds -- is not made up: the path was not being sent into, and what
// its queue does with a burst of the arrears is the delay pacing is there to avoid.
func (p *Pacer) Pace(rate float64, n int, maxWait time.Duration) (drop bool) {
	p.held = false
	if rate <= 0 {
		return false
	}
	now := p.now()
	p.tokens += rate * now.Sub(p.last).Seconds()
	depth := rate * burstAllowance.Seconds()
	if depth > p.maxBurst {
		depth = p.maxBurst
	}
	if depth < float64(n) {
		// A bucket shallower than the datagram in hand admits it only after
		// a wait, however long the sender was silent before: at a low rate
		// every datagram of a sparse stream waited, or was shed.
		depth = float64(n)
	}
	if p.tokens > depth {
		p.tokens = depth
	}
	p.last = now
	if p.tokens >= float64(n) {
		p.tokens -= float64(n)
		return false
	}
	p.held = true
	wait := time.Duration((float64(n) - p.tokens) / rate * float64(time.Second))
	if wait > maxWait {
		return true // shed rather than queue unboundedly
	}
	p.sleep(wait)
	now = p.now()
	p.tokens += rate*now.Sub(p.last).Seconds() - float64(n)
	p.last = now
	return false
}

// Spend takes n more bytes out of what may be sent, for what went beyond
// what Pace let through: the next to ask waits that much longer.
func (p *Pacer) Spend(n int) { p.tokens -= float64(n) }
