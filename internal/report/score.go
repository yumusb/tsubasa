// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package report

import (
	"math"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
)

// tally is what a score is made of, over some time. The score is how good a
// line the session goes by, out of a hundred, by the rulers it chooses its paths
// with: a point goes for each link.LeastDelay an answer takes and each
// link.LeastLoss of what is sent that the line loses, the least differences it
// changes its path for. It is the line's own loss, before repair. Time in which
// nothing got through is worth nothing.
//
// How long a way is counts whether the server is far or the way a roundabout
// one: a tunnel sees the time and not the reason.
type tally struct {
	up, down    float64 // seconds measured, and seconds in which nothing got through
	delay, loss float64 // over the first, summed: seconds to allow for an answer, and the share of what is sent there and back that is lost
}

// state is a line as a look found it. It holds until the next one.
type state struct {
	known, silent bool
	delay, loss   float64
}

// stateOf is of the paths that carry the traffic, each way's, the mean.
func stateOf(s Sample) state {
	var delay, out, in float64
	var n, nOut, nIn int
	for _, p := range s.Paths {
		if p.Active && p.SRTT > 0 {
			delay += (p.SRTT + 4*p.RTTVar).Seconds() // what a sender allows for one (RFC 6298)
			n++
		}
		if p.Active && p.OutKnown {
			out += p.LossOut
			nOut++
		}
		if p.CarriesIn && p.InKnown {
			in += p.LossIn
			nIn++
		}
	}
	return state{
		known: n > 0, silent: s.Silent, delay: delay / float64(max(n, 1)),
		loss: 1 - (1-out/float64(max(nOut, 1)))*(1-in/float64(max(nIn, 1))),
	}
}

// add counts s for as long as it held.
func (t *tally) add(s state, held time.Duration) {
	switch secs := held.Seconds(); {
	case secs <= 0:
	case s.silent:
		t.down += secs
	case s.known:
		t.up, t.delay, t.loss = t.up+secs, t.delay+s.delay*secs, t.loss+s.loss*secs
	}
}

// score is what the tally comes to; ok is false while nothing was measured.
func (t tally) score() (points int, ok bool) {
	if t.up+t.down == 0 {
		return 0, false
	}
	cost := t.delay/link.LeastDelay.Seconds() + t.loss/link.LeastLoss + 100*t.down
	return int(math.Round(max(100-cost/(t.up+t.down), 0))), true
}

// Recent is a line's scoreboard: its score of the last two minutes.
type Recent struct {
	mu    sync.Mutex
	looks []look // oldest first, the first holding from before the two minutes
}

type look struct {
	at time.Time
	state
}

const recent = 2 * time.Minute

// Observe is the monitor's look at the line, at s.At.
func (r *Recent) Observe(s Sample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	past := 0
	for past+1 < len(r.looks) && s.At.Sub(r.looks[past+1].at) >= recent {
		past++
	}
	r.looks = append(r.looks[:copy(r.looks, r.looks[past:])], look{s.At, stateOf(s)})
}

// Score is the score up to now, once there is something to go by.
func (r *Recent) Score(now time.Time) (points int, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var t tally
	for i, l := range r.looks {
		from, to := l.at, now
		if i+1 < len(r.looks) {
			to = r.looks[i+1].at
		}
		if since := now.Add(-recent); from.Before(since) {
			from = since
		}
		t.add(l.state, to.Sub(from))
	}
	return t.score()
}
