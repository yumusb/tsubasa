// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import "time"

// Careful Resume (RFC 9959). A path that an earlier session measured need not find its rate again
// from the initial window, one doubling a round trip, which over 230 ms took the first two seconds
// of every transfer. It starts near the rate it was told of instead:
//
//   - Reconnaissance: as any connection, until it has a round trip sample and more to send than
//     the initial window allows. A round trip outside half to twice the remembered one says that
//     the path is another: the memory is not used.
//   - Unvalidated: for one round trip it paces at half the remembered rate, the random loss it was
//     told of made up for.
//   - Validating: when that has been acknowledged or found lost. Loss well above the remembered
//     one, or round trips that grew a queue, mean that the path cannot carry it: it goes back to
//     half of what was delivered and starts over from there. Otherwise it goes on upward, as
//     startup does.
//
// What is remembered, and where, is the caller's (relay/streams.go).

// Resume is what an earlier session measured of the path.
type Resume struct {
	Bandwidth float64       // bytes per second delivered
	MinRTT    time.Duration // the shortest round trip
	Loss      float64       // random loss, 0..1; 0 when it was not measured
	// Seen is the share of its packets the earlier connection lost towards
	// its end, whatever lost them. The jump is judged against it: a
	// connection that ended before it had told the path's own loss from the
	// rest remembers no random loss, and judged against none, a jump on a
	// path that loses a fifth of everything retreated every time.
	Seen float64
	// More says that the path had not been seen full: it carries that, and may
	// carry any amount more.
	More bool
}

type crState uint8

const (
	crOff crState = iota
	crRecon
	crUnvalidated
	crValidating
	crDone
)

// careful is a connection's Careful Resume state; the loop owns it.
type careful struct {
	state    crState
	hint     Resume
	until    time.Time // the unvalidated round trip ends
	sent     float64   // bytes sent unvalidated
	fate     phaseFate // what became of them
	maxRTT   time.Duration
	outcome  string // for Stats: "jumped", "retreated", "not used: ..."
	jumpedAt time.Time
}

const (
	crRTTLow       = 0.5 // a round trip below this share of the remembered one: another path
	crRTTHigh      = 2.0 // or above this multiple
	crQueueRTT     = 1.5 // validating round trips this far over the minimum grew a queue
	crExcessLoss   = 0.05
	crPhase        = 4 // the fate bucket of packets sent unvalidated
	crRetreatShare = 0.5
	crCeiling      = 0.9 // a validated jump's startup ends at this share of the remembered rate
)

func (b *Rate) crStart(r Resume) {
	if r.Bandwidth <= 0 || r.MinRTT <= 0 || b.cr.state != crOff {
		return
	}
	b.cr = careful{state: crRecon, hint: r, outcome: "waiting"}
}

// crCheck moves the resume on, before a sender with waiting bytes to send
// sends them.
func (b *Rate) crCheck(now time.Time, waiting int) {
	cr := &b.cr
	switch cr.state {
	case crRecon:
		if b.minRTT == 0 || waiting <= b.initCwnd {
			return // no round trip yet, or no more to send than the start allows anyway
		}
		lo := time.Duration(float64(cr.hint.MinRTT) * crRTTLow)
		hi := time.Duration(float64(cr.hint.MinRTT) * crRTTHigh)
		if b.minRTT < lo || b.minRTT > hi {
			cr.state, cr.outcome = crDone, "not used: the round trip differs"
			return
		}
		if cr.hint.More && crRetreatShare*cr.hint.Bandwidth*b.minRTT.Seconds() < float64(b.initCwnd) {
			cr.state, cr.outcome = crDone, "not used: any path is taken to carry as much"
			return
		}
		b.jump(cr.hint, b.minRTT)
		cr.state, cr.until, cr.jumpedAt, cr.outcome = crUnvalidated, now.Add(b.minRTT), now, "jumped"
	case crUnvalidated:
		if cr.sent == 0 {
			cr.until, cr.jumpedAt = now.Add(b.minRTT), now // what waits may not go yet: the round trip begins with what does
		} else if !now.Before(cr.until) {
			cr.state = crValidating
			b.crJudge() // a short burst is all accounted for by now, and nothing else would judge it
		}
	}
}

// sendPhase is the bucket a packet sent now is counted in.
func (b *Rate) sendPhase(limited bool) uint8 {
	if b.cr.state == crUnvalidated {
		return crPhase
	}
	return b.phase(limited)
}

func (b *Rate) crFate(delivered, lost float64) {
	b.cr.fate.lost += lost
	b.cr.fate.delivered += delivered
	b.crJudge()
}

func (b *Rate) crJudge() {
	cr := &b.cr
	if cr.state != crValidating || cr.fate.lost+cr.fate.delivered < cr.sent-0.5 || cr.fate.lost+cr.fate.delivered == 0 {
		return
	}
	loss := cr.fate.lost / (cr.fate.lost + cr.fate.delivered)
	queue := b.minRTT > 0 && cr.maxRTT > time.Duration(float64(b.minRTT)*crQueueRTT)+10*time.Millisecond
	usual := max(cr.hint.Loss, cr.hint.Seen)
	if loss > usual+max(crExcessLoss, usual/2) || queue {
		b.retreat(crRetreatShare * cr.fate.delivered / max(cr.until.Sub(cr.jumpedAt), b.minRTT).Seconds())
		cr.outcome = "retreated"
	} else {
		ceiling := cr.hint.Bandwidth
		if cr.hint.More {
			ceiling = 0
		}
		b.resumeStartup(ceiling)
		cr.outcome = "validated"
	}
	cr.state = crDone
}

func (b *Rate) crRTT(rtt time.Duration) {
	if b.cr.state == crUnvalidated || b.cr.state == crValidating {
		b.cr.maxRTT = max(b.cr.maxRTT, rtt)
	}
}

// jump starts the controller at half the remembered rate, its random loss
// made up for, pacing at that rate (gain 1) for the unvalidated round trip.
func (b *Rate) jump(r Resume, rtt time.Duration) {
	b.bw.update(b.bwRound, crRetreatShare*r.Bandwidth)
	if b.minRTT == 0 || rtt < b.minRTT {
		b.minRTT = rtt
	}
	if r.Loss > 0 && b.fateRuns == 0 {
		b.lossDown, b.fateRuns = r.Loss, 1
		b.fate[0] = phaseFate{(1 - r.Loss) * 65536, r.Loss * 65536} // as if of 64 kB
	}
	b.mode, b.pacingGain, b.cwndGain = bbrStartup, 1, 2
	b.hold = true
}

// resumeStartup goes on from a validated jump probing upward, as startup does.
func (b *Rate) resumeStartup(ceiling float64) {
	b.mode, b.pacingGain, b.cwndGain = bbrStartup, bbrHighGain, bbrHighGain
	b.fullBw, b.fullBwRounds, b.inflatedRound, b.hold = 0, 0, 0, false
	b.ceiling = ceiling
}

// retreat drops what the jump assumed and starts over from rate.
func (b *Rate) retreat(rate float64) {
	b.bw = maxFilter{}
	if rate > 0 {
		b.bw.update(b.bwRound, rate)
	}
	b.enterStartup()
	b.fullBw, b.fullBwRounds, b.inflatedRound, b.filled, b.hold = 0, 0, 0, false, false
	b.ceiling = 0
}
