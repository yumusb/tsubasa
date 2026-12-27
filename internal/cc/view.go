// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import "time"

// View is the path as its account has it at one moment: what whatever sends
// on it goes by.
type View struct {
	SRTT, RTTVar time.Duration // the round trip smoothed, and how far samples lie from it; 0 before the first
	LastRTT      time.Duration
	MinRTT       time.Duration // the shortest of the last ten to twenty seconds
	Queue        time.Duration // on the way out, by the last report
	Stood        time.Duration // the shortest it was in the last round trip
	Out          time.Duration // the way out, smoothed, by two clocks: to be compared with other paths' of one session (Estimator.Out)
	OutLeast     time.Duration // and its shortest of late: with no queue but what others keep there
	OutKnown     bool
	OwnLoss      float64 // the path's loss, by what the sender did not push, and as if two packets more had been counted, one of them lost

	InFlight  int       // bytes sent that no report has passed
	Since     time.Time // when the first of them went that the far end answers at once; zero if that is not known, or there are none
	Heard     time.Time // when the last report came
	Window    int       // the most the rate control lets there be
	First     int       // and let there be at the first
	Pacing    float64   // bytes per second it sends at
	Bandwidth float64   // bytes per second the path delivers; 0 before it is known
	BDP       int       // the path's worth: that rate over the round trip with no queue of this end's on it
	MSS       int
	ProbeRTT  bool // the rate control is emptying its share of the path

	Delivered uint64        // bytes the far end has counted in all
	At        time.Duration // by its clock as the last of them came
	// Packets whose fate reports have told, and those of them that did not
	// arrive: counts that only grow, for whoever keeps its own measure of
	// the path's loss.
	Fated, Lost uint64
	// And of those that the sender did not push (OwnLoss).
	OwnFated, OwnLost float64
	// The longest datagram known to have come through, 0 while none is; and the length from
	// which none comes any more, 0 while the longest do (Sample.Vanished).
	Passes, Drops int

	Mode         string
	Round        uint64
	Filled       bool
	Steady       bool      // and what finding the rate put in the queue is gone
	Sought       time.Time // when the last look for more began, if none was found
	Sampled      bool      // the estimate holds a sample the application did not hold back
	Told         bool      // the sender says what it has waiting, so LimitedUntil says whether it holds back
	LimitedUntil uint64
	LossFactor   float64
	LossBelow    float64 // loss of what was sent below the path's rate, when LossKnown
	LossAt       float64 // and at it
	LossKnown    bool
	Overdriven   bool
	Knee         float64
	Resume       string
	Keep         time.Duration // the queue the rate keeps on the way out while it cruises
}

// InitialRTT is the round trip a path is taken to have before one is
// measured.
const InitialRTT = 300 * time.Millisecond

// View is the path as it stands.
func (e *Estimator) View() View {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.rate
	least, _ := r.least.min()
	near, _ := e.near.min()
	var passes, drops int
	if e.lengths != nil {
		passes, drops = e.lengths.passes, e.lengths.drops
	}
	var since time.Time
	if si := e.sentAt(e.oldest); si != nil && e.sum > e.ackSum {
		since = e.epoch.Add(si.at)
	}
	return View{
		SRTT: e.srtt, RTTVar: e.rttvar, LastRTT: e.lastRTT, MinRTT: least, Queue: e.queue, Stood: r.qLast,
		Out: e.out, OutLeast: near, OutKnown: e.outOK, First: r.initCwnd, OwnLoss: (e.own.sent - e.own.recv + 1) / (e.own.sent + 2),
		InFlight: int(e.sum - e.ackSum), Since: since, Heard: e.heard, Window: r.cwnd(), Pacing: r.pacingRate(e.srtt),
		Bandwidth: r.bw.get(), BDP: r.bdp(), MSS: r.mss, ProbeRTT: r.mode == bbrProbeRTT,
		Delivered: e.last.Bytes, At: e.last.RecvAt, Fated: e.fated, Lost: e.lost, OwnFated: e.ownFated, OwnLost: e.ownLost,
		Passes: passes, Drops: drops,
		Mode: r.mode.String(), Round: r.round, Filled: r.filled, Steady: r.mode == bbrProbeBW, Sought: r.sought, Sampled: r.pathSampled, Told: e.told, LimitedUntil: e.limitedUntil,
		LossFactor: r.lossFactor(), LossBelow: r.lossDown, LossAt: r.lossUp, LossKnown: r.fateRuns > 0,
		Overdriven: r.congested, Knee: r.knee, Resume: r.cr.outcome, Keep: r.keep(),
	}
}

// Offer is what a sender says before it sends: it has waiting bytes that
// could go now. When that and what is on its way cannot fill the path, what
// is sent now measures how fast it was sent, not how fast the path is: its
// rate samples do not lower the estimate, and nothing is concluded from
// them about where the path's limit lies. Before there is an estimate,
// Linux's rule: less than a packet waiting, and room in the window.
//
// A sender that cannot say what waits -- the relay, of an application's
// datagrams -- passes a negative count. Two things then show that it sends
// all the path takes, whatever it has: the rate has just held one of its
// datagrams back (Held), or its packets wait in a queue on the way out.
// Without either it is taken to send less than the path would carry -- once
// something is known of the path: before the first round trip there is
// nothing to tell by, and what is sent then is not put down as sent below
// the path's rate, whose losses would be the path's own.
//
// It reports whether what is sent now is so taken.
func (e *Estimator) Offer(waiting int, now time.Time) (limited bool) {
	e.mu.Lock()
	e.changes.Add(1)
	e.told = true
	defer e.mu.Unlock()
	r := e.rate
	inflight := e.sum - e.ackSum
	if waiting < 0 {
		rtt := e.srtt
		if rtt == 0 {
			rtt = InitialRTT
		}
		held := !e.heldAt.IsZero() && now.Sub(e.heldAt) < rtt
		switch {
		case held:
			r.crCheck(now, r.initCwnd+1) // it held one back: more waits than the start allows
		case r.cr.state == crUnvalidated:
			r.crCheck(now, 0) // the unvalidated round trip ends when it ends
		}
		queued := e.queue > time.Duration(float64(r.minRTT)*(startupQueueRTT-1))+2*time.Millisecond
		if held || queued || r.minRTT == 0 {
			e.limitedUntil = 0
		} else {
			e.limitedUntil = max(e.limitedUntil, e.last.Bytes+inflight+1)
		}
		return e.limitedUntil > 0
	}
	r.crCheck(now, waiting)
	if bw := r.bw.get(); (bw > 0 && inflight+uint64(waiting) < uint64(r.bdp())) ||
		(bw == 0 && waiting < r.mss && int(inflight) < r.cwnd()) {
		e.limitedUntil = max(e.limitedUntil, e.last.Bytes+inflight+uint64(waiting)+1)
	}
	return e.limitedUntil > 0
}

// Held is what the relay says when the path's rate has held a datagram
// back, to wait or not to go at all: the sender has more than the rate
// lets through.
func (e *Estimator) Held(now time.Time) {
	e.mu.Lock()
	e.changes.Add(1)
	e.heldAt, e.limitedUntil = now, 0
	e.mu.Unlock()
}

// Gap is what a sender says when it sends again after going without
// sending while it had something to send and room to send it: how long it
// went (cc.Rate.Gap).
func (e *Estimator) Gap(d time.Duration) {
	e.mu.Lock()
	e.changes.Add(1)
	e.rate.Gap(d)
	e.mu.Unlock()
}

// Still has the rate control stay with what it knows until then: it sends at the rate
// it has found, tries no other, and takes from what becomes of the packets sent
// meanwhile only that the path carries more than that, if it does. It is for a sender
// that means to send less than the path's rate for a while, or more than its share.
func (e *Estimator) Still(until time.Time) {
	e.mu.Lock()
	e.changes.Add(1)
	e.rate.still = until
	e.mu.Unlock()
}

// Seek has the rate control look for more now, and not when its cycle comes to that.
func (e *Estimator) Seek(now time.Time) {
	e.mu.Lock()
	e.changes.Add(1)
	if r := e.rate; r.mode == bbrProbeBW && r.cycleIdx >= 2 && r.probed.IsZero() {
		r.fruitless = 0
		r.beginProbe(now)
	}
	e.mu.Unlock()
}

// Reach has the rate control look for more from what the path has been seen to carry so
// far, at once and by as much again, and on from there while there is room, a probe at a
// time. A start that is under way it ends.
func (e *Estimator) Reach(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.changes.Add(1)
	r := e.rate
	if r.bw.get() == 0 || r.mode == bbrProbeRTT {
		return
	}
	if r.mode != bbrProbeBW {
		r.filled = true
		r.enterProbeBW(now)
	}
	r.over = 1
	r.beginProbe(now)
}

// Dry is what a sender says when it had room to send and nothing to send:
// rates measured from here on say little about the path.
func (e *Estimator) Dry() {
	e.mu.Lock()
	e.changes.Add(1)
	e.limitedUntil = e.last.Bytes + (e.sum - e.ackSum) + 1
	e.mu.Unlock()
}

// Retained is what the account has measured of its path, for a session that
// takes this one's place (Resume).
func (e *Estimator) Retained() (Resume, bool) {
	v := e.View()
	if v.Bandwidth <= 0 || v.MinRTT <= 0 {
		return Resume{}, false
	}
	r := Resume{Bandwidth: v.Bandwidth, MinRTT: v.MinRTT, More: !v.Filled}
	if v.LossKnown {
		r.Loss = v.LossBelow
	}
	r.Seen, _ = e.Loss()
	return r, true
}

// Resume gives the path what an earlier session measured of it: the rate
// control starts near that rate, carefully (resume.go). Once for a path.
func (e *Estimator) Resume(r Resume) {
	e.mu.Lock()
	e.changes.Add(1)
	e.rate.crStart(r)
	e.mu.Unlock()
}

// Seed gives the account a round trip to go by until a report measures
// one: the handshake's.
func (e *Estimator) Seed(rtt time.Duration) {
	e.mu.Lock()
	e.changes.Add(1)
	if e.srtt == 0 && rtt > 0 {
		e.srtt, e.rttvar, e.seeded = rtt, rtt/2, true
	}
	e.mu.Unlock()
}

// PacingRate is the rate the path is sent on at, bytes per second.
func (e *Estimator) PacingRate() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rate.pacingRate(e.srtt)
}
