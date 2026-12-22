// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import "time"

// View is the path as its account has it at one moment: what whatever sends
// on it goes by.
type View struct {
	SRTT, RTTVar time.Duration // the round trip smoothed, and how far samples lie from it; 0 before the first
	LastRTT      time.Duration
	MinRTT       time.Duration // the path's with no queue of this end's on it, as the rate control holds it
	Queue        time.Duration // on the way out, by the last report

	InFlight  int     // bytes sent that no report has passed
	Window    int     // the most the rate control lets there be
	Pacing    float64 // bytes per second it sends at
	Bandwidth float64 // bytes per second the path delivers; 0 before it is known
	BDP       int     // the path's worth: that rate over the shortest round trip
	MSS       int
	ProbeRTT  bool // the rate control is emptying its share of the path

	Delivered uint64 // bytes the far end has counted in all
	// Packets whose fate reports have told, and those of them that did not
	// arrive: counts that only grow, for whoever keeps its own measure of
	// the path's loss.
	Fated, Lost uint64

	Mode         string
	Round        uint64
	Filled       bool
	Sampled      bool // the estimate holds a sample the application did not hold back
	Told         bool // the sender says what it has waiting, so LimitedUntil says whether it holds back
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
	return View{
		SRTT: e.srtt, RTTVar: e.rttvar, LastRTT: e.lastRTT, MinRTT: r.minRTT, Queue: e.queue,
		InFlight: int(e.sum - e.ackSum), Window: r.cwnd(), Pacing: r.pacingRate(e.srtt),
		Bandwidth: r.bw.get(), BDP: r.bdp(), MSS: r.mss, ProbeRTT: r.mode == bbrProbeRTT,
		Delivered: e.last.Bytes, Fated: e.fated, Lost: e.lost,
		Mode: r.mode.String(), Round: r.round, Filled: r.filled, Sampled: r.pathSampled, Told: e.told, LimitedUntil: e.limitedUntil,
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
	e.heldAt, e.limitedUntil = now, 0
	e.mu.Unlock()
}

// Gap is what a sender says when it sends again after going without
// sending while it had something to send and room to send it: how long it
// went (cc.Rate.Gap).
func (e *Estimator) Gap(d time.Duration) {
	e.mu.Lock()
	e.rate.Gap(d)
	e.mu.Unlock()
}

// Dry is what a sender says when it had room to send and nothing to send:
// rates measured from here on say little about the path.
func (e *Estimator) Dry() {
	e.mu.Lock()
	e.limitedUntil = e.last.Bytes + (e.sum - e.ackSum) + 1
	e.mu.Unlock()
}

// Retained is what the account has measured of its path, for a session that
// takes this one's place (Resume): nothing until startup has seen the pipe
// full.
func (e *Estimator) Retained() (Resume, bool) {
	v := e.View()
	if !v.Filled || v.Bandwidth <= 0 || v.MinRTT <= 0 {
		return Resume{}, false
	}
	r := Resume{Bandwidth: v.Bandwidth, MinRTT: v.MinRTT}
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
	e.rate.crStart(r)
	e.mu.Unlock()
}

// Seed gives the account a round trip to go by until a report measures
// one: the handshake's.
func (e *Estimator) Seed(rtt time.Duration) {
	e.mu.Lock()
	if e.srtt == 0 && rtt > 0 {
		e.srtt, e.rttvar = rtt, rtt/2
	}
	e.mu.Unlock()
}

// PacingRate is the rate the path is sent on at, bytes per second.
func (e *Estimator) PacingRate() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rate.pacingRate(e.srtt)
}
