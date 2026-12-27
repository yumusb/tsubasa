// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import (
	"math"
	"math/rand/v2"
	"time"
)

// Rate decides how fast a path is sent on, after BBR (Cardwell et al., 2016):
// it models the path as a bottleneck rate and a minimum round trip, measured
// from the rate at which packets are delivered, and paces at a gain over that
// rate. Loss is not the signal; on a path that drops at random, which loses a
// share of every rate alike, that is what keeps it from slowing down.
type Rate struct {
	mss      int
	initCwnd int

	mode       bbrMode
	pacingGain float64
	cwndGain   float64

	bw      maxFilter // bytes per second, over the last bwRounds that count (bwRound)
	bwRound uint64    // the rounds that have counted: those with enough to send
	fed     bool      // the one under way is such a round
	minRTT  time.Duration
	minAt   time.Time
	own     time.Duration // how long a queue this sender may have: what minRTT was when last asked (ProbeRTT)
	least   windowedMin   // the shortest of the last ten to twenty seconds, whatever minRTT is taken for
	// The shortest round trip of the last round, and of the one under way.
	trip, tripNow time.Duration
	lastRTT       time.Duration // the last sample, and when its packet went
	lastSent      time.Time

	round        uint64
	nextRoundAt  uint64 // delivered bytes that end the current round
	fullBw       float64
	fullBwRounds int
	filled       bool
	pathSampled  bool // the estimate holds a sample that was not application-limited
	cycleIdx     int
	cycleAt      time.Time
	probeRTTFrom uint64        // the round in which what is in flight had come down to its window, plus one; 0 before
	probeRTTMin  time.Duration // the shortest sample since
	rng          *rand.Rand

	// Startup ends early when the round trip grows: a queue is building, and
	// what startup sends beyond it would overflow the bottleneck's buffer.
	roundMinRTT   time.Duration // the shortest of the round under way, as the way out alone makes it (rateSample.out)
	inflatedRound int           // consecutive rounds whose shortest sample showed a queue
	inflatedBw    float64       // the estimate as the first of them ended
	hold          bool          // a Careful Resume jump is being validated: startup's exits wait
	ceiling       float64       // after a validated jump: the remembered rate, where startup stops

	// Loss that does not depend on the sending rate is the path's, not a queue's
	// (fate, below): the rate is raised to make up for it.
	fate      [2]phaseFate // by the gain a packet was sent under, below 1 and 1, of the last rounds
	lossDown  float64      // the share lost of those sent below the estimate: the path's own
	lossUp    float64      // and of those sent at it
	fateRuns  int          // times that has been weighed; 0: it is not known yet
	congested bool         // more was lost at the rate than below it

	// The knee (judgeCycle, below): the rate past which what is sent more is
	// not delivered more, on a path that has one.
	knee       float64       // bytes per second that arrive at it; 0 while none is held
	kneeStep   float64       // the share it is raised by when there is room above it
	raised     bool          // it was raised: the cycles since say whether that holds
	kneeWait   int           // cycles that must show room before it is raised
	kneeClean  int           // and how many have, running
	fruitless  int           // cycles running whose probe found no room
	cycles     uint64        // gain cycles begun
	since      uint64        // the first cycle sent at the rate as it now is
	skip       bool          // the cycle under way leaves its probe out
	probeBw    float64       // the estimate as the cycle began
	probeQ     time.Duration // and the queue on the way out
	probed     time.Time     // when the last probe's last packet went, until it is heard of
	over       float64       // how far over the rate the next probe goes: twice as far as one that found room
	emptyFor   time.Duration // how long the drain takes to be rid of what the last probe sent beyond the rate
	probedFrom time.Time     // when the last probe began
	sought     time.Time     // and the same if it found no more to be had, with enough to send for it to
	cyc        [4]cycleFate  // what became of the last cycles' packets
	sum        [3]phaseFate  // and of the cycles judged, each counting for 3/4 of the one after
	sumCruise  float64       // seconds those cycles cruised, counted the same
	sumCycles  float64       // and how many they are
	mood       mood          // how much the loss of a round differs from the next's

	// Startup that has overrun a limiter (overrun, below): what became of
	// every packet in the round under way, what the last two rounds that
	// ended delivered, and how many rounds running lost more than they
	// delivered.
	roundFate  phaseFate
	roundAt    time.Time // when the round under way began
	lastRound  float64   // bytes per second the round that ended last delivered
	prevRound  float64   // and the one before it
	lossRounds int

	// Startup's top: what became of what its last two rounds sent, the
	// highest it sent at; and, when it ended with nothing of the path's own
	// loss measured yet and something lost, whether it may have ended on a
	// line rather than a knee (againOnLine, below).
	lastFate, topFate phaseFate
	topOpen           bool
	drained           bool // drain has emptied what startup put in the queue: what it sends now goes below the rate

	cr careful // a remembered rate being tried (resume.go)

	still time.Time // until when it stays as it is (Estimator.Still)

	beside beside

	// What the sender leaves between its sends while it has something to
	// send (Gap), smoothed, and how far the gaps lie from that: the queue
	// the path is to hold on the way out so as not to wait for it (keep).
	// And that queue, shortest in the round under way and in the last.
	gapMean, gapDev time.Duration
	qRound, qLast   time.Duration
	qSeen           bool
	// The packets this round hears of went from sentFrom on, for sentFor;
	// the shortest queue that those of each third of that time met.
	sentFrom time.Time
	sentFor  time.Duration
	thirds   [3]time.Duration
	seen     [3]bool
	mixed    bool      // not all of them went at the rate
	cutAt    time.Time // when giveWay last took the estimate down
	// The longest queue on the way out that the last probe, and the drain
	// after it, were told of; and whether it was more than keep, or startup
	// ended with one that was: the path queues what is sent above its rate,
	// and does not drop it.
	qProbe time.Duration
	queues bool
}

// phaseFate counts the bytes sent under one gain that arrived and were lost.
type phaseFate struct{ delivered, lost float64 }

type bbrMode int

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

const (
	bbrHighGain = 2.885 // 2/ln 2: the gain that doubles the rate each round
	// A round that loses more than it delivers, of this many packets at
	// least, is beyond any loss the rate makes up for; startup is over its
	// path when lossRoundsOver such rounds running delivered alike.
	lossRoundPackets   = 32
	lossRoundsOver     = 2
	alikeShare         = 0.6
	startupQueueRTT    = 1.25 // a round's shortest sample this far over the minimum shows a queue
	startupQueueRounds = FullRounds
	fullGrowth         = 1.25 // over three rounds of startup a rate that has grown by less has reached the path's
	bwRounds           = 10
	minRTTWindow       = 10 * time.Second
	minCwndPackets     = 4
	initCwndPackets    = 64
)

// FirstWindow is how many packets a path is sent before anything is known of
// it: a first flight.
const FirstWindow = initCwndPackets

// FullRounds is how many round trips a start goes on for once more brings nothing more,
// to be sure of it. What is over by then has not filled the path.
const FullRounds = 3

// StartGain is how many times as much a path is sent each round trip as the one
// before, until its rate is found.
const StartGain = bbrHighGain

func (m bbrMode) String() string {
	switch m {
	case bbrStartup:
		return "startup"
	case bbrDrain:
		return "drain"
	case bbrProbeBW:
		return "probe-bw"
	case bbrProbeRTT:
		return "probe-rtt"
	}
	return "?"
}

var probeBWGains = [8]float64{1 + probeOver, 1 - probeOver, 1, 1, 1, 1, 1, 1}

const probeOver = 0.25

func NewRate(mss int) *Rate {
	b := &Rate{mss: mss, initCwnd: initCwndPackets * mss, least: windowedMin{window: minRTTWindow}, over: probeOver,
		rng: rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0))}
	b.enterStartup()
	return b
}

func (b *Rate) enterStartup() {
	b.mode, b.pacingGain, b.cwndGain = bbrStartup, bbrHighGain, bbrHighGain
}

// rateSample is what one report says about delivery.
type rateSample struct {
	rate           float64 // bytes per second; 0 when no sample
	priorDelivered uint64  // delivered when the newest acknowledged packet was sent
	appLimited     bool
	rtt            time.Duration // 0 when none
	// out is the round trip as the way out alone would have it: the
	// shortest round trip plus the queue on the way to the peer. A queue is
	// this sender's to answer for where its packets wait in it; one on the
	// way back is the other direction's traffic. 0 when none.
	out time.Duration
	// queue is the queue on the way out; valid when out is.
	queue   time.Duration
	sent    time.Time // when the packet reported on went
	cruised bool      // and whether it went at the rate
}

// onAck folds in a report: delivered is the connection's delivered bytes after it,
// inflight the bytes still unacknowledged.
func (b *Rate) onAck(now time.Time, delivered uint64, rs rateSample, inflight int) {
	if rs.out > 0 && (b.roundMinRTT == 0 || rs.out < b.roundMinRTT) {
		b.roundMinRTT = rs.out
	}
	if rs.out > 0 && (!b.qSeen || rs.queue < b.qRound) {
		b.qRound, b.qSeen = rs.queue, true
	}
	if rs.out > 0 && b.mode == bbrProbeBW && b.cycleIdx < 2 && rs.queue > b.qProbe {
		b.qProbe = rs.queue
	}
	if rs.rtt > 0 && (b.tripNow == 0 || rs.rtt < b.tripNow) {
		b.tripNow = rs.rtt
	}
	if rs.out > 0 && b.sentFor > 0 {
		if !rs.cruised {
			b.mixed = true
		} else if i := int(3 * rs.sent.Sub(b.sentFrom) / b.sentFor); !rs.sent.Before(b.sentFrom) && i < 3 && (!b.seen[i] || rs.queue < b.thirds[i]) {
			b.thirds[i], b.seen[i] = rs.queue, true
		}
	}
	b.startBeside(now, rs)
	if rs.priorDelivered >= b.nextRoundAt {
		b.round++
		b.nextRoundAt = delivered
		if b.fed {
			b.bwRound, b.fed = b.bwRound+1, false
			if b.qSeen && b.qRound > b.keep() {
				// Behind a queue that stood all through it, what arrived is
				// all the path gives: the round counts for three.
				b.bwRound += 2
			}
		}
		if b.tripNow > 0 {
			b.trip, b.tripNow = b.tripNow, 0
		}
		b.prevRound, b.lastRound = b.lastRound, 0
		if d := now.Sub(b.roundAt); !b.roundAt.IsZero() && d > 0 {
			b.lastRound = b.roundFate.delivered / d.Seconds()
		}
		b.checkFullPipe(rs)
		if b.qSeen {
			b.giveWay(now)
			b.checkOverfull(rs.appLimited, b.qRound-b.qLast, now.Sub(b.roundAt))
			b.qLast, b.qSeen = b.qRound, false
		}
		b.checkStartupQueue(rs.appLimited)
		b.roundMinRTT = 0
		f := b.roundFate
		if b.mode == bbrStartup {
			b.topFate = phaseFate{b.lastFate.delivered + f.delivered, b.lastFate.lost + f.lost}
			b.lastFate = f
		}
		if f.delivered+f.lost >= float64(lossRoundPackets*b.mss) && b.pastLine(f) {
			b.lossRounds++
		} else {
			b.lossRounds = 0 // a round that says too little says nothing, of the rounds before it either
		}
		b.mood.round(float64(b.mss))
		b.weighLoss()
		if !b.roundAt.IsZero() {
			b.sentFrom, b.sentFor = b.roundAt, now.Sub(b.roundAt)
		}
		b.seen, b.mixed = [3]bool{}, false
		b.roundFate, b.roundAt = phaseFate{}, now
		b.overrun()
	}
	if rs.rate > 0 && (!rs.appLimited || rs.rate > b.bw.get()) {
		rate := rs.rate
		if b.knee > 0 && rate > b.knee {
			rate = b.knee // more than the path passes for long: a limiter's saved-up burst
		}
		b.bw.update(b.bwRound, rate)
		b.fed = b.fed || !rs.appLimited
		b.pathSampled = b.pathSampled || !rs.appLimited
	}
	// The shortest round trip is the path's with no queue of this sender's on
	// it. A sample as short says so again. When none has for minRTTWindow,
	// either the path has become longer or a queue has stood on it all that
	// time, and a sample taken while this sender fills the path cannot say
	// which: taken for the new minimum, as it was, it made every standing
	// queue the path's length, and the window that goes by it let the queue
	// stand. The sender finds out by emptying its share (ProbeRTT, below).
	// Only a sample of a packet sent with nothing to fill the path with --
	// the first after a pause -- is the path as it is.
	stale := b.minRTT > 0 && now.Sub(b.minAt) > minRTTWindow
	if rs.rtt > 0 {
		b.least.add(rs.rtt, now)
		// Longer at once, by more than any queue grows of what is sent into
		// it: the path is, by its route or by what others have waiting. (A
		// single packet's delay is undone by the next.)
		leapt := rs.rtt - b.lastRTT
		if b.lastRTT > 0 && b.held(rs.rtt) && leapt > (rs.rtt-b.minRTT)/2 && leapt > 2*rs.sent.Sub(b.lastSent) {
			b.minRTT, b.minAt = rs.rtt, now
		}
		b.lastRTT, b.lastSent = rs.rtt, rs.sent
		if b.minRTT == 0 || rs.rtt <= b.minRTT || (stale && rs.appLimited && b.mode != bbrProbeRTT) {
			if b.minRTT == 0 || rs.rtt > b.minRTT || b.own > rs.rtt {
				b.own = rs.rtt
			}
			b.minRTT, b.minAt = rs.rtt, now
		} else if rs.rtt <= b.minRTT+b.keep() && b.mode != bbrProbeRTT {
			// No longer than the queue this sender keeps on purpose: the
			// path is as short as it was, and nothing needs emptying to see
			// it. (ProbeRTT, which empties it, came every ten seconds and
			// took a fifth of a second at half the rate.)
			b.minAt = now
		}
		if b.mode == bbrProbeRTT && b.probeRTTFrom > 0 && (b.probeRTTMin == 0 || rs.rtt < b.probeRTTMin) {
			b.probeRTTMin = rs.rtt
		}
	}
	switch b.mode {
	case bbrStartup:
		if b.filled {
			b.mode, b.pacingGain, b.cwndGain = bbrDrain, 1/bbrHighGain, bbrHighGain
			b.drained = false
			// A start that ended with a queue building filled the path --
			// a path's line has no queue before its knee -- and one at a
			// remembered rate was told it; one that lost nothing has nothing
			// to make up for. Any other may have ended on its path's line.
			b.topOpen = b.fateRuns == 0 && b.topFate.lost > 0 && b.inflatedRound == 0 && b.qLast <= b.aQueue() && b.ceiling == 0 && !b.hold
			b.queues = b.qLast > b.keep()
		}
	case bbrDrain:
		// What is in flight is counted as sent, the path's worth as
		// delivered: of what is sent, 1/(1-p) times that is in flight when
		// the queue has gone. Unscaled, past two thirds lost the sender
		// never came down to it and stayed in drain while its estimate fell.
		if float64(inflight) <= float64(b.bdp())*b.lossFactor() {
			b.drained = true
			if b.topOpen {
				// Below the rate until what is lost there is known: drain
				// is the curve's point under the start's top.
				b.pacingGain = probeBWGains[1]
			} else if b.enterProbeBW(now); !rs.appLimited && b.held(b.trip) {
				// It leaves a queue as long as any sender may have, and those
				// that share the line ask now. So does this one, with all in
				// flight that the path holds: its own part of it is out.
				b.ask(1)
			}
		}
	case bbrProbeBW:
		if now.Before(b.still) {
			b.pacingGain, b.cycleIdx, b.cycleAt, b.probed = 1, max(b.cycleIdx, 2), now, time.Time{}
			break
		}
		if !b.probed.IsZero() && rs.sent.After(b.probed) {
			b.probed = time.Time{}
			b.sought = b.probedFrom
			if b.probeRose() || !b.cyc[b.cycles%4].full {
				b.sought = time.Time{}
			}
			if b.probeRose() {
				b.over = min(2*b.over, bbrHighGain-1)
				b.cyc[b.cycles%4].full = false // it did not cruise: judgeCycle has nothing to set its probe against
				b.beginProbe(now)
				break
			}
			b.over = probeOver
		}
		b.advanceCycle(now, inflight)
	case bbrProbeRTT:
		// Once what is in flight is down to its window, the first packet
		// sent since says how long the path is with nothing of this
		// sender's in the queue. Held there for that round trip: those that
		// share a line come down together, and see it empty.
		if b.probeRTTFrom == 0 {
			if inflight <= b.cwnd() {
				b.probeRTTFrom, b.nextRoundAt = b.round+1, delivered
			}
		} else if b.round >= b.probeRTTFrom {
			if b.probeRTTMin > 0 {
				b.minRTT = b.probeRTTMin // longer than it was, if it is
			}
			b.trip, b.own = b.minRTT, b.minRTT
			b.minAt = now
			if b.filled {
				b.enterProbeBW(now)
			} else {
				b.enterStartup()
			}
		}
	}
	if b.mode != bbrProbeRTT && b.minRTT > 0 && !now.Before(b.still) && (now.Sub(b.minAt) > minRTTWindow || !rs.appLimited && b.held(b.trip)) {
		b.ask(0.5)
	}
}

// ask finds out how long the path is with no more in flight than share of what
// it holds.
func (b *Rate) ask(share float64) {
	b.mode, b.pacingGain, b.cwndGain = bbrProbeRTT, 1, share
	b.probeRTTFrom, b.probeRTTMin = 0, 0
}

// held says that at a round trip this long the window holds the sender, and
// not its rate. Either the queue is its own, or the path is longer than it is
// taken to be: it is asked at once (ProbeRTT). (Asked every ten seconds only, a
// round trip that went from 60 to 210 ms left the window half of what the path
// held; what then arrived was taken for all the path gave, the window went by
// that, and a download of 90 Mbit/s was at one until the next time.)
func (b *Rate) held(rtt time.Duration) bool {
	return b.mode == bbrProbeBW && rtt > b.minRTT+b.own+b.keep()
}

// checkStartupQueue ends startup after three rounds in a row whose every
// round trip shows a queue, through which more was sent and no more arrived:
// the pipe is full. Random loss leaves round trips alone, so unlike a
// loss-based exit this does not end startup early on a path that merely
// drops packets.
//
// A queue through which more did arrive is other traffic's. (Taken for this
// sender's, on a path in the evening whose round trip went between 113 and
// 330 ms with what others sent, startup ended at 5 to 24 Mbit/s four times in
// eight, where the path carried 300, and took a minute to climb from there.)
// So nothing is slowed on suspicion: what is sent less shows no more arriving.
//
// A round in which this end had nothing to fill the path with says nothing:
// the queue its round trips show is not one it made. (An end that only
// acknowledges a download sees its round trips lengthen by the download's
// queue on the way back; taken for a full pipe, that ended startup at the
// rate of the acknowledgements, and an upload after it took three seconds to
// climb from there.)
func (b *Rate) checkStartupQueue(appLimited bool) {
	if b.mode != bbrStartup || b.filled || b.hold || appLimited || b.minRTT == 0 || b.roundMinRTT == 0 {
		return
	}
	if b.roundMinRTT <= time.Duration(float64(b.minRTT)*startupQueueRTT)+2*time.Millisecond {
		b.inflatedRound = 0
		return
	}
	if b.inflatedRound++; b.inflatedRound == 1 {
		b.inflatedBw = b.bw.get()
	}
	if b.inflatedRound >= startupQueueRounds {
		b.filled = b.bw.get() <= fullGrowth*b.inflatedBw
		b.inflatedRound = 0
	}
}

// checkOverfull ends startup in the round t whose queue grew by more than
// half of it, and which brought no more than the one before: what came in was
// then sent in less than half the time it took to pass, at twice the path's
// rate and more, which is what startup does to a full pipe. (The three rounds
// that growth is otherwise given were of half a second each by then, on a path
// with a second of buffer, and the queue went on growing through them.) Not
// in a round in which there was too little to send to make a queue.
func (b *Rate) checkOverfull(appLimited bool, grew, t time.Duration) {
	if b.mode == bbrStartup && !b.hold && !appLimited && t > 0 && grew > t/2 && grew > b.aQueue() && b.lastRound <= fullGrowth*b.prevRound {
		b.filled = true
	}
}

// aQueue is how long a queue on the way out has to be for startup to go by it.
func (b *Rate) aQueue() time.Duration {
	return time.Duration(float64(b.minRTT) * (startupQueueRTT - 1))
}

// phase is the bucket a packet sent now falls in, for fate. appLimited says
// the sender had no more to send: it is not filling the pipe, so it builds no
// queue of its own, and what of its packets is lost the path lost.
// phaseUncounted is the bucket of packets whose fate says nothing of the
// path's loss.
const (
	phaseCruise    = 1
	phaseUncounted = 3
)

func (b *Rate) phase(appLimited bool) uint8 {
	switch {
	case appLimited && b.mode != bbrStartup && b.pacingGain <= 1:
		return 0
	case b.mode == bbrDrain:
		if b.drained {
			return 0 // what startup put in the queue is gone: what is lost now, the path lost
		}
		return phaseUncounted // behind what startup put in the queue, or a limiter's burst it spent
	case b.mode == bbrStartup:
		// Whether or not the sender has more to send, startup paces it above
		// the estimate: what it loses says nothing of the path's own loss.
		return phaseUncounted
	case b.mode != bbrProbeBW:
		return phaseUncounted // startup, ProbeRTT
	case b.pacingGain < 1:
		return 0
	case b.pacingGain > 1:
		return 2
	}
	return phaseCruise
}

// fateOf records what became of packets sent in phase: so many bytes of
// them delivered, so many lost. A report settles packets several at a time
// and says how much of them arrived, not which: each takes its share.
func (b *Rate) fateOf(phase uint8, delivered, lost float64) {
	b.roundFate.lost += lost
	b.roundFate.delivered += delivered
	if phase > 1 {
		return
	}
	b.fate[phase].lost += lost
	b.fate[phase].delivered += delivered
	if phase == 1 {
		b.mood.now.lost += lost
		b.mood.now.delivered += delivered
	}
	b.foldFate()
}

// mood is how much what a path loses moves by itself: the variance, from one
// round trip to the next, of the share lost of what was sent at one rate.
// Real paths lose in spells. By the count of packets alone, as if each were
// lost or not by itself, a drain of 143 packets that no spell fell on was
// sure proof that the rate above it lost more, and a path that lost 7 % in
// spells of 40 ms was held to six tenths of its rate.
type mood struct {
	now     phaseFate // of the round under way
	n       int       // rounds counted
	mean, v float64
}

const moodRounds = 32 // rounds that v follows

// round counts the round that ends, or goes on with it if too few packets of
// it have met their fate.
func (m *mood) round(mss float64) {
	all := m.now.delivered + m.now.lost
	if all < kneePackets*mss {
		return
	}
	m.n = min(m.n+1, moodRounds)
	d, a := m.now.lost/all-m.mean, 1/float64(m.n)
	m.mean += a * d
	m.v = (1 - a) * (m.v + a*d*d)
	m.now = phaseFate{}
}

// foldFate is the first word on what the path loses: of the first packets
// sent below the rate, few as they are (againOnLine weighs them by their
// count).
func (b *Rate) foldFate() {
	if d := b.fate[0]; b.fateRuns == 0 && d.delivered+d.lost >= float64(lossRoundPackets*b.mss) {
		b.weighLoss()
		if b.topOpen {
			b.topOpen = false
			b.againOnLine(d)
		}
	}
}

// weighLoss says at a round's end how much of what is sent the path loses at
// any rate. Packets sent while draining, or while the application had no more
// to send, went into a queue that was emptying or that the sender was not
// filling: what of them is lost, the path lost. Packets sent while cruising go
// out at the rate meant to fill the bottleneck exactly, the loss made up for
// included; when they are lost markedly more often, that rate overdrives
// something -- a queue overflowing, a policer -- and nothing is made up for
// until it stops. (The probe above the rate is left out: there, a queue
// overflowing is how the ceiling is found.) What was counted is forgotten in
// about a gain cycle, which holds some of both.
func (b *Rate) weighLoss() {
	const keep = 1 - 1/float64(len(probeBWGains))
	d, u := b.fate[0], b.fate[1]
	nd, nu := d.delivered+d.lost, u.delivered+u.lost
	some := float64(lossRoundPackets * b.mss)
	if b.fateRuns == 0 && nd < some {
		return
	}
	b.fateRuns++
	b.lossDown, b.lossUp = d.lost/max(nd, 1), u.lost/max(nu, 1)
	b.congested = nu > 0 && b.lossUp > b.lossDown+max(0.02, b.lossDown/2)
	if nd*keep >= 2*some {
		for k := range b.fate {
			b.fate[k].delivered *= keep
			b.fate[k].lost *= keep
		}
	}
}

// cycleFate is what became of the packets one gain cycle sent, by the gain
// they were sent under: below the rate, at it, above it.
type cycleFate struct {
	n      uint64        // which cycle
	id     uint8         // as its packets carry it; 0 for none
	full   bool          // it had its probe and the drain after it, and data to send throughout
	cruise time.Duration // how long it sent at the rate
	fate   [3]phaseFate
}

// cycleID is what a packet sent now carries so that its fate is counted with
// its cycle's: 0 outside the cycles, and for a sender with no more to send.
func (b *Rate) cycleID(appLimited bool) uint8 {
	if b.mode != bbrProbeBW {
		return 0
	}
	c := &b.cyc[b.cycles%4]
	if appLimited {
		c.full = false // it did not send at its rates throughout: it says nothing of them
		return 0
	}
	return c.id
}

// cycleFateOf counts a packet's fate with the cycle that sent it.
func (b *Rate) cycleFateOf(id, phase uint8, delivered, lost float64) {
	if id == 0 || phase > 2 {
		return
	}
	for i := range b.cyc {
		if c := &b.cyc[i]; c.id == id {
			c.fate[phase].lost += lost
			c.fate[phase].delivered += delivered
			return
		}
	}
}

// beginCycle opens a gain cycle. The one before it is judged two rounds on,
// after this one's probe and drain: its packets have met their fate by then.
func (b *Rate) beginCycle(full bool) {
	b.cycles++
	b.probeBw, b.probeQ, b.qProbe = b.bw.get(), b.qLast, 0
	// At a rate the last probes found no room above, a probe is made every
	// second, fourth, then eighth cycle: each sends a quarter of a round's
	// worth to be lost.
	b.skip = !full || (b.fruitless > 0 && b.cycles%(1<<min(b.fruitless, 3)) != 0)
	b.cyc[b.cycles%4] = cycleFate{n: b.cycles, id: uint8(1 + b.cycles%255), full: !b.skip}
}

// judgeCycle looks at what the path did with the three rates a cycle sent at, and keeps the
// estimate at the path's knee where it has one.
//
// A path that loses at random delivers the same share at any rate, and the probe's extra
// quarter arrives as anything else does. One with a limiter delivers that share up to the
// limiter's rate and nothing more beyond it: a knee. Others lose more the more is sent, and
// deliver more all the same. So what counts is what sending more brings in. When packets sent
// at the estimate are lost more than packets sent below it, and the probe's extra brought in
// less than half of what the path delivers of anything, the estimate comes down to what
// cruising delivered, and no sample counts for more. (By itself it stayed at the rate of the
// burst that a limiter saves up while the cycle sends less: 3 to 9 % lost for as long as a
// transfer ran.)
//
// The three rates are compared within the cycles that sent them, each cycle weighing the same
// in all three, for the path's own loss moves by the second; and what is said is said beyond two
// standard errors, of what the packets counted allow and of how much that loss moves (mood).
//
// Above a knee a probe that arrives shows nothing: a limiter lets a round of it through whole.
// Room is shown by cruising: the knee is raised by a thirty-second, and by twice as much each
// time that holds; one that does not is undone, and the next waits for twice as many cycles. A
// raise of the probe's own quarter that holds is the end of the knee.
func (b *Rate) judgeCycle(c cycleFate) {
	if !c.full || c.n < b.since || b.mode != bbrProbeBW {
		return
	}
	const down, cruise, probe = 0, 1, 2
	b.sumCruise = b.sumCruise*3/4 + c.cruise.Seconds()
	b.sumCycles = b.sumCycles*3/4 + 1
	var l, sd [3]float64 // loss under each gain, and its standard error
	var all phaseFate
	for k := range b.sum {
		b.sum[k].delivered = b.sum[k].delivered*3/4 + c.fate[k].delivered
		b.sum[k].lost = b.sum[k].lost*3/4 + c.fate[k].lost
		all.delivered += b.sum[k].delivered
		all.lost += b.sum[k].lost
	}
	p := all.lost / max(all.delivered+all.lost, 1)
	for k := range b.sum {
		n := (b.sum[k].delivered + b.sum[k].lost) / float64(b.mss)
		if n < kneePackets || b.sumCruise <= 0 {
			return // too little of one of them yet
		}
		l[k] = b.sum[k].lost / (b.sum[k].delivered + b.sum[k].lost)
		// What a gain lost rests on so many rounds of the path's mood, one
		// to a cycle of the probe and the drain, and on so many packets.
		rounds := b.sumCycles
		if k == cruise {
			rounds = max(b.sumCruise/b.minRTT.Seconds(), 1)
		}
		sd[k] = math.Sqrt(b.mood.v/rounds + p*(1-p)/n)
	}
	gain := probeBWGains[0]
	over := l[cruise]-l[down] > max(0.02, 2*math.Hypot(sd[cruise], sd[down]))
	// Of what the probe sent beyond the rate, the share that arrived; room
	// is more than half of what the path delivers of anything.
	extra := (gain*(1-l[probe]) - (1 - l[cruise])) / (gain - 1)
	doubt := 2 * math.Hypot(gain*sd[probe], sd[cruise]) / (gain - 1)
	room, none := extra-doubt > (1-l[down])/2, extra+doubt < (1-l[down])/2
	delivered := b.sum[cruise].delivered / b.sumCruise // what cruising brought in, bytes a second
	switch {
	case over && (none || b.raised):
		if b.raised {
			b.kneeWait = min(2*max(b.kneeWait, 1), 64)
		}
		b.raised = false
		b.setKnee(delivered)
	case over:
		// Lost at the rate, and the probe's extra not clearly lost: no word yet.
	case b.knee > 0 && (room || b.raised):
		b.fruitless = 0
		if b.raised {
			b.raised, b.kneeWait = false, 1 // it held
			if b.kneeStep >= gain-1 {
				b.knee = 0
				break
			}
		}
		if !room {
			break
		}
		if b.kneeClean++; b.kneeClean < b.kneeWait {
			break
		}
		b.knee *= 1 + b.kneeStep
		b.kneeStep = min(2*b.kneeStep, gain-1)
		b.bw.reset(b.bwRound, b.knee)
		b.raised, b.kneeClean = true, 0
		b.judgeAnew()
	case none:
		b.fruitless++
		b.kneeClean = 0
	case room:
		b.fruitless = 0
	}
}

// setKnee holds the estimate at v, the rate a path with a limiter passes:
// what is measured above it is the limiter's saved-up burst (onAck).
func (b *Rate) setKnee(v float64) {
	b.knee = v
	b.bw.reset(b.bwRound, v)
	b.kneeStep, b.kneeClean, b.fruitless = 1.0/32, 0, 0
	b.judgeAnew()
}

// judgeAnew forgets the cycles judged: the rate changes, and what follows is
// judged by itself.
func (b *Rate) judgeAnew() {
	b.sum, b.sumCruise, b.sumCycles, b.since = [3]phaseFate{}, 0, 0, b.cycles+1
}

// kneePackets is the fewest packets under each gain that a cycle's judgement
// rests on.
const kneePackets = 30

// overrun ends a startup that has run over its path. The estimate is the
// highest rate the last ten rounds measured, which on a path with a queue is
// what the path carries. Behind a limiter that queues nothing -- it passes a
// rate, lets through at once what went unused before, and drops the rest --
// it is the rate of that burst, several times the limiter's, and startup's
// own rule (no growth for three rounds) leaves it standing: for ten rounds
// after, four packets in five were sent to be dropped.
//
// Loss alone does not say so: on the paths this is for it is the path's own,
// and it comes and goes. What says so is that more is sent and no more
// arrives. Startup doubles what it sends each round, and on a path that loses
// at random what arrives doubles with it; rounds that lose more than the
// path's line accounts for (pastLine) and deliver alike are a path that
// passes a rate and no more. Startup is then over, and the estimate is what
// those rounds delivered.
func (b *Rate) overrun() {
	if b.mode != bbrStartup || b.hold || b.lossRounds < lossRoundsOver {
		return
	}
	hi, lo := max(b.lastRound, b.prevRound), min(b.lastRound, b.prevRound)
	if lo <= 0 || lo < alikeShare*hi {
		return // the rounds did not deliver alike: a stretch of loss, or the burst still ending
	}
	if hi < b.bw.get() {
		b.bw.reset(b.bwRound, hi)
	}
	b.filled = true
}

// pastLine reports whether a round lost more than the path's line accounts
// for: more than chance makes, less often than LossAlarm, of the share lost
// below the rate, where that has been measured. Before it has, a round that
// lost more than it delivered (as a limiter's does at twice its rate, and a
// path losing half at random does at any rate: againOnLine tells them apart).
func (b *Rate) pastLine(f phaseFate) bool {
	if b.fateRuns == 0 || b.congested || b.mss <= 0 {
		return f.lost > f.delivered
	}
	n, k := int((f.delivered+f.lost)/float64(b.mss)+0.5), int(f.lost/float64(b.mss)+0.5)
	edge := 1 / float64(n+2) // a share of none or all would make any other count impossible
	return TooMany(n, k, min(max(b.lossDown, edge), 1-edge))
}

// againOnLine says what the start that has just ended was stopped by. What drain sent under
// the rate right after it (d) is a count of packets on the path's curve below its top two
// rounds, and a path that loses at random loses the same share at each. The question is whether
// the top lost more than d can be a sample of (moreThan), not more than the rounds before it:
// loss comes and goes.
//
// It did: the start was past the path's knee, and is over. Where nothing queued, the knee is
// held where its estimate came down to (overrun), for what a limiter's saved-up burst measures
// above that is not the path's rate; and only where a cycle can judge it (kneePackets), or it
// would stand where it was put.
//
// It did not: the path loses at random, and the start ended only because, nothing made up for,
// what arrived grew by less than a quarter a round. It begins again with the loss made up for,
// by the share of both.
func (b *Rate) againOnLine(d phaseFate) {
	if b.mode != bbrDrain || b.mss <= 0 {
		return
	}
	count := func(f phaseFate) (n, k int) {
		return int((f.delivered+f.lost)/float64(b.mss) + 0.5), int(f.lost/float64(b.mss) + 0.5)
	}
	n, lost := count(d)
	tn, tk := count(b.topFate)
	switch {
	case moreThan(tn, tk, n, lost) < LossAlarm:
		if v := b.bw.get(); v > 0 && !b.queues && b.bdpGain(probeBWGains[1]) >= kneePackets*b.mss {
			b.setKnee(v)
		}
	case lost > 0: // nothing lost below the rate is nothing to make up for
		b.lossDown = float64(tk+lost) / float64(tn+n)
		b.fate[0] = phaseFate{float64(tn+n-tk-lost) * float64(b.mss), float64(tk+lost) * float64(b.mss)}
		b.filled, b.fullBw, b.fullBwRounds, b.lossRounds, b.inflatedRound = false, 0, 0, 0, 0
		b.enterStartup()
	}
}

// lossFactor is how much more than the estimated rate to send so that the
// estimate arrives: 1/(1-p) for the random loss p, or 1 when loss looks
// congestive or is not yet measured.
//
// There is no most that it makes up for. What is lost at random is lost
// whatever is sent, so that what arrives of 1/(1-p) times the estimate is
// the estimate, which the path carries: the more is lost, the less arrives
// and the less there is to make up to. A loss that is a limiter's rises with
// the rate, and is not made up for at all (congested); what the rate comes
// to under one is the knee's to hold. (With the most at a half, a path of
// 100 Mbit/s that lost six packets in ten was read at 7.9 Mbit/s and one
// that lost seven at 0.5: past the most a round delivers less than the
// estimate it was sent at, and the estimate, the best of the last rounds,
// follows it down round by round.) A path that delivers nothing has nothing
// to be made up to.
func (b *Rate) lossFactor() float64 {
	if b.fateRuns < 1 || b.congested || b.lossDown >= 1 {
		return 1
	}
	return 1 / (1 - b.lossDown)
}

func (b *Rate) checkFullPipe(rs rateSample) {
	if b.filled || b.hold || rs.appLimited {
		return
	}
	if b.ceiling > 0 && b.bw.get() >= crCeiling*b.ceiling {
		// Back at the rate this path carried last time: the pipe is as full as
		// it was then, and going on doubling would only overflow its queue.
		// ProbeBW goes on looking above it, a quarter at a time.
		b.filled = true
		return
	}
	if bw := b.bw.get(); bw >= b.fullBw*fullGrowth {
		b.fullBw, b.fullBwRounds = bw, 0
		return
	}
	b.fullBwRounds++
	if b.fullBwRounds >= FullRounds {
		b.filled = true
	}
}

func (b *Rate) enterProbeBW(now time.Time) {
	b.mode, b.cwndGain = bbrProbeBW, 2
	b.cycleIdx = 2 + b.rng.IntN(6) // start anywhere but the probe and the drain after it
	b.beginCycle(false)
	b.pacingGain = probeBWGains[b.cycleIdx]
	b.cycleAt = now
}

func (b *Rate) advanceCycle(now time.Time, inflight int) {
	elapsed := now.Sub(b.cycleAt) > b.minRTT
	switch g := b.pacingGain; {
	case g > 1:
		if !elapsed {
			return
		}
		b.probed = now
	case g < 1:
		if now.Sub(b.cycleAt) <= b.emptyFor && float64(inflight) > float64(b.bdp())*b.lossFactor() {
			return
		}
	default:
		if !elapsed {
			return
		}
	}
	if b.pacingGain == 1 {
		b.cyc[b.cycles%4].cruise += now.Sub(b.cycleAt)
	}
	b.cycleIdx = (b.cycleIdx + 1) % len(probeBWGains)
	switch b.cycleIdx {
	case 0:
		b.beginProbe(now)
		return
	case 2:
		b.judgeCycle(b.cyc[(b.cycles-1)%4])
		if !b.skip {
			b.queues, b.qProbe = b.qProbe > b.keep(), 0
		}
	}
	b.pacingGain = 1
	if b.cycleIdx == 1 && !b.skip {
		// As far under the rate as the probe went over it, or longer.
		b.pacingGain = max(1-b.over, 0.25)
		b.emptyFor = time.Duration(float64(b.minRTT) * b.over / (1 - b.pacingGain))
	}
	b.cycleAt = now
}

func (b *Rate) beginProbe(now time.Time) {
	b.beginCycle(true)
	b.probedFrom = now
	b.cycleIdx, b.cycleAt = 0, now
	if b.pacingGain = 1 + b.over; b.skip {
		b.pacingGain = 1
	}
}

// probeRose says, a round after a probe, that the path has room for it and
// more: over half of the extra arrived, and left no queue. The next probe
// then follows at once. (After six rounds of cruising, a start that had ended
// at 7 Mbit/s on a path that carries 200 was at 12 eight seconds later.)
func (b *Rate) probeRose() bool {
	return !b.skip && b.knee == 0 && b.bw.get() > b.probeBw*(1+b.over/2) &&
		max(b.qLast, b.keep()) <= max(b.probeQ, b.keep())
}

// giveWay takes the estimate down by as much as all that send on the path are
// over it. A queue that grows by g over packets sent in t, all of them at the
// rate, says that 1+g/t times what the path passes came in: each sender that
// sends its own share of that less leaves the queue as long as it is, within a
// round trip and however many they are. (The highest of ten rounds stood while
// another came and took its share: four downloads begun together kept half a
// second of queue for half a minute.) When the queue shrinks, what arrives does
// so faster by as much, and the estimate follows that by itself.
//
// Such a queue grows all through the round: one that is longer at once is no
// one sending too much. The slower third says by how much it does.
func (b *Rate) giveWay(now time.Time) {
	if b.mode != bbrProbeBW || b.mixed || b.seen != [3]bool{true, true, true} || b.sentFrom.Before(b.cutAt) {
		return
	}
	q, k := b.thirds, b.keep()
	if q[0] > q[1]+k && q[1] > q[2]+k && b.cycleIdx >= 2 && b.probed.IsZero() {
		b.beginProbe(now) // it shrinks all through: there is room now
		return
	}
	if g := min(max(q[1], k)-max(q[0], k), max(q[2], k)-max(q[1], k)); g > 0 {
		b.bw.scale(1 / (1 + 3*g.Seconds()/b.sentFor.Seconds()))
		b.cutAt = now
	}
}

func (b *Rate) bdp() int { return b.bdpGain(1) }

func (b *Rate) bdpGain(g float64) int {
	bw := b.bw.get()
	if bw == 0 || b.minRTT == 0 {
		return b.initCwnd
	}
	return int(g * bw * b.minRTT.Seconds())
}

// cwnd is how many bytes may be in flight.
func (b *Rate) cwnd() int {
	if b.mode == bbrProbeRTT {
		// The share asked with (ask): half the path's worth, as BBRv2 has it,
		// is enough to drain the queue so the minimum shows, without the
		// near-stop of a window of four packets. By the shortest round trip
		// seen lately: minRTT may be what others kept waiting when it was
		// last asked.
		least, _ := b.least.min()
		return max(minCwndPackets*b.mss, int(b.bw.get()*least.Seconds()*b.cwndGain*b.lossFactor()))
	}
	w := int(float64(b.bdpGain(b.cwndGain))*b.lossFactor()) + 3*b.mss
	if b.mode == bbrProbeBW && b.own > 0 && b.own < b.minRTT {
		// What others have waiting is passed through once.
		w = int(b.bw.get()*(b.minRTT+b.own).Seconds()*b.lossFactor()) + 3*b.mss
	}
	if b.mode == bbrStartup && b.trip > b.minRTT {
		// And what others have waiting, once: by the shortest round trip
		// alone, a round sent through their queue could bring no more than
		// the one before it, and the pipe was taken for full. (By all of the
		// round trip as many times over as the rest, a start on a line that
		// others share fed its own queue, and pushed them off it.)
		w += b.bdpGain((b.trip - b.minRTT).Seconds() / b.minRTT.Seconds())
	}
	if b.bw.get() == 0 || (!b.pathSampled && w < b.initCwnd) {
		// An estimate made only of application-limited samples says how
		// fast the sender was, not the path: until one sample has measured
		// the path, the window does not fall below the initial one. The
		// first sample can come from a packet or two sent with nothing
		// behind them -- a few hundred bytes a second -- and the window it
		// gave, the minimum, held datagrams sent right after for a round
		// trip, where the 50 ms they may wait ran out. (Holding it there
		// until the pipe was seen full instead overflowed a path whose
		// window and queue hold less than the initial window, all through
		// startup.)
		w = b.initCwnd
	}
	if min := minCwndPackets * b.mss; w < min {
		w = min
	}
	return w
}

// keep is the queue the path is to hold on the way out while the rate
// cruises: what the sender leaves between its sends while it has something
// to send, as a round trip's timeout covers the round trips (RFC 6298's
// smoothing; twice the deviation, not four times, as a gap a little longer
// than covered costs the path a moment, not a timeout). With none, the path
// waits for the sender at every such gap: the estimate is the path's own
// rate, measured by when the packets arrived, and at it nothing is left
// over to wait in a queue. Not the longest gap: one thread's late wake would
// have the queue stand a pause's length for many rounds.
func (b *Rate) keep() time.Duration { return b.gapMean + 2*b.gapDev }

// Gap tells the rate how long the sender went without sending while it had
// something to send.
func (b *Rate) Gap(d time.Duration) {
	if b.gapMean == 0 {
		b.gapMean, b.gapDev = d, d/2
		return
	}
	b.gapDev += ((b.gapMean - d).Abs() - b.gapDev) / 4
	b.gapMean += (d - b.gapMean) / 8
}

// gain is the pacing gain as it stands. Cruising, the rate is raised until
// the queue on the way out, at its shortest in the last round, is keep:
// within a round, keep's worth over a round trip more. Only where the path
// queues what is sent above its rate, as the last probe showed, and has no
// knee: a limiter that queues nothing drops the extra, and there nothing is
// kept but loss. (Raised regardless, a stream behind a limiter of 95 Mbit/s
// lost 6 % of what it sent where it lost under 2 %.)
func (b *Rate) gain() float64 {
	g := b.pacingGain
	if b.mode == bbrProbeBW && g == 1 && b.minRTT > 0 && b.queues && b.knee == 0 {
		g += min(max(float64(b.keep()-b.qLast)/float64(b.minRTT), 0), probeBWGains[0]-1)
	}
	return g
}

// margin is how far under what the path is measured to carry everything goes, as Linux's
// BBR has it. A queue that a probe leaves, or others who sent more for a moment, goes down by
// so much of a round trip each round; at the rate itself it stands for as long as a download
// runs, and what is sent beside that waits in it. (What was asked for beside a download on a
// line of 100 Mbit/s and 60 ms took 72 ms so, and takes 66. At 2 % a limiter of 95 Mbit/s was
// used to 94.5, and beside a TCP download the share was 50 Mbit/s of 100, not 56.)
const margin = 0.012

// pacingRate is bytes per second; srtt is used until the path's rate is known.
// It never falls below the smallest window per round trip: an estimate gone
// wrong (too low) is then still corrected by what the next round delivers,
// where pacing at it would starve the samples that could correct it.
func (b *Rate) pacingRate(srtt time.Duration) float64 {
	if srtt <= 0 {
		srtt = InitialRTT
	}
	floor := float64(minCwndPackets*b.mss) / srtt.Seconds()
	initial := b.pacingGain * float64(b.initCwnd) / srtt.Seconds()
	if bw := b.bw.get() * (1 - margin); bw > 0 {
		if !b.filled {
			// Until the pipe has been seen full the rate only rises, as
			// Linux's BBR has it: a first sample from a packet or two sent
			// with nothing behind them would otherwise set it to a few kB/s,
			// and what came next -- datagrams at 8 Mbit/s on a 40 Mbit/s
			// path -- waited behind it and was dropped.
			floor = max(floor, initial)
		}
		if b.mode == bbrProbeBW && b.pacingGain < 1 {
			// Below the rate it delivers, nothing made up for: what is lost
			// here is made up for everywhere else. (Made up for here too,
			// what a full queue drops was taken for the path's own loss,
			// more was sent for it, and more dropped: 1400 Mbit/s into a line
			// of 100.)
			return max(b.pacingGain*bw, floor)
		}
		return max(b.gain()*bw*b.lossFactor(), floor)
	}
	return max(initial, floor)
}

// maxFilter keeps the highest value seen over the last bwRounds rounds. The
// answer is kept, not worked out on every read: the window and the pacing
// read it for every packet.
type maxFilter struct {
	slots [bwRounds]struct {
		round uint64
		v     float64
		set   bool
	}
	max float64
}

func (f *maxFilter) update(round uint64, v float64) {
	s := &f.slots[round%bwRounds]
	if !s.set || s.round != round {
		s.round, s.v, s.set = round, v, true
	} else if v > s.v {
		s.v = v
	}
	f.max = 0
	for _, s := range f.slots {
		if s.set && round-s.round < bwRounds && s.v > f.max {
			f.max = s.v
		}
	}
}

func (f *maxFilter) get() float64 { return f.max }

// scale takes all that was measured by times as high.
func (f *maxFilter) scale(by float64) {
	for i := range f.slots {
		f.slots[i].v *= by
	}
	f.max *= by
}

// reset forgets what was measured and starts again from v.
func (f *maxFilter) reset(round uint64, v float64) {
	*f = maxFilter{}
	f.update(round, v)
}
