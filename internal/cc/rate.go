// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import (
	"math"
	"math/rand"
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

	bw     maxFilter // bytes per second, over the last bwRounds rounds
	minRTT time.Duration
	minAt  time.Time

	round         uint64
	nextRoundAt   uint64 // delivered bytes that end the current round
	fullBw        float64
	fullBwRounds  int
	filled        bool
	pathSampled   bool // the estimate holds a sample that was not application-limited
	cycleIdx      int
	cycleAt       time.Time
	probeRTTUntil time.Time
	probeRTTFrom  uint64        // the round its time began in
	probeRTTMin   time.Duration // the shortest sample since what is in flight came down to its window
	rng           *rand.Rand

	// Startup ends early when the round trip grows: a queue is building, and
	// what startup sends beyond it would overflow the bottleneck's buffer.
	roundMinRTT   time.Duration // the shortest of the round under way, as the way out alone makes it (rateSample.out)
	inflatedRound int           // consecutive rounds whose shortest sample showed a queue
	hold          bool          // a Careful Resume jump is being validated: startup's exits wait
	ceiling       float64       // after a validated jump: the remembered rate, where startup stops

	// Loss that does not depend on the sending rate is the path's, not a queue's
	// (fate, below): the rate is raised to make up for it.
	fate       [2]phaseFate // by the gain a packet was sent under: below 1, and 1
	lossDown   float64      // loss of packets sent while draining (below the estimate): EWMA
	lossUp     float64      // and of those sent while cruising at it
	fateRuns   int          // samples of the draining loss folded in
	cruiseRuns int          // and of the cruising loss
	congested  bool         // loss rose with the rate when last folded

	// The knee (judgeCycle, below): the rate past which what is sent more is
	// not delivered more, on a path that has one.
	knee      float64      // bytes per second that arrive at it; 0 while none is held
	kneeStep  float64      // the share it is raised by when there is room above it
	raised    bool         // it was raised: the cycles since say whether that holds
	kneeWait  int          // cycles that must show room before it is raised
	kneeClean int          // and how many have, running
	fruitless int          // cycles running whose probe found no room
	cycles    uint64       // gain cycles begun
	since     uint64       // the first cycle sent at the rate as it now is
	skip      bool         // the cycle under way leaves its probe out
	cyc       [4]cycleFate // what became of the last cycles' packets
	sum       [3]phaseFate // and of the cycles judged, each counting for 3/4 of the one after
	sumCruise float64      // seconds those cycles cruised, counted the same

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
	startFate         phaseFate // and of all its rounds together
	topOpen           bool
	drained           bool // drain has emptied what startup put in the queue: what it sends now goes below the rate

	cr careful // a remembered rate being tried (resume.go)

	// What the sender leaves between its sends while it has something to
	// send (Gap), smoothed, and how far the gaps lie from that: the queue
	// the path is to hold on the way out so as not to wait for it (keep).
	// And that queue, shortest in the round under way and in the last.
	gapMean, gapDev time.Duration
	qRound, qLast   time.Duration
	qSeen           bool
	// The longest queue on the way out that the last probe, and the drain
	// after it, were told of; and whether it was more than keep: the path
	// queues what is sent above its rate, and does not drop it.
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
	lossRoundPackets = 32
	lossRoundsOver   = 2
	alikeShare       = 0.6
	startupQueueRTT  = 1.25 // a round's shortest sample this far over the minimum shows a queue
	// After a round that shows a queue, startup grows at a quarter of its rate
	// (HyStart++'s conservative slow start, RFC 9406): a queue that then
	// subsides was noise, and full growth resumes; one that lasts startupQueueRounds
	// rounds ends startup.
	cssGain            = 1 + (bbrHighGain-1)/4
	startupQueueRounds = 3
	bwRounds           = 10
	minRTTWindow       = 10 * time.Second
	probeRTTTime       = 200 * time.Millisecond
	minCwndPackets     = 4
	initCwndPackets    = 64
)

// FirstWindow is how many packets a path is sent before anything is known of
// it: a first flight.
const FirstWindow = initCwndPackets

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

var probeBWGains = [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

func NewRate(mss int) *Rate {
	b := &Rate{mss: mss, initCwnd: initCwndPackets * mss, rng: rand.New(rand.NewSource(time.Now().UnixNano()))}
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
	queue time.Duration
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
	if rs.priorDelivered >= b.nextRoundAt {
		b.round++
		b.nextRoundAt = delivered
		b.checkFullPipe(rs)
		b.checkStartupQueue(rs.appLimited)
		b.roundMinRTT = 0
		if b.qSeen {
			b.qLast, b.qSeen = b.qRound, false
		}
		f := b.roundFate
		if b.mode == bbrStartup {
			b.topFate = phaseFate{b.lastFate.delivered + f.delivered, b.lastFate.lost + f.lost}
			b.lastFate = f
			b.startFate.delivered += f.delivered
			b.startFate.lost += f.lost
		}
		b.prevRound, b.lastRound = b.lastRound, 0
		if d := now.Sub(b.roundAt); !b.roundAt.IsZero() && d > 0 {
			b.lastRound = f.delivered / d.Seconds()
		}
		if f.delivered+f.lost >= float64(lossRoundPackets*b.mss) && b.pastLine(f) {
			b.lossRounds++
		} else {
			b.lossRounds = 0 // a round that says too little says nothing, of the rounds before it either
		}
		b.roundFate, b.roundAt = phaseFate{}, now
		b.overrun()
	}
	if rs.rate > 0 && (!rs.appLimited || rs.rate > b.bw.get()) {
		rate := rs.rate
		if b.knee > 0 && rate > b.knee {
			rate = b.knee // more than the path passes for long: a limiter's saved-up burst
		}
		b.bw.update(b.round, rate)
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
		if b.minRTT == 0 || rs.rtt <= b.minRTT || (stale && rs.appLimited && b.mode != bbrProbeRTT) {
			b.minRTT, b.minAt = rs.rtt, now
		} else if rs.rtt <= b.minRTT+b.keep() && b.mode != bbrProbeRTT {
			// No longer than the queue this sender keeps on purpose: the
			// path is as short as it was, and nothing needs emptying to see
			// it. (ProbeRTT, which empties it, came every ten seconds and
			// took a fifth of a second at half the rate.)
			b.minAt = now
		}
		if b.mode == bbrProbeRTT && !b.probeRTTUntil.IsZero() && (b.probeRTTMin == 0 || rs.rtt < b.probeRTTMin) {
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
			b.topOpen = b.fateRuns == 0 && b.topFate.lost > 0 && b.inflatedRound == 0 && b.ceiling == 0 && !b.hold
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
			} else {
				b.enterProbeBW(now)
			}
		}
	case bbrProbeBW:
		b.advanceCycle(now, inflight)
	case bbrProbeRTT:
		// Its time counts from when what is in flight is down to its window,
		// and it ends that time and a round later. (Counted from four
		// packets in flight, as when that was its window: with the window at
		// half the path's worth a sender with data never got there. And the
		// round was looked for after the round count above had moved its
		// mark, where it could not be found. Either way ProbeRTT, once
		// entered, kept a sender at half its window for good -- seen as a
		// stream sent at a twentieth of the path's rate whose records, after
		// ten seconds, arrived 800 ms late.)
		if b.probeRTTUntil.IsZero() && inflight <= b.cwnd() {
			b.probeRTTUntil = now.Add(probeRTTTime)
			b.probeRTTFrom = b.round
		} else if !b.probeRTTUntil.IsZero() && b.round > b.probeRTTFrom && now.After(b.probeRTTUntil) {
			if b.probeRTTMin > 0 {
				b.minRTT = b.probeRTTMin // the path with this sender's share out of it: longer than it was, if it is
			}
			b.minAt = now
			if b.filled {
				b.enterProbeBW(now)
			} else {
				b.enterStartup()
			}
		}
	}
	if b.mode != bbrProbeRTT && b.minRTT > 0 && now.Sub(b.minAt) > minRTTWindow {
		b.mode, b.pacingGain, b.cwndGain = bbrProbeRTT, 1, 1
		b.probeRTTUntil, b.probeRTTMin = time.Time{}, 0
	}
}

// checkStartupQueue ends startup after two rounds in a row whose every round
// trip shows a queue: the pipe is full, whatever the rate samples still say.
// Random loss leaves round trips alone, so unlike a loss-based exit this does
// not end startup early on a path that merely drops packets.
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
	limit := time.Duration(float64(b.minRTT)*startupQueueRTT) + 2*time.Millisecond
	if b.roundMinRTT > limit {
		b.inflatedRound++
	} else {
		b.inflatedRound = 0
	}
	switch {
	case b.inflatedRound >= startupQueueRounds:
		b.filled = true
	case b.inflatedRound > 0:
		b.pacingGain = cssGain
	default:
		b.pacingGain = bbrHighGain
	}
}

// phase is the bucket a packet sent now falls in, for fate. appLimited says
// the sender had no more to send: it is not filling the pipe, so it builds no
// queue of its own, and what of its packets is lost the path lost.
// phaseUncounted is the bucket of packets whose fate says nothing of the
// path's loss.
const phaseUncounted = 3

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
	return 1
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
	b.foldFate()
}

// foldFate turns the counts into the loss estimates, each bucket as soon as
// it holds enough to say something. Packets sent while draining, or while the
// application had no more to send, went into a queue that was emptying or
// that the sender was not filling: what of them is lost, the path lost.
// Packets sent while cruising go out at the rate meant to fill the bottleneck
// exactly, the loss made up for included; when they are lost markedly more
// often, that rate overdrives something -- a queue overflowing, a policer,
// loss that is not random after all -- and nothing is made up for until it
// stops. (The probe above the rate is left out: there, a queue overflowing is
// how the ceiling is found.)
func (b *Rate) foldFate() {
	const minBytes = 64 << 10
	need := float64(minBytes)
	if b.fateRuns == 0 {
		need = float64(lossRoundPackets * b.mss) // the first says what it can: againOnLine weighs it by its count
	}
	if d := b.fate[0]; d.delivered+d.lost >= need {
		ld := d.lost / (d.delivered + d.lost)
		if b.fateRuns == 0 {
			b.lossDown = ld
		} else {
			b.lossDown += (ld - b.lossDown) / 4
		}
		b.fateRuns++
		b.fate[0] = phaseFate{}
		if b.topOpen {
			b.topOpen = false
			b.againOnLine(d)
		}
	}
	if u := b.fate[1]; u.delivered+u.lost >= minBytes {
		lu := u.lost / (u.delivered + u.lost)
		if b.cruiseRuns == 0 {
			b.lossUp = lu
		} else {
			b.lossUp += (lu - b.lossUp) / 4
		}
		b.cruiseRuns++
		b.fate[1] = phaseFate{}
	}
	b.congested = b.cruiseRuns > 0 && b.fateRuns > 0 && b.lossUp > b.lossDown+max(0.02, b.lossDown/2)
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
	// At a rate the last probes found no room above, a probe is made every
	// second, fourth, then eighth cycle: each sends a quarter of a round's
	// worth to be lost.
	b.skip = !full || (b.fruitless > 0 && b.cycles%(1<<min(b.fruitless, 3)) != 0)
	b.qProbe = 0
	b.cyc[b.cycles%4] = cycleFate{n: b.cycles, id: uint8(1 + b.cycles%255), full: !b.skip}
}

// judgeCycle looks at what the path did with the three rates a cycle sent
// at, and keeps the estimate at the path's knee where it has one.
//
// A path has its own curve of what arrives for what is sent. One that loses
// at random delivers the same share at any rate: a line, and the probe's
// extra quarter arrives as anything else does. One with a limiter delivers
// that share up to the limiter's rate and nothing more beyond it: a knee.
// Others lose more the more is sent, and deliver more all the same. What
// counts is not the loss at a rate but what sending more brings in: of the
// probe's extra, the share that arrived.
//
// The estimate is the highest delivery rate of the last rounds, and behind a
// limiter that is the rate of the burst it had saved up while the cycle sent
// below the estimate -- so that the cycle itself kept the estimate above
// what the limiter passes, and what was sent at it was lost for as long as
// the transfer ran (3 to 9 % on a real path of 95 Mbit/s). So: when packets
// sent at the estimate are lost more than packets sent below it, and the
// probe's extra brought in less than half of what the path delivers of
// anything, the estimate comes down to what cruising delivered, that is the
// knee, and no sample counts for more than it.
//
// The three rates are compared within the cycles that sent them, each cycle
// weighing the same in all three: the path's own loss moves by the second,
// and a loss measured now set against one measured a moment ago shows a
// difference that is the moment's, not the rate's. (Compared as running
// averages of their own, a path whose loss went from 5 to 35 % and back was
// taken for a limiter, and held at a sixth of its rate.) What is said is
// said beyond two standard errors of what the packets counted allow.
//
// Above a knee: a probe is a round long, and a limiter lets it through
// whole after the round of less that it follows, so that a probe that
// arrives shows nothing. Room is shown by cruising: after cycles that show
// room the knee is raised, by a thirty-second and by twice as much each time
// that holds, and the cycles sent at the raised rate say whether it does;
// one that does not is undone, and the next waits for twice as many. A
// raise of the probe's own quarter that holds is the end of the knee.
//
// A path with no limiter never sets a knee, and is paced as before.
func (b *Rate) judgeCycle(c cycleFate) {
	if !c.full || c.n < b.since || b.mode != bbrProbeBW {
		return
	}
	b.sumCruise = b.sumCruise*3/4 + c.cruise.Seconds()
	var l, sd [3]float64 // loss under each gain, and its standard error
	for k := range b.sum {
		b.sum[k].delivered = b.sum[k].delivered*3/4 + c.fate[k].delivered
		b.sum[k].lost = b.sum[k].lost*3/4 + c.fate[k].lost
	}
	for k := range b.sum {
		n := (b.sum[k].delivered + b.sum[k].lost) / float64(b.mss)
		if n < kneePackets || b.sumCruise <= 0 {
			return // too little of one of them yet
		}
		l[k] = b.sum[k].lost / (b.sum[k].delivered + b.sum[k].lost)
		sd[k] = math.Sqrt(l[k] * (1 - l[k]) / n)
	}
	const down, cruise, probe = 0, 1, 2
	gain := probeBWGains[0]
	over := l[cruise]-l[down] > max(0.02, 2*math.Hypot(sd[cruise], sd[down]))
	// Of what the probe sent beyond the rate, the share that arrived; room
	// is more than half of what the path delivers of anything.
	extra := (gain*(1-l[probe]) - (1 - l[cruise])) / (gain - 1)
	doubt := 2 * math.Hypot(gain*sd[probe], sd[cruise]) / (gain - 1)
	room, none := extra-doubt > (1-l[down])/2, extra+doubt < (1-l[down])/2
	delivered := b.sum[cruise].delivered / b.sumCruise                              // what cruising brought in, bytes a second
	again := func() { b.sum, b.sumCruise, b.since = [3]phaseFate{}, 0, b.cycles+1 } // the rate changes: what follows is judged by itself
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
		b.bw.reset(b.round, b.knee)
		b.raised, b.kneeClean = true, 0
		again()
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
	b.bw.reset(b.round, v)
	b.kneeStep, b.kneeClean, b.fruitless = 1.0/32, 0, 0
	b.sum, b.sumCruise, b.since = [3]phaseFate{}, 0, b.cycles+1 // the rate changes: what follows is judged by itself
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
		b.bw.reset(b.round, hi)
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

// againOnLine says what the start that has just ended was stopped by. Its
// rounds are points of the path's curve of what arrives for what is sent,
// each at twice the rate of the one before, and what drain sent under the
// rate (d) is one more, below them all: each a count of packets. A path that
// loses at random loses the same share at every one of them. The question is
// whether the top two rounds lost more than d, or than the rounds before
// them, can be a sample of (moreThan).
//
// They did: the start was past the path's knee -- a limiter, or a queue it
// filled -- and is over. The knee is held where its estimate came down to
// (overrun): what a limiter's saved-up burst measures above that is not the
// path's rate. Held, where a cycle can judge it: its round below the rate has
// to carry what a judgement rests on (kneePackets). A knee no cycle can judge
// stands where it was put, and what a start delivered is not what a path
// passes when it is not overdriven.
//
// They did not: the path loses at random, and the start ended only because,
// nothing made up for, what arrived grew by less than a quarter a round. It
// begins again with the loss made up for, by the share of all that was
// counted: d is a few dozen packets.
func (b *Rate) againOnLine(d phaseFate) {
	if b.mode != bbrDrain || b.mss <= 0 {
		return
	}
	count := func(f phaseFate) (n, k int) {
		return int((f.delivered+f.lost)/float64(b.mss) + 0.5), int(f.lost/float64(b.mss) + 0.5)
	}
	n, lost := count(d)
	tn, tk := count(b.topFate)
	en, ek := count(phaseFate{b.startFate.delivered - b.topFate.delivered, b.startFate.lost - b.topFate.lost})
	switch {
	case moreThan(tn, tk, n, lost) < LossAlarm || moreThan(tn, tk, en, ek) < LossAlarm:
		if v := b.bw.get(); v > 0 && b.bdpGain(probeBWGains[1]) >= kneePackets*b.mss {
			b.setKnee(v)
		}
	case lost > 0: // nothing lost below the rate is nothing to make up for
		b.lossDown = float64(tk+ek+lost) / float64(tn+en+n)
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
	if bw := b.bw.get(); bw >= b.fullBw*1.25 {
		b.fullBw, b.fullBwRounds = bw, 0
		return
	}
	b.fullBwRounds++
	if b.fullBwRounds >= 3 {
		b.filled = true
	}
}

func (b *Rate) enterProbeBW(now time.Time) {
	b.mode, b.cwndGain = bbrProbeBW, 2
	b.cycleIdx = 2 + b.rng.Intn(6) // start anywhere but the probe and the drain after it
	b.beginCycle(false)
	b.pacingGain = probeBWGains[b.cycleIdx]
	b.cycleAt = now
}

func (b *Rate) advanceCycle(now time.Time, inflight int) {
	elapsed := now.Sub(b.cycleAt) > b.minRTT
	switch b.pacingGain {
	case 1.25:
		if !elapsed || inflight < b.bdpGain(1.25) {
			return
		}
	case 0.75:
		if !elapsed && inflight > b.bdp() {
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
		b.beginCycle(true)
	case 2:
		b.judgeCycle(b.cyc[(b.cycles-1)%4])
		if !b.skip {
			b.queues, b.qProbe = b.qProbe > b.keep(), 0
		}
	}
	b.pacingGain = probeBWGains[b.cycleIdx]
	if b.skip && b.cycleIdx < 2 {
		b.pacingGain = 1 // neither the probe nor the drain that follows one
	}
	b.cycleAt = now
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
		// Half the path's worth, as BBRv2 does: enough to drain the queue so the
		// minimum shows, without the near-stop of a window of four packets.
		return max(minCwndPackets*b.mss, b.bdpGain(0.5))
	}
	w := int(float64(b.bdpGain(b.cwndGain))*b.lossFactor()) + 3*b.mss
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
	if bw := b.bw.get(); bw > 0 {
		if !b.filled {
			// Until the pipe has been seen full the rate only rises, as
			// Linux's BBR has it: a first sample from a packet or two sent
			// with nothing behind them would otherwise set it to a few kB/s,
			// and what came next -- datagrams at 8 Mbit/s on a 40 Mbit/s
			// path -- waited behind it and was dropped.
			floor = max(floor, initial)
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

// reset forgets what was measured and starts again from v.
func (f *maxFilter) reset(round uint64, v float64) {
	*f = maxFilter{}
	f.update(round, v)
}
