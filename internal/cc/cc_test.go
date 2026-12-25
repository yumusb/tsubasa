// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import (
	"math"
	"testing"
	"time"
)

// path is a sender and a receiver with a path between them, for feeding an
// Estimator what a real one would see. The receiver's clock is hours away from
// the sender's, as two machines' monotonic clocks are.
type path struct {
	e      *Estimator
	base   time.Time
	sentAt map[uint64]time.Duration // by counter, on the sender's clock
	size   map[uint64]int
	number uint64 // packets sent
	// the receiver
	packets, bytes uint64
}

const receiverClockAhead = 7*time.Hour + 123*time.Microsecond

func newPath() *path {
	return &path{e: New(), base: time.Unix(1000, 0), sentAt: map[uint64]time.Duration{}, size: map[uint64]int{}}
}

// send sends packet ctr of the given size at time at.
func (p *path) send(ctr uint64, size int, at time.Duration) {
	p.e.OnSend(ctr, size, p.base.Add(at), false)
	p.sentAt[ctr], p.size[ctr] = at, size
	p.number++
}

// ack has packet ctr arrive after out, counts it and everything sent before it
// that the receiver had not counted and lost says did arrive, and brings the
// report back: held for hold, then back in the time the return takes.
func (p *path) ack(ctr uint64, out, hold, back time.Duration, counted ...uint64) Sample {
	for _, c := range append(counted, ctr) {
		p.packets++
		p.bytes += uint64(p.size[c])
	}
	arrived := p.sentAt[ctr] + out
	return p.e.OnAck(Ack{
		Ctr: ctr, Number: ctr, Packets: p.packets, Bytes: p.bytes,
		RecvAt: arrived + receiverClockAhead, Hold: hold,
	}, p.base.Add(arrived+hold+back))
}

const msec = time.Millisecond

func TestEstimatorRTTAndBandwidth(t *testing.T) {
	p := newPath()
	p.send(1, 1000, 0)
	p.send(2, 1000, 10*msec)
	p.ack(1, 25*msec, 0, 25*msec) // RTT 50 ms
	if p.e.MinRTT() != 50*msec {
		t.Fatalf("minRTT = %v, want 50ms", p.e.MinRTT())
	}
	p.send(3, 1000, 20*msec)
	p.ack(3, 20*msec, 0, 25*msec, 2) // RTT 45 ms
	if p.e.MinRTT() != 45*msec {
		t.Fatalf("minRTT = %v, want 45ms", p.e.MinRTT())
	}
	// A later slow sample must not raise MinRTT within the window.
	p.send(4, 100, 100*msec)
	p.ack(4, 100*msec, 0, 100*msec)
	if p.e.MinRTT() != 45*msec {
		t.Fatalf("minRTT %v: want still 45ms", p.e.MinRTT())
	}
}

// flow sends a packet of size every gap from start for n packets, each
// reported out after it went and back(i) after that, packets and reports in
// the order they would come in time. The reports come back in order.
func (p *path) flow(first uint64, n int, size int, start, gap, out time.Duration, back func(i int) time.Duration) {
	next := 0 // the next packet to report
	for i := 0; i < n; i++ {
		at := start + time.Duration(i)*gap
		for ; next < i && start+time.Duration(next)*gap+out+back(next) <= at; next++ {
			p.ack(first+uint64(next), out, 0, back(next))
		}
		p.send(first+uint64(i), size, at)
	}
	for ; next < n; next++ {
		p.ack(first+uint64(next), out, 0, back(next))
	}
}

// The rate is what the receiver took by its own clock since the report a
// packet was sent after. How long each report took to come back does not
// enter into it: on a way back that grows slower all the while -- the other
// direction filling its queue -- every report comes later than the one
// before it by more than the packets did, and a rate read on this end's
// clock is a tenth too low for as long as that lasts.
func TestTheRateIsByTheReceiversClock(t *testing.T) {
	for name, back := range map[string]func(int) time.Duration{
		"steady":  func(int) time.Duration { return 25 * msec },
		"slowing": func(i int) time.Duration { return 25*msec + time.Duration(i)*msec },
	} {
		p := newPath()
		p.flow(1, 400, 1000, 0, 10*msec, 25*msec, back) // 100 kB/s for four seconds
		if got := p.e.BtlBw(); got < 99000 || got > 101000 {
			t.Errorf("way back %s: rate %.0f B/s; the receiver took 100000", name, got)
		}
	}
}

// The receiver reports on a timer, so the packet it reports may have been
// waiting: that wait is in the report and is not the path's time.
func TestEstimatorTakesTheReceiversHoldOutOfTheRoundTrip(t *testing.T) {
	p := newPath()
	p.send(1, 1000, 0)
	if s := p.ack(1, 20*msec, 15*msec, 20*msec); s.RTT != 40*msec {
		t.Fatalf("round trip %v with the report held 15 ms; the path's is 40ms", s.RTT)
	}
	if p.e.MinRTT() != 40*msec {
		t.Fatalf("minRTT = %v, want 40ms", p.e.MinRTT())
	}
	// A path quicker than the clocks can tell: the hold is all of the elapsed
	// time. That is still a sample, of a round trip too short to measure.
	q := newPath()
	q.send(1, 1000, 0)
	if s := q.ack(1, 0, 15*msec, 0); s.RTT <= 0 || s.RTT > msec || q.e.MinRTT() != s.RTT {
		t.Fatalf("round trip %v (minimum %v) on a path that takes no time", s.RTT, q.e.MinRTT())
	}
}

// The queue the controller acts on is the one on the way out. Delay added on
// the way back -- the other direction's traffic -- is not it; delay added on
// the way out is, to the millisecond, whatever the two clocks say the time is.
func TestEstimatorQueueIsTheWayOutOnly(t *testing.T) {
	p := newPath()
	at := time.Duration(0)
	next := func(out, back time.Duration) Sample {
		at += 10 * msec
		ctr := uint64(at / (10 * msec))
		p.send(ctr, 1000, at)
		return p.ack(ctr, out, 0, back)
	}
	for i := 0; i < 5; i++ {
		if s := next(20*msec, 20*msec); s.Queue != 0 {
			t.Fatalf("a steady path: queue %v", s.Queue)
		}
	}
	for i := 0; i < 5; i++ { // the way back fills up
		if s := next(20*msec, 120*msec); s.Queue != 0 || s.RTT != 140*msec {
			t.Fatalf("100 ms more on the way back: queue %v (want 0), round trip %v (want 140ms)", s.Queue, s.RTT)
		}
	}
	for i := 0; i < 5; i++ { // the way out does
		if s := next(70*msec, 20*msec); s.Queue != 50*msec {
			t.Fatalf("50 ms more on the way out: queue %v", s.Queue)
		}
	}
	if q := p.e.View().Queue; q != 50*msec {
		t.Fatalf("the view's queue = %v", q)
	}
}

// A delay on the way out that stays is the path's new length, not a queue for
// ever: the minimum forgets what is older than its window.
func TestEstimatorQueueBaselineFollowsTheRoute(t *testing.T) {
	p := newPath()
	ctr, at := uint64(0), time.Duration(0)
	step := func(out time.Duration) Sample {
		ctr++
		at += 500 * msec
		p.send(ctr, 1000, at)
		return p.ack(ctr, out, 0, 20*msec)
	}
	step(20 * msec)
	if s := step(50 * msec); s.Queue != 30*msec {
		t.Fatalf("just after the way out grew by 30 ms: queue %v", s.Queue)
	}
	var s Sample
	for at < 15*time.Second {
		s = step(50 * msec)
	}
	if s.Queue != 30*msec {
		t.Fatalf("15 s on: queue %v; the old minimum is still within two windows", s.Queue)
	}
	for at < 40*time.Second {
		s = step(50 * msec)
	}
	if s.Queue != 0 {
		t.Fatalf("40 s on: queue %v; 50 ms is the path now", s.Queue)
	}
}

// Two reports can swap places on the path. The one that arrives second then
// reports fewer bytes than are already known: it must leave rate and loss alone
// (the counts are unsigned, so their difference is not a small negative
// number). Its round trip is as good as any other.
func TestEstimatorTakesNoRateFromAnOvertakenAck(t *testing.T) {
	p := newPath()
	p.flow(1, 100, 1000, 0, 10*msec, 25*msec, func(int) time.Duration { return 25 * msec })
	before := p.e.BtlBw()
	if before < 99000 || before > 101000 {
		t.Fatalf("rate %.0f B/s; the flow is 100000", before)
	}
	p.send(101, 1000, 1000*msec)
	p.send(102, 1000, 1010*msec)
	p.ack(102, 25*msec, 0, 25*msec, 101)
	// The report sent when 101 arrived, overtaken by the one for 102.
	s := p.e.OnAck(Ack{Ctr: 101, Number: 101, Packets: 101, Bytes: 101000, RecvAt: 1025*msec + receiverClockAhead},
		p.base.Add(1070*msec+5*time.Microsecond))
	if want := 70*msec + 5*time.Microsecond; s.RTT != want {
		t.Fatalf("the overtaken report's round trip = %v, want %v", s.RTT, want)
	}
	if got := p.e.BtlBw(); got != before {
		t.Fatalf("rate %.0f B/s after an overtaken report, %.0f before it", got, before)
	}
	if v := p.e.View(); v.Delivered != 102000 || v.Fated != 102 || v.Lost != 0 {
		t.Fatalf("after an overtaken report: %d bytes delivered, %d packets judged, %d lost; want 102000, 102, 0", v.Delivered, v.Fated, v.Lost)
	}
}

// Loss is what the receiver did not count of what was sent, followed over a
// few seconds: it needs packets behind it before it says anything, tracks the
// path while it loses, and comes back down when the path stops losing.
func TestEstimatorLossFollowsThePath(t *testing.T) {
	p := newPath()
	ctr, at := uint64(0), time.Duration(0)
	run := func(packets int, lose func(i int) bool) {
		for i := 0; i < packets; i++ {
			ctr++
			at += 5 * msec
			p.send(ctr, 500, at)
			if !lose(i) {
				p.ack(ctr, 20*msec, 0, 20*msec)
			}
		}
	}
	run(30, func(int) bool { return false })
	if _, ok := p.e.Loss(); ok {
		t.Fatal("a loss figure after 30 packets")
	}
	run(2000, func(i int) bool { return i%20 < 3 }) // 15%
	loss, ok := p.e.Loss()
	if !ok || loss < 0.13 || loss > 0.17 {
		t.Fatalf("loss = %.3f (ok %v) on a path losing 15%%", loss, ok)
	}
	run(18000, func(int) bool { return false }) // 90 s without loss
	if loss, _ = p.e.Loss(); loss > 0.005 {
		t.Fatalf("loss = %.3f, 90 s after the path stopped losing", loss)
	}
}

func TestEstimatorUnknownBeforeFeedback(t *testing.T) {
	e := New()
	if e.MinRTT() != 0 || e.BtlBw() != 0 {
		t.Fatal("expected zero estimates before any feedback")
	}
	// A report for a counter never recorded must not panic or invent a round trip.
	if s := e.OnAck(Ack{Ctr: 999, Number: 999, Packets: 1, Bytes: 500}, time.Unix(1, 0)); s.RTT != 0 {
		t.Fatalf("round trip %v for a packet never sent", s.RTT)
	}
	if e.MinRTT() != 0 {
		t.Fatalf("minRTT = %v, want 0 (no matching send)", e.MinRTT())
	}
}

// A path that went silent and came back: what was sent into the silence is not
// its loss. The count starts again at the next report, and what was measured
// before stays, aged by the time that passed.
func TestEstimatorSkipsAnOutage(t *testing.T) {
	p := newPath()
	ctr, at := uint64(0), time.Duration(0)
	send := func(n int, arrive bool) {
		for i := 0; i < n; i++ {
			ctr++
			at += 5 * msec
			p.send(ctr, 500, at)
			if arrive {
				p.ack(ctr, 20*msec, 0, 20*msec)
			}
		}
	}
	send(1000, true)
	send(400, false) // two seconds into nothing
	p.e.SkipOutage()
	send(200, true)
	loss, ok := p.e.Loss()
	if !ok || loss > 0.01 {
		t.Fatalf("loss = %.3f (ok %v) on a path that lost nothing outside its outage", loss, ok)
	}
	if n := p.e.LossSamples(); n < 800 {
		t.Fatalf("%.0f packets behind the figure; what was measured before the outage is gone", n)
	}

	// Without the skip the outage is the path's loss, for a while.
	q := newPath()
	p, ctr, at = q, 0, 0
	send(1000, true)
	send(400, false)
	send(200, true)
	if loss, _ := q.e.Loss(); loss < 0.2 {
		t.Fatalf("loss = %.3f with 400 of 1600 packets sent into an outage that was not skipped", loss)
	}
}

// A sender its window holds forgets no send still on its way, however many
// they are: the report of the first of them measures its round trip. (With
// sendRing of them at the most, the report of a packet further behind
// measured nothing and passed nothing, and the window stayed shut.)
func TestASenderItsWindowHoldsForgetsNoSendOnItsWay(t *testing.T) {
	p := newPath()
	r := p.e.rate
	r.bw.update(r.round, 60e6)
	r.minRTT, r.pathSampled = time.Second, true // a window of a hundred megabytes and more
	const sends = 3 * sendRing
	for c := uint64(1); c <= sends; c++ {
		p.send(c, 1000, time.Duration(c)*msec/100)
	}
	if si := p.e.sentAt(1); si == nil || p.e.tagOf(si.tag) == nil {
		t.Fatalf("the first of %d packets on their way, within the window: its send, or what it was sent under, is forgotten", sends)
	}
	if s := p.ack(1, 20*msec, 0, 30*msec); s.RTT != 50*msec {
		t.Fatalf("the first of them: round trip %v, want 50ms", s.RTT)
	}
	if s := p.ack(sends, 20*msec, 0, 30*msec); s.RTT != 50*msec {
		t.Fatalf("the last of them: round trip %v, want 50ms", s.RTT)
	}
}

// A report says how one recent packet fared, and the round trip comes from
// that packet's send record: kept for every packet up to sendRing-1 behind the
// newest, whatever was sent since, and for no packet twice.
func TestEstimatorKeepsTheSendRecordOfEveryRecentPacket(t *testing.T) {
	p := newPath()
	const sends = 3 * sendRing
	for c := uint64(1); c <= sends; c++ {
		p.send(c, 1000, time.Duration(c)*msec)
	}
	// One packet further behind than the ring reaches has been written over
	// by the newest, and gets nothing: not the newest's record, which is still
	// there for the newest's own report below.
	if s := p.ack(sends-sendRing, 20*msec, 0, 30*msec); s.RTT != 0 {
		t.Fatalf("a packet %d behind the newest: round trip %v from a record that is another packet's", sendRing, s.RTT)
	}
	// Every one of the last sendRing packets, the oldest first: each has its
	// record, and the round trip is that packet's own.
	found := 0
	for c := uint64(sends - sendRing + 1); c <= sends; c++ {
		if s := p.ack(c, 20*msec, 0, 30*msec); s.RTT == 50*msec {
			found++
		} else if s.RTT != 0 {
			t.Fatalf("packet %d: round trip %v, want 50ms", c, s.RTT)
		}
	}
	if found != sendRing {
		t.Fatalf("%d of the last %d packets had their send record", found, sendRing)
	}
	// A second report of the same packet measures nothing new.
	if s := p.ack(sends, 20*msec, 0, 30*msec); s.RTT != 0 {
		t.Fatalf("a second report of one packet gave a round trip of %v", s.RTT)
	}
	// An estimator that never sent holds no ring.
	if e := New(); e.sent != nil {
		t.Fatal("an estimator that has sent nothing holds a ring")
	}
}

func BenchmarkEstimatorOnSend(b *testing.B) {
	e := New()
	now := time.Unix(1000, 0)
	for i := 0; i < b.N; i++ {
		e.OnSend(uint64(i), 1200, now, false)
	}
}

// Two paths of one session, their estimators made with one clock zero, can
// be told apart by the way out alone: one that is 30 ms quicker out and 50 ms
// slower back has the longer round trip and the shorter way out. Neither
// figure is the delay itself: the two ends' clocks differ by hours here.
func TestTheWaysOutOfOneSessionsPathsCanBeCompared(t *testing.T) {
	zero := time.Unix(1000, 0)
	a, b := newPath(), newPath()
	a.e, b.e = NewAt(zero), NewAt(zero)
	b.base = zero // b begins to send later: its estimator's zero is still the session's
	if _, ok := a.e.Out(); ok {
		t.Fatal("a way out measured before any report")
	}
	for i := 1; i <= 5; i++ {
		at := time.Duration(i) * 10 * msec
		a.send(uint64(i), 1000, at)
		a.ack(uint64(i), 60*msec, 0, 20*msec)
		b.send(uint64(i), 1000, at+3*time.Second)
		b.ack(uint64(i), 30*msec, 0, 70*msec)
	}
	outA, okA := a.e.Out()
	outB, okB := b.e.Out()
	if !okA || !okB || outA-outB != 30*msec {
		t.Fatalf("the ways out differ by %v (measured %v, %v), want 30ms", outA-outB, okA, okB)
	}
	if a.e.MinRTT() != 80*msec || b.e.MinRTT() != 100*msec {
		t.Fatalf("round trips %v and %v, want 80ms and 100ms", a.e.MinRTT(), b.e.MinRTT())
	}
	b.e.Reset()
	if _, ok := b.e.Out(); ok || b.e.MinRTT() != 0 {
		t.Fatal("a path whose flow was exchanged still has the old one's measures")
	}
}

// An end that counts both what the other had sent and what arrived has the
// loss the other measures from its reports: over the last quarter minute or
// so, and not from totals that went backwards.
func TestTallyIsTheLossOfWhatWasCounted(t *testing.T) {
	var tl Tally
	now := time.Unix(1000, 0)
	if _, _, ok := tl.Loss(); ok {
		t.Fatal("a loss before anything was counted")
	}
	tl.Add(0, 0, now)
	for i := 1; i <= 100; i++ { // a tenth lost
		now = now.Add(10 * msec)
		tl.Add(uint64(10*i), uint64(9*i), now)
	}
	loss, n, ok := tl.Loss()
	if !ok || loss < 0.099 || loss > 0.101 || n < 900 {
		t.Fatalf("a tenth lost of 1000 in a second: loss %.3f on %.0f packets (ok %v)", loss, n, ok)
	}
	tl.Add(5, 5, now) // another flow's totals, beginning again: not a loss, and not counted
	if l2, _, _ := tl.Loss(); l2 < 0.099 || l2 > 0.101 {
		t.Fatalf("totals that began again moved the loss to %.3f", l2)
	}
	tl.Reset()
	if _, _, ok := tl.Loss(); ok {
		t.Fatal("a loss after Reset")
	}
}

// A path's loss can be had from a moment on, so that it can be set against
// another path's over the same time: here a path loses a third until the
// mark and nothing after it, and its loss since the mark is nothing while
// its loss as a whole is still most of a third.
func TestLossFromAMarkIsOfWhatWasSentAfterIt(t *testing.T) {
	p := newPath()
	at := time.Duration(0)
	step := func(n int, arrives func(i int) bool) {
		for i := 0; i < n; i++ {
			at += msec
			ctr := uint64(at / msec)
			p.send(ctr, 1000, at)
			if arrives(i) {
				p.ack(ctr, 20*msec, 0, 20*msec)
			}
		}
	}
	step(600, func(i int) bool { return i%3 != 0 })
	p.e.Mark(5)
	if _, n := p.e.LossSince(5); n != 0 {
		t.Fatalf("%.0f packets counted since a mark just made", n)
	}
	step(300, func(int) bool { return true })
	since, n := p.e.LossSince(5)
	whole, _ := p.e.Loss()
	other, _ := p.e.LossSince(4) // a count never begun again is the whole
	if since > 0.01 || n < 250 || n > 301 {
		t.Errorf("since the mark: loss %.3f on %.0f packets, want none on about 300", since, n)
	}
	if whole < 0.15 || math.Abs(other-whole) > 1e-9 {
		t.Errorf("as a whole the path lost %.3f, and %.3f by a count that was not begun again", whole, other)
	}
	p.e.Reset()
	if _, n := p.e.LossSince(5); n != 0 {
		t.Errorf("%.0f packets counted since a mark, after Reset", n)
	}
}

// A skipped ProbeBW cycle or a probe interrupted by ProbeRTT must not carry a
// stale qProbe peak into the next real probe cycle, while a real probe that
// does build a queue above keep still sets queues=true and raises cruise gain.
func TestProbeQueueIgnoresSkippedAndInterruptedCycles(t *testing.T) {
	newProbeRate := func(now time.Time) *Rate {
		b := NewRate(1200)
		b.minRTT, b.minAt = 100*msec, now
		b.bw.update(0, 4e6)
		b.filled, b.pathSampled = true, true
		b.Gap(2500 * time.Microsecond) // keep = 5ms
		b.mode, b.cwndGain = bbrProbeBW, 2
		return b
	}

	step := func(b *Rate, now time.Time, queue time.Duration) time.Time {
		now = now.Add(101 * msec)
		inflight := b.bdpGain(1.25)
		b.onAck(now, 0, rateSample{rtt: 100 * msec, out: 100*msec + queue, queue: queue}, inflight)
		return now
	}

	advanceToProbe := func(t *testing.T, b *Rate, now time.Time) time.Time {
		t.Helper()
		for i := 0; i < len(probeBWGains) && b.cycleIdx != 0; i++ {
			now = step(b, now, 0)
		}
		if b.cycleIdx != 0 {
			t.Fatalf("did not reach cycleIdx 0 within %d steps (at %d)", len(probeBWGains), b.cycleIdx)
		}
		return now
	}

	t.Run("skipped cycle queue does not pollute next real probe", func(t *testing.T) {
		now := time.Unix(1000, 0)
		b := newProbeRate(now)
		b.fruitless = 1
		b.cycleIdx = 0
		b.beginCycle(true) // cycle 1: skipped because fruitless=1
		b.pacingGain = 1
		b.cycleAt = now
		if !b.skip {
			t.Fatal("expected cycle 1 to be skipped")
		}

		// idx 0 -> 1 with 0 queue, then inject 20ms queue while at idx 1 of the skipped cycle.
		now = step(b, now, 0)
		if b.cycleIdx != 1 || !b.skip {
			t.Fatalf("at skipped drain: cycleIdx=%d skip=%v", b.cycleIdx, b.skip)
		}
		now = step(b, now, 20*msec) // sample taken at idx 1, advances to idx 2
		now = advanceToProbe(t, b, now)
		if b.skip {
			t.Fatal("expected cycle 2 to be a real probe")
		}
		// Real probe (idx 0) and drain (idx 1) both see zero queue.
		now = step(b, now, 0) // 0 -> 1
		now = step(b, now, 0) // 1 -> 2
		if b.cycleIdx != 2 || b.pacingGain != 1 {
			t.Fatalf("after real probe: cycleIdx=%d pacingGain=%v", b.cycleIdx, b.pacingGain)
		}
		if b.queues {
			t.Fatal("queues = true after a real probe with 0 queue (polluted by skipped cycle)")
		}
		if g := b.gain(); g != 1 {
			t.Fatalf("cruise gain = %v, want 1", g)
		}
	})

	t.Run("ProbeRTT interrupting a probe clears stale qProbe", func(t *testing.T) {
		now := time.Unix(1000, 0)
		b := newProbeRate(now)
		b.cycleIdx = 0
		b.beginCycle(true) // real probe
		b.pacingGain = probeBWGains[0]
		b.cycleAt = now

		// Record a 20ms queue sample during idx 0, then trigger ProbeRTT before idx 2.
		now = now.Add(minRTTWindow + msec)
		b.onAck(now, 0, rateSample{rtt: 120 * msec, out: 120 * msec, queue: 20 * msec}, b.bdp())
		if b.mode != bbrProbeRTT {
			t.Fatalf("mode = %v, want probe-rtt", b.mode)
		}
		// Enter and exit ProbeRTT back into ProbeBW.
		now = now.Add(msec)
		b.onAck(now, 1000, rateSample{rtt: 100 * msec, out: 100 * msec}, b.cwnd())
		now = now.Add(probeRTTTime + msec)
		b.onAck(now, 2000, rateSample{priorDelivered: 1000, rtt: 100 * msec, out: 100 * msec}, b.cwnd())
		if b.mode != bbrProbeBW {
			t.Fatalf("after ProbeRTT: mode = %v, want probe-bw", b.mode)
		}

		// Advance through the remainder of the partial cycle, then a full real probe with 0 queue.
		now = advanceToProbe(t, b, now)
		if b.skip {
			t.Fatal("expected full cycle after ProbeRTT to probe")
		}
		now = step(b, now, 0) // 0 -> 1
		now = step(b, now, 0) // 1 -> 2
		if b.queues {
			t.Fatal("queues = true after a real probe with 0 queue (polluted by ProbeRTT-interrupted probe)")
		}
		if g := b.gain(); g != 1 {
			t.Fatalf("cruise gain = %v, want 1", g)
		}
	})

	t.Run("real probe queue sets queues and raises cruise gain", func(t *testing.T) {
		now := time.Unix(1000, 0)
		b := newProbeRate(now)
		b.cycleIdx = 0
		b.beginCycle(true)
		b.pacingGain = probeBWGains[0]
		b.cycleAt = now

		now = step(b, now, 20*msec) // idx 0 sees 20ms (> 5ms keep), advances to idx 1
		now = step(b, now, 0)       // idx 1 -> 2
		if !b.queues {
			t.Fatal("queues = false after a real probe with 20ms queue (> 5ms keep)")
		}
		if g := b.gain(); math.Abs(g-1.05) > 1e-9 {
			t.Fatalf("cruise gain = %v, want 1.05", g)
		}
	})
}

// Careful Resume that jumps but sends no unvalidated data during its round trip
// (either nothing is sent, or only filler packets) must undo the jump when
// validation begins instead of staying in crValidating with hold=true forever.
// A real burst already delivered before the round trip ends is still judged
// immediately.
func TestCarefulResumeEmptyValidationRetreatsCleanly(t *testing.T) {
	setup := func(t *testing.T, loss float64) (*path, uint64) {
		t.Helper()
		p := newPath()
		p.e.Resume(Resume{Bandwidth: 4e6, MinRTT: 100 * msec, Loss: loss})
		// Establish minRTT = 100 ms with a filler packet.
		p.e.OnSend(1, 64, p.base, true)
		p.sentAt[1], p.size[1] = 0, 64
		p.ack(1, 50*msec, 0, 50*msec)
		// Offer > initCwnd at t=100ms so Careful Resume jumps (until = 200ms).
		p.e.Offer(1<<20, p.base.Add(100*msec))
		v := p.e.View()
		if v.Resume != "jumped" || !p.e.rate.hold {
			t.Fatalf("after Offer: Resume=%q hold=%v, want jumped and true", v.Resume, p.e.rate.hold)
		}
		return p, 1
	}

	assertCleanRetreatAndStartupExits := func(t *testing.T, p *path, nextCtr uint64, startAt time.Duration) {
		t.Helper()
		v := p.e.View()
		if v.Resume != "not used: nothing sent" {
			t.Fatalf("Resume = %q, want %q", v.Resume, "not used: nothing sent")
		}
		if p.e.rate.cr.state != crDone || p.e.rate.hold {
			t.Fatalf("state=%v hold=%v, want crDone and false", p.e.rate.cr.state, p.e.rate.hold)
		}
		if v.Bandwidth != 0 {
			t.Fatalf("Bandwidth = %.0f after empty retreat, want 0", v.Bandwidth)
		}
		if v.LossKnown || v.LossFactor != 1 {
			t.Fatalf("LossKnown=%v LossFactor=%v after empty retreat, want false and 1", v.LossKnown, v.LossFactor)
		}
		if p.e.rate.mode != bbrStartup || p.e.rate.pacingGain != bbrHighGain {
			t.Fatalf("mode=%v pacingGain=%v, want startup and %v", p.e.rate.mode, p.e.rate.pacingGain, bbrHighGain)
		}
		// Normal steady flow afterwards must exit Startup (would stay stuck if hold remained true).
		p.flow(nextCtr+1, 100, 1000, startAt, 10*msec, 50*msec, func(int) time.Duration { return 50 * msec })
		if !p.e.View().Filled {
			t.Fatal("Startup did not exit after empty Careful Resume validation")
		}
	}

	t.Run("no send during validation", func(t *testing.T) {
		p, ctr := setup(t, 0.2)
		p.e.Offer(1<<20, p.base.Add(200*msec))
		assertCleanRetreatAndStartupExits(t, p, ctr, 200*msec)
	})

	t.Run("filler only during validation", func(t *testing.T) {
		p, ctr := setup(t, 0.2)
		for _, at := range []time.Duration{110 * msec, 120 * msec} {
			ctr++
			p.e.OnSend(ctr, 64, p.base.Add(at), true)
			p.sentAt[ctr], p.size[ctr] = at, 64
		}
		p.ack(2, 50*msec, 0, 50*msec)
		p.ack(3, 50*msec, 0, 50*msec)
		p.e.Offer(1<<20, p.base.Add(220*msec))
		assertCleanRetreatAndStartupExits(t, p, ctr, 220*msec)
	})

	t.Run("small real burst delivered before timeout is judged immediately", func(t *testing.T) {
		p, ctr := setup(t, 0.05)
		// Send two non-filler packets at 105ms and 110ms, then ack at 185ms and 190ms (< until=200ms).
		p.send(ctr+1, 1200, 105*msec)
		p.send(ctr+2, 1200, 110*msec)
		p.ack(ctr+1, 40*msec, 0, 40*msec)
		p.ack(ctr+2, 40*msec, 0, 40*msec)
		if p.e.rate.cr.state != crUnvalidated {
			t.Fatalf("before timeout: state = %v, want crUnvalidated", p.e.rate.cr.state)
		}
		p.e.Offer(1<<20, p.base.Add(200*msec))
		v := p.e.View()
		if v.Resume != "validated" || p.e.rate.cr.state != crDone || p.e.rate.hold {
			t.Fatalf("after timeout with delivered burst: Resume=%q state=%v hold=%v, want validated/crDone/false",
				v.Resume, p.e.rate.cr.state, p.e.rate.hold)
		}
		if p.e.rate.ceiling != 4e6 {
			t.Fatalf("ceiling = %.0f, want 4000000", p.e.rate.ceiling)
		}
	})

	t.Run("non-empty retreat keeps baseline loss prior", func(t *testing.T) {
		p, ctr := setup(t, 0.2)
		// Send two packets during validation; lose the first, deliver only the second (50% loss -> retreat).
		p.send(ctr+1, 1200, 105*msec)
		p.send(ctr+2, 1200, 110*msec)
		p.ack(ctr+2, 40*msec, 0, 40*msec)
		p.e.Offer(1<<20, p.base.Add(200*msec))
		v := p.e.View()
		if v.Resume != "retreated" || p.e.rate.cr.state != crDone || p.e.rate.hold {
			t.Fatalf("after lossy burst: Resume=%q state=%v hold=%v, want retreated/crDone/false",
				v.Resume, p.e.rate.cr.state, p.e.rate.hold)
		}
		if !v.LossKnown || math.Abs(v.LossBelow-0.2) > 1e-9 || math.Abs(v.LossFactor-1.25) > 1e-9 {
			t.Fatalf("after non-empty retreat: LossKnown=%v LossBelow=%v LossFactor=%v, want true/0.2/1.25",
				v.LossKnown, v.LossBelow, v.LossFactor)
		}
	})
}
