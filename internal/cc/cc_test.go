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
	p.e.OnSend(ctr, size, p.base.Add(at), Offered, true)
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

// A packet that comes after a report has counted it out, and before anything
// new is sent, is taken back from the loss: from no count more than it has, so
// that what is lost later is not hidden.
func TestAPacketThatComesLateIsNotLost(t *testing.T) {
	for _, c := range []struct {
		name       string
		acks       [][2]uint64 // the highest number, and how many have come; a Mark after the first
		all, since float64     // of sixty packets, how many are lost
	}{
		{"it comes late", [][2]uint64{{60, 59}, {60, 60}}, 0, 0},
		{"before the count began", [][2]uint64{{60, 59}, {60, 60}, {120, 119}}, 0.5, 1},
		{"ahead of the first report", [][2]uint64{{0, 1}, {60, 60}}, 1, 1},
	} {
		e := New()
		for i, a := range c.acks {
			e.OnAck(Ack{Ctr: a[0], Number: a[0], Packets: a[1], Bytes: 1000 * a[1]}, time.Unix(1000, 0))
			if i == 0 {
				e.Mark(3)
			}
		}
		all, _ := e.Loss()
		own, _ := e.OwnLoss()
		since, _ := e.LossSince(3)
		if math.Abs(60*all-c.all) > 1e-6 || math.Abs(60*own-c.all) > 1e-6 || math.Abs(60*since-c.since) > 1e-6 {
			t.Errorf("%s: of sixty, %.2f lost in all, %.2f not pushed, %.2f since the mark; want %v, %v, %v", c.name, 60*all, 60*own, 60*since, c.all, c.all, c.since)
		}
	}
}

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

// What is remembered of sends is as long as what is on its way, and nothing of a path at rest:
// a server has many of those. What comes after that is measured as anything.
func TestTheRecordOfSendsIsNoLongerThanItHasToBe(t *testing.T) {
	p := newPath()
	sent := uint64(0)
	run := func(from time.Duration, onTheWay uint64) {
		for i := range uint64(2000) {
			at := from + time.Duration(i)*msec
			sent++
			if p.send(sent, 1000, at); i >= onTheWay && i%5 == 0 {
				if s := p.ack(sent-onTheWay, time.Duration(onTheWay)*msec-30*msec, 0, 30*msec); s.RTT != time.Duration(onTheWay)*msec {
					t.Fatalf("a round trip of %v with %d on their way, a millisecond apart", s.RTT, onTheWay)
				}
			}
		}
	}
	run(0, 50)
	if n := len(p.e.sent); n > 128 {
		t.Errorf("%d remembered of 50 on their way", n)
	}
	run(2*time.Second, 700)
	if n := len(p.e.sent); n < 700 || n > 2048 {
		t.Errorf("%d remembered of 700 on their way", n)
	}
	if p.e.Rest(p.base.Add(4*time.Second + restAfter/2)); p.e.sent == nil {
		t.Error("what may still be reported is forgotten")
	}
	if p.e.Rest(p.base.Add(4*time.Second + 2*restAfter)); p.e.sent != nil || p.e.tags != nil {
		t.Error("a path at rest remembers what it sent")
	}
	if s := p.ack(sent, 20*msec, 0, 30*msec); s.RTT != 0 {
		t.Errorf("a round trip of %v by a packet forgotten", s.RTT)
	}
	run(time.Minute, 50)
	if n := len(p.e.sent); n > 128 {
		t.Errorf("%d remembered of 50 on their way, after a rest", n)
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
		e.OnSend(uint64(i), 1200, now, Offered, true)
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
	if _, _, ok := a.e.Out(); ok {
		t.Fatal("a way out measured before any report")
	}
	for i := 1; i <= 5; i++ {
		at := time.Duration(i) * 10 * msec
		a.send(uint64(i), 1000, at)
		a.ack(uint64(i), 60*msec, 0, 20*msec)
		b.send(uint64(i), 1000, at+3*time.Second)
		b.ack(uint64(i), 30*msec, 0, 70*msec)
	}
	outA, mostA, okA := a.e.Out()
	outB, mostB, okB := b.e.Out()
	if !okA || !okB || outA-outB != 30*msec || mostA != outA || mostB != outB {
		t.Fatalf("the ways out differ by %v (measured %v, %v), want 30ms", outA-outB, okA, okB)
	}
	if a.e.MinRTT() != 80*msec || b.e.MinRTT() != 100*msec {
		t.Fatalf("round trips %v and %v, want 80ms and 100ms", a.e.MinRTT(), b.e.MinRTT())
	}
	a.send(6, 1000, 60*msec)
	a.ack(6, 95*msec, 0, 20*msec)
	if least, most, _ := a.e.Out(); least != outA || most != outA+35*msec {
		t.Fatalf("after a packet 35 ms slower the way out is %v to %v past what it was", least-outA, most-outA)
	}
	b.e.Reset()
	if _, _, ok := b.e.Out(); ok || b.e.MinRTT() != 0 {
		t.Fatal("a path whose flow was exchanged still has the old one's measures")
	}
}

// What a sender loses by sending more than a path passes, to find its rate, is
// not the path's to answer for; what it loses with less to send is.
func TestWhatIsLostFindingTheRateIsNotThePaths(t *testing.T) {
	p := newPath()
	p.e.Offer(1<<20, p.base)
	var every2nd []uint64
	for i := uint64(1); i <= 200; i++ {
		p.send(i, 1200, time.Duration(i)*100*time.Microsecond)
		if i%2 == 0 && i < 200 {
			every2nd = append(every2nd, i)
		}
	}
	p.ack(200, 30*msec, 0, 30*msec, every2nd...)
	if loss, _ := p.e.Loss(); loss < 0.45 {
		t.Fatalf("half was lost, and Loss says %.2f", loss)
	}
	if loss, n := p.e.OwnLoss(); n > 1 { // the first went with nothing before it
		t.Fatalf("%.0f packets of a start count as the path's, %.2f of them lost", n, loss)
	}
	for i := uint64(201); i <= 600; i++ {
		at := time.Duration(i) * 10 * msec
		p.e.Offer(0, p.base.Add(at))
		p.send(i, 1200, at)
		if i%4 != 0 {
			p.ack(i, 30*msec, 0, 30*msec)
		}
	}
	if loss, n := p.e.OwnLoss(); n < 200 || math.Abs(loss-0.25) > 0.02 {
		t.Fatalf("a quarter was lost of what had nothing behind it, and OwnLoss says %.2f of %.0f", loss, n)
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

// The first round trip measured takes the place of the one the account began with, which
// may have been a lost datagram's.
func TestAMeasuredRoundTripTakesTheSeedsPlace(t *testing.T) {
	e, at := New(), time.Now()
	e.Seed(900 * time.Millisecond)
	e.OnSend(1, 1000, at, Offered, true)
	e.OnAck(Ack{Ctr: 1, Number: 1, Packets: 1, Bytes: 1000, RecvAt: time.Hour}, at.Add(60*time.Millisecond))
	if v := e.View(); v.SRTT != 60*time.Millisecond {
		t.Fatalf("a round trip of 60 ms was measured, and it goes by %v", v.SRTT)
	}
}
