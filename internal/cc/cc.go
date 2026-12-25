// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package cc is what one end knows of a path it sends on, and how fast it
// sends on it. An Estimator is a path's account: every datagram sent on it
// is entered, and the peer's reports -- the highest packet it received on
// the path, when by its own clock, how long it then held the report, and how
// many packets and bytes it has had in all -- say what became of them:
//
//	the round trip, with the receiver's hold taken out
//	the queue on the way to the peer, and only on that way
//	the rate at which the peer took the bytes, by its own clock
//	how much of what was sent arrived
//
// The queue and the rate are read on the receiver's clock: the two clocks
// differ by an unknown constant, which the minimum over a window removes, and
// the time a report spends coming back does not enter into either. So a
// queue on the way back -- the other direction's traffic -- is not read as
// one on the way out.
//
// The account has one rate control (Rate), fed by nothing else, and whatever
// sends on the path asks it how much may go: the stream layer for its
// packets, the relay for application datagrams under congestion control.
// There is one measurement of a path and one answer to how fast.
package cc

import (
	"math"
	"sync"
	"time"
)

// Estimator is safe for concurrent OnSend / OnAck / readers.
type Estimator struct {
	mu sync.Mutex

	// sent is the last sends, each at the place its counter's low bits
	// give: what a report needs is the send record of one recent packet, and
	// this holds every packet up to its length less one behind the newest.
	// (It was a map that grew to as many entries and then dropped one at
	// random for each new one: a report a thousand packets behind found its
	// record nine times in ten, one ten thousand behind half the time, and
	// every send paid for the map.) Made at the first send, sendRing long,
	// and longer when a window's worth on its way is more (lengthen).
	sent []sendInfo
	// What the packets between two reports were sent under: the last of
	// them, a tagShare'th as many as sends, and the one sends go under now.
	// A report ends it: the next send begins another.
	tags  []sentTag
	tag   sentTag
	retag bool

	lastRTT      time.Duration
	rttSamples   uint64
	srtt, rttvar time.Duration

	sum        uint64        // bytes sent on the path to fill it, in all: fillers are not counted
	ackSum     uint64        // and up to the newest packet a report has named: the rest is on its way
	lastSentAt time.Duration // when that packet went
	// Sends are taken for held back by the sender -- less to send than
	// fills the path -- until the receiver's bytes pass this; 0: they are not.
	limitedUntil uint64
	told         bool // a sender has said what it has waiting (Offer): limitedUntil means something
	// Packets whose fate reports have told, and those of them that did not
	// arrive: counted from the first report on, never aged or begun again.
	fated, lost uint64
	late        uint64 // arrived after a report had counted them out: owed to the next
	rate        *Rate
	heldAt      time.Time // when the rate last held a datagram back (Held)

	epoch time.Time // the sender's clock zero for one-way delays: its first send

	owd   windowedMin   // one-way delay to the peer, on (receiver clock - sender clock)
	queue time.Duration // the last sample's excess over that minimum

	last     Ack // the newest report: baseline for rate and loss
	haveLast bool
	// first: no report has come yet. The first is counted from nothing --
	// a path's packets are numbered from its first -- where one after an
	// outage or another flow only begins a count.
	first bool

	// Loss: packets sent and packets the receiver counted, each decayed with the
	// same time constant so that the ratio follows the path.
	lossSent, lossRecv float64
	lossCounted        float64 // packets the loss was ever measured on, not aged: since Reset
	lossAt             time.Time
	// The same sums counted from each of Marks moments (Mark): what the path
	// has lost since something else began, aged as the sums above are.
	since [Marks]struct{ sent, recv float64 }
}

// Marks is how many moments an Estimator counts its loss from (Mark,
// LossSince).
const Marks = 16

// Ack is what the receiving end reports about one path.
type Ack struct {
	Ctr     uint64        // the highest packet it has received, by the counter it was sent under
	Number  uint64        // that packet's number on the path: one more than the packets sent before it
	Packets uint64        // packets it has received on the path in all
	Bytes   uint64        // and their bytes
	RecvAt  time.Duration // its clock when Ctr arrived
	Hold    time.Duration // how long it then waited before sending this report
}

// Sample is what one report told the sender.
type Sample struct {
	RTT   time.Duration // round trip of the reported packet, the receiver's hold taken out; 0 if it was not tracked
	Queue time.Duration // queueing delay on the way to the receiver, valid when RTT is
}

// sentTag is what the packets sent between two reports, under one state of
// the rate control, have in common: what a report of one of them is
// measured from.
type sentTag struct {
	n         uint32
	delivered uint64        // the receiver's bytes, as the newest report had them
	recvAt    time.Duration // and its clock at that report
	sentAt    time.Duration // when the packet of that report went
	clocked   bool          // recvAt is known
	limited   bool          // sent with less to send than fills the path
	phase     uint8         // the gain it was sent under (Rate.phase)
	cycle     uint8         // and the gain cycle
}

// tagShare is how many sends are remembered to each tag: a report comes
// every few packets.
const tagShare = 8

// lossTau is the time constant of the loss estimate. A path's loss moves over
// minutes, not seconds (measured: a path's advantage over its neighbours lasts
// tens of minutes), and a path that carries only keepalives sends few packets
// to measure by: fifteen seconds of them is a few hundred.
const lossTau = 15 * time.Second

// windowedMin is the minimum of the samples of the last window to two windows:
// two halves, the older dropped when the newer is full.
type windowedMin struct {
	window    time.Duration
	cur, prev time.Duration
	curAt     time.Time
	haveCur   bool
	havePrev  bool
}

func (w *windowedMin) add(v time.Duration, now time.Time) time.Duration {
	if !w.haveCur {
		w.cur, w.curAt, w.haveCur = v, now, true
	} else if now.Sub(w.curAt) > w.window {
		w.prev, w.havePrev = w.cur, true
		w.cur, w.curAt = v, now
	} else if v < w.cur {
		w.cur = v
	}
	if w.havePrev && w.prev < w.cur {
		return w.prev
	}
	return w.cur
}

// min is the minimum as add last left it; ok is false before any sample.
func (w *windowedMin) min() (v time.Duration, ok bool) {
	if !w.haveCur {
		return 0, false
	}
	if w.havePrev && w.prev < w.cur {
		return w.prev, true
	}
	return w.cur, true
}

type sendInfo struct {
	ctr   uint64
	at    time.Duration // since epoch
	sum   uint64        // bytes sent on the path up to this one and with it
	tag   uint32
	bytes uint16
	set   bool
	told  bool // a report has named it: another measures no round trip by it
}

// sendRing is how many sends are remembered at first: at 1200 bytes a packet, a third
// of a second at 500 Mbit/s.
const sendRing = 1 << 14

// New returns an Estimator with 10-second min/max windows.
func New() *Estimator {
	return &Estimator{
		owd:   windowedMin{window: 10 * time.Second},
		rate:  NewRate(1200),
		first: true,
	}
}

// Sizes tells the account how large the path's datagrams are, which the
// rate control's smallest and first windows are counted in.
func (e *Estimator) Sizes(mss int) {
	e.mu.Lock()
	if r := e.rate; mss > 0 && r.mss != mss {
		r.mss, r.initCwnd = mss, initCwndPackets*mss
	}
	e.mu.Unlock()
}

// NewAt is New with the sender's clock zero given. The estimators of the paths
// of one session, made with one zero, measure one-way delays that can be
// compared with each other (Out).
func NewAt(epoch time.Time) *Estimator {
	e := New()
	e.epoch = epoch
	return e
}

// OnSend records that the packet with monotonic counter ctr (wire size bytes)
// left at time now. filler: it was not sent because there was something to
// send -- a keepalive, a report, a ping -- so what its delivery measures is
// the sender's pause, not the path.
func (e *Estimator) OnSend(ctr uint64, bytes int, now time.Time, filler bool) {
	e.mu.Lock()
	if e.epoch.IsZero() {
		e.epoch = now
	}
	if e.sent == nil {
		e.sent = make([]sendInfo, sendRing)
		e.tags = make([]sentTag, sendRing/tagShare)
	}
	at := now.Sub(e.epoch)
	r := e.rate
	idle := e.sum == e.ackSum
	limited := filler || e.limitedUntil > 0 || r.mode == bbrProbeRTT
	// A filler says nothing of whether the sender had anything to send: it
	// leaves the gain cycle under way as it was, and what becomes of it is
	// the path's, as with anything sent below the path's rate.
	phase, cycle := r.phase(true), uint8(0)
	if !filler {
		phase, cycle = r.sendPhase(limited), r.cycleID(limited)
	}
	if g := &e.tag; e.retag || idle || g.n == 0 || g.limited != limited || g.phase != phase || g.cycle != cycle {
		t := sentTag{n: g.n + 1, delivered: e.last.Bytes, recvAt: e.last.RecvAt, sentAt: e.lastSentAt,
			clocked: e.haveLast, limited: limited, phase: phase, cycle: cycle}
		if idle {
			// Nothing is on its way: what is sent now is measured from
			// now, and from when its first packet arrives at the soonest.
			// The pause before it is the sender's.
			t.sentAt = at
			if d, ok := e.owd.min(); ok {
				t.recvAt, t.clocked = at+d, true
			} else {
				t.clocked = false
			}
		}
		e.tag, e.retag = t, false
		e.tags[int(t.n)&(len(e.tags)-1)] = t
	}
	if phase == crPhase {
		r.cr.sent += float64(bytes)
	}
	if !filler {
		// A filler takes none of the path's window: an end that only
		// reports and acknowledges hears of its own packets seldom, and
		// what it has to say must not wait behind them.
		e.sum += uint64(bytes)
	}
	si := &e.sent[ctr&uint64(len(e.sent)-1)]
	if si.set && si.sum > e.ackSum && int(e.sum-e.ackSum) <= 2*r.cwnd() {
		e.lengthen()
		si = &e.sent[ctr&uint64(len(e.sent)-1)]
	}
	*si = sendInfo{ctr: ctr, at: at, sum: e.sum, tag: e.tag.n, bytes: uint16(min(bytes, math.MaxUint16)), set: true}
	e.mu.Unlock()
}

// lengthen doubles how many sends are remembered, for a send that would
// take the place of one no report has passed yet, of a sender its window
// holds: no more is on its way than the window lets there be (twice it,
// with a stripe's last repairs), so the rings are no longer than that. The
// report of a send forgotten measures nothing and lets nothing more go: at
// sendRing a round trip the window stayed shut, however fast the path. A
// sender no window holds may hear no reports at all, and remembers no more
// than it did.
func (e *Estimator) lengthen() {
	sent, tags := make([]sendInfo, 2*len(e.sent)), make([]sentTag, 2*len(e.tags))
	for _, si := range e.sent {
		if si.set {
			sent[si.ctr&uint64(len(sent)-1)] = si
		}
	}
	for _, g := range e.tags {
		if g.n != 0 {
			tags[int(g.n)&(len(tags)-1)] = g
		}
	}
	e.sent, e.tags = sent, tags
}

// tagOf is the tag numbered n, if it is still kept.
func (e *Estimator) tagOf(n uint32) *sentTag {
	if g := &e.tags[int(n)&(len(e.tags)-1)]; g.n == n && n != 0 {
		return g
	}
	return nil
}

// sentAt is the record of the send with counter ctr, if it is still kept.
func (e *Estimator) sentAt(ctr uint64) *sendInfo {
	if e.sent == nil {
		return nil
	}
	if si := &e.sent[ctr&uint64(len(e.sent)-1)]; si.set && si.ctr == ctr {
		return si
	}
	return nil
}

// OnAck takes the receiver's report a, observed at now, and returns what it
// says about the reported packet. The rate control is told all of it.
func (e *Estimator) OnAck(a Ack, now time.Time) Sample {
	e.mu.Lock()
	defer e.mu.Unlock()

	var sample Sample
	var rs rateSample
	r := e.rate
	si := e.sentAt(a.Ctr)
	if si != nil && si.told {
		si = nil // a report of the same packet again measures nothing new
	}
	if si != nil {
		// The receiver held the report for a.Hold: that is not the path's time.
		// On a path faster than the clocks' steps the difference, or the whole
		// elapsed time, can come out as nothing; a round trip is never nothing, and
		// the sample is still one.
		if elapsed := now.Sub(e.epoch) - si.at; elapsed >= 0 {
			rtt := max(elapsed-a.Hold, time.Microsecond)
			sample.RTT = rtt
			e.lastRTT = rtt
			e.rttSamples++
			if e.srtt == 0 {
				e.srtt, e.rttvar = rtt, rtt/2
			} else {
				e.rttvar = (3*e.rttvar + (e.srtt - rtt).Abs()) / 4
				e.srtt = (7*e.srtt + rtt) / 8
			}
			// Arrival by the receiver's clock less departure by this one: the way
			// out's delay plus the constant by which the clocks differ. Its excess
			// over the window's minimum is the queue on the way out.
			owd := a.RecvAt - si.at
			sample.Queue = owd - e.owd.add(owd, now)
			e.queue = sample.Queue
			rs.rtt = rtt
			base := r.minRTT
			if base == 0 || rtt < base {
				base = rtt
			}
			rs.out = base + sample.Queue
			rs.queue = sample.Queue
			r.crRTT(rs.out)
		}
		si.told = true
	}

	if e.haveLast && (a.Bytes < e.last.Bytes || a.Packets < e.last.Packets || a.Number < e.last.Number) {
		// A report overtaken on the path by a later one. What it says is already
		// known, so it says nothing about rate or loss -- and the counts are
		// unsigned: their differences would wrap.
		return sample
	}
	if si != nil {
		if g := e.tagOf(si.tag); g != nil {
			// The rate at which the receiver took the bytes since the report
			// this packet was sent after, by the receiver's own clock: the
			// time the reports spent coming back does not enter into it. Nor
			// does the hold: nothing arrives in order after a report's
			// packet and before the report, so its totals are those of the
			// moment that packet arrived. Before the receiver's clock is
			// known, this end's, from the first send: the round trip in it
			// makes the rate too low, not too high. And never over less
			// time than the sending took.
			interval := now.Sub(e.epoch) - g.sentAt
			if g.clocked {
				interval = a.RecvAt - g.recvAt
			}
			interval = max(interval, si.at-g.sentAt)
			floor := r.minRTT
			if floor <= 0 {
				floor = time.Millisecond
			}
			if interval >= floor/2 && interval > 0 && a.Bytes > g.delivered {
				rs.rate = float64(a.Bytes-g.delivered) / interval.Seconds()
			}
			rs.priorDelivered, rs.appLimited = g.delivered, g.limited
		}
		if si.sum > e.ackSum {
			e.ackSum = si.sum
		}
		e.lastSentAt = si.at
	}
	if e.limitedUntil > 0 && a.Bytes > e.limitedUntil {
		e.limitedUntil = 0
	}
	advanced := !e.haveLast || a.Bytes > e.last.Bytes || a.Number > e.last.Number
	if e.haveLast || e.first {
		if sent := a.Number - e.last.Number; sent > 0 {
			e.decayLoss(now)
			e.lossSent += float64(sent)
			e.lossCounted += float64(sent)
			e.lossRecv += float64(a.Packets - e.last.Packets)
			for i := range e.since {
				e.since[i].sent += float64(sent)
				e.since[i].recv += float64(a.Packets - e.last.Packets)
			}
			e.span(a)
		} else {
			// Nothing new was sent, and more has arrived: packets a report
			// had counted out. They are owed to the next span.
			e.late += a.Packets - e.last.Packets
		}
	} else {
		e.decayLoss(now) // the first report, or the first after SkipOutage: nothing to add, but time has passed
	}
	e.last, e.haveLast, e.first = a, true, false
	e.retag = true
	if advanced {
		r.onAck(now, a.Bytes, rs, int(e.sum-e.ackSum))
	}
	return sample
}

// span tells the rate control what became of the packets numbered above
// the last report's, up to a's. Which arrived, the reports do not say: they
// say how many did. Every packet of the span takes the same share. One that
// arrives after a report has counted it out is counted to the next span: of
// all that was sent, no more is taken for lost than was.
func (e *Estimator) span(a Ack) {
	from, to := e.last.Number, a.Number
	sent := to - from
	got := a.Packets - e.last.Packets + e.late
	arrived := min(got, sent)
	e.late = got - arrived
	e.fated += sent
	e.lost += sent - arrived
	share := float64(arrived) / float64(sent)

	if e.sent == nil {
		return // reported on before anything was entered: there are no records to go by
	}
	// The bytes of each kind in the span, by the records still kept.
	type kind struct {
		phase, cycle uint8
		bytes        float64
	}
	var kinds []kind
	if ring := uint64(len(e.sent)); sent > ring {
		from = to - ring
	}
	base := a.Ctr - a.Number
	for n := from + 1; n <= to; n++ {
		si := &e.sent[(base+n)&uint64(len(e.sent)-1)]
		if !si.set || si.ctr != base+n {
			continue
		}
		k := kind{phase: phaseUncounted}
		if g := e.tagOf(si.tag); g != nil {
			k.phase, k.cycle = g.phase, g.cycle
		}
		if i := len(kinds) - 1; i >= 0 && kinds[i].phase == k.phase && kinds[i].cycle == k.cycle {
			kinds[i].bytes += float64(si.bytes)
		} else {
			k.bytes = float64(si.bytes)
			kinds = append(kinds, k)
		}
	}
	r := e.rate
	for _, k := range kinds {
		in := k.bytes * share
		r.fateOf(k.phase, in, k.bytes-in)
		r.cycleFateOf(k.cycle, k.phase, in, k.bytes-in)
		if k.phase == crPhase {
			r.crFate(in, k.bytes-in)
		}
	}
}

// Loss is the fraction of the packets sent on the path that the receiver has
// not counted, over about the last lossTau. ok is false until enough has been
// sent to say.
func (e *Estimator) Loss() (loss float64, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lossSent < minLossPackets {
		return 0, false
	}
	return math.Min(1, math.Max(0, 1-e.lossRecv/e.lossSent)), true
}

// decayLoss ages the loss sums to now.
func (e *Estimator) decayLoss(now time.Time) {
	if !e.lossAt.IsZero() {
		decay := math.Exp(-now.Sub(e.lossAt).Seconds() / lossTau.Seconds())
		e.lossSent *= decay
		e.lossRecv *= decay
		for i := range e.since {
			e.since[i].sent *= decay
			e.since[i].recv *= decay
		}
	}
	e.lossAt = now
}

// Mark begins the i-th count again: LossSince(i) is from now on the loss of
// what is sent after this moment.
func (e *Estimator) Mark(i int) {
	e.mu.Lock()
	e.since[i].sent, e.since[i].recv = 0, 0
	e.mu.Unlock()
}

// LossSince is the path's loss since Mark(i), aged as Loss is, and how many
// packets it rests on: for comparing two paths over the same time, the time
// since the younger of them began. A path's loss over its last quarter
// minute and another's over its first five seconds are not the same path
// conditions, on a path whose loss moves by the second.
func (e *Estimator) LossSince(i int) (loss, n float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.since[i]
	if s.sent <= 0 {
		return 0, 0
	}
	return math.Min(1, math.Max(0, 1-s.recv/s.sent)), s.sent
}

// SkipOutage is for a path that was dead and is heard from again: the next
// report starts a new count, so that what was sent into the outage is not taken
// for the path's loss. What was measured before stays, aged by how long the
// outage was.
func (e *Estimator) SkipOutage() {
	e.mu.Lock()
	e.haveLast = false
	e.mu.Unlock()
}

// Out is the shortest delay on the way to the peer in the last window or two,
// plus the constant by which the two ends' clocks differ: of no use by itself,
// and comparable between the paths of one session whose estimators were made
// with one zero (NewAt). A round trip cannot tell a path that is quick out and
// slow back from one that is the reverse, and the two ways of a path are
// routed apart; this is the way an end sends. ok is false before a report.
func (e *Estimator) Out() (d time.Duration, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.owd.min()
}

// Reset forgets all that was measured, for a path whose flow has been
// exchanged for another: the sends it remembers and its clock's zero stay.
func (e *Estimator) Reset() {
	e.mu.Lock()
	e.lastRTT, e.queue, e.srtt, e.rttvar = 0, 0, 0, 0
	e.owd = windowedMin{window: e.owd.window}
	e.lossSent, e.lossRecv, e.lossCounted, e.haveLast = 0, 0, 0, false
	e.since = [Marks]struct{ sent, recv float64 }{}
	e.last, e.lastSentAt, e.ackSum, e.limitedUntil, e.late, e.retag = Ack{}, 0, e.sum, 0, 0, true
	e.rate = NewRate(e.rate.mss)
	e.mu.Unlock()
}

// LossCounted is how many packets the loss has been measured on since the
// path was made or Reset, with no ageing: whether it has been measured well
// once, where LossSamples is how well it is known now.
func (e *Estimator) LossCounted() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lossCounted
}

// Tally is the loss of packets counted at one end both ways -- how many the
// other end had sent by the newest to arrive, and how many arrived -- over
// about the last lossTau: the figure Estimator.Loss has from reports, for the
// end that makes the reports.
type Tally struct {
	sent, recv         float64
	counted            float64 // packets ever counted, not aged
	at                 time.Time
	lastSent, lastRecv uint64
	have               bool
}

// Add takes the totals as they are now. What was counted before is aged in
// steps of a thousandth of lossTau, not at every packet.
func (t *Tally) Add(sent, recv uint64, now time.Time) {
	if d := now.Sub(t.at); d > lossTau/1000 {
		decay := math.Exp(-d.Seconds() / lossTau.Seconds())
		t.sent *= decay
		t.recv *= decay
		t.at = now
	}
	if t.have && sent >= t.lastSent && recv >= t.lastRecv {
		t.sent += float64(sent - t.lastSent)
		t.recv += float64(recv - t.lastRecv)
		t.counted += float64(sent - t.lastSent)
	}
	t.lastSent, t.lastRecv, t.have = sent, recv, true
}

// Loss is the fraction that did not arrive, and how many packets that rests
// on; ok is false until there are enough to say.
func (t *Tally) Loss() (loss, n float64, ok bool) {
	if t.sent < minLossPackets {
		return 0, t.sent, false
	}
	return math.Min(1, math.Max(0, 1-t.recv/t.sent)), t.sent, true
}

// Counted is how many packets have been counted since the Tally was made or
// Reset, with no ageing.
func (t *Tally) Counted() float64 { return t.counted }

// Reset forgets what was counted.
func (t *Tally) Reset() { *t = Tally{} }

// ResetLoss forgets the loss measured so far.
func (e *Estimator) ResetLoss() {
	e.mu.Lock()
	e.lossSent, e.lossRecv, e.haveLast = 0, 0, false
	e.mu.Unlock()
}

// LossSamples is how many packets stand behind Loss, as the decay counts them.
func (e *Estimator) LossSamples() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lossSent
}

// minLossPackets is how many packets a loss estimate needs behind it.
const minLossPackets = 50

// MinRTT is the path's round trip with no queue of this end's on it, as the
// rate control holds it (0 before any).
func (e *Estimator) MinRTT() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rate.minRTT
}

// LastRTT returns the most recent RTT sample (0 if none yet).
// RTTSamples is how many round trips have been sampled.
func (e *Estimator) RTTSamples() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rttSamples
}

func (e *Estimator) LastRTT() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastRTT
}

// BtlBw returns the rate the path delivers at, in bytes/sec, as the rate
// control has it (0 if unknown).
func (e *Estimator) BtlBw() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rate.bw.get()
}
