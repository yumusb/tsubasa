// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/fec"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// Error correction with a peer that has crypto.CapAlong. Repairs go among the packets, each of
// all that went lately (fec.Sent), and as many as make sure that what the line loses is found
// from them in time. This end knows what it loses (Link.weather): the peer says which packets
// have come, and need not ask for repairs until those that came do not do.

const (
	// Of a thousand packets two may be found later than alongSoon after their time, and of ten
	// thousand one later than alongSure: the other end waits for a packet no longer than that,
	// and passes over it (relay's reorder). Nor more than so many of all that go in the time.
	// And where the line has room, of those lost by themselves one in a hundred when alongFew more
	// have gone.
	alongSoon     = 8 * time.Millisecond
	alongSoonMiss = 0.002
	alongSoonMost = 0.02
	alongSure     = 40 * time.Millisecond
	alongSureMiss = 0.0001
	alongSureMost = 0.001
	alongFew      = 16
	alongFewMiss  = 0.01
	alongEndMost  = 0.01 // of those that nothing follows

	alongBack    = 60 * time.Millisecond // how far back a repair goes
	alongQuiet   = 2 * time.Millisecond  // a run is over when nothing has gone for so long
	alongLater   = 25 * time.Millisecond // after which one more goes, for a line that loses all of a moment
	alongAtOnce  = 16                    // so many repairs at once at most, or one to a packet
	alongReads   = 32                    // for so many repairs at most a packet is read again,
	alongReadAll = 100_000               // and so many packets in a second: it comes from memory each time
	alongAsks    = 12 * time.Millisecond // so long something is missing before it is asked for
	alongLot     = 16                    // so many packets at a time
	alongLong    = 256                   // of so many numbers, which are all to be read for it
	alongKeep    = 400 * time.Millisecond
	alongReports = 20 * time.Millisecond
)

type along struct {
	wants atomic.Bool // the peer has been asked for reports, as something has gone for them to tell of

	// What this end sends, under Link.mu.
	sent                 fec.Sent
	soonAt, sureAt, back uint64 // the first packets that went in the last alongSoon, alongSure and alongBack
	run                  float64
	share, credit        float64   // repairs to a packet, and what is due of one
	reads                float64   // for how many of them each is read again
	sized                time.Time // when that was last worked out,
	sizedFor             float64   // and for how long a run
	last                 time.Time
	gap                  time.Duration // the longest between two packets, of late
	open                 bool          // the end of what went last has not been made sure of
	later                bool          // one more repair goes alongLater behind it
	repairs              []alongRepair
	answered             uint16 // the last lot that was

	// What comes, under Link.decodeMu.
	came    fec.Came
	heard   time.Time
	late    lateness  // of packets that others overtook
	asked   time.Time // last,
	symbols uint64    // when so many had come,
	lots    []frame.NackEntry
	lot     uint16    // the number of the last lot
	round   time.Time // since when what is missing up to number askedTo has been asked for
	askedTo uint64
}

// alongRepair is one that went lately, before packet number n.
type alongRepair struct {
	at time.Time
	n  uint64
}

// Along says whether repairs go among the packets: this end is not to ask for any.
func (l *Link) Along() bool { return l.along != nil }

// encodeAlong has packets go at now, each with room for its header before it, and the repairs that
// are due among them.
func (l *Link) encodeAlong(packets [][]byte, now time.Time) [][]byte {
	out := make([][]byte, 0, len(packets)+1)
	a := l.along
	if !a.wants.Load() && !a.wants.Swap(true) {
		l.WantReports(alongReports)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	a.gap = max(min(now.Sub(a.last), alongLater), a.gap-a.gap/16)
	a.last = now
	for _, p := range packets {
		n := a.sent.Add(p[frame.SourceHdr:], now)
		frame.PutSource(p, uint32(n))
		out = append(out, l.seal(p))
		l.nSourcesSealed.Add(1)
		l.sizeAlong(now)
		for a.credit += a.share; a.credit >= 1; a.credit-- {
			out = append(out, l.repairAlong(n, a.sent.Since(now.Add(-alongBack), &a.back), a.share, a.reads, now)...)
		}
	}
	if l.harqTokens += l.harq.Share * float64(len(packets)); l.harqTokens > harqBurst {
		l.harqTokens = harqBurst
	}
	a.open, a.later = true, false
	l.By(now.Add(a.wait()))
	return out
}

// sizeAlong works out how many repairs go to a packet, each millisecond and as a run grows. One as
// long as the last ones is to be expected, and its repairs go evenly among it.
func (l *Link) sizeAlong(now time.Time) {
	a := l.along
	soon := float64(a.sent.Since(now.Add(-alongSoon), &a.soonAt))
	sure := float64(a.sent.Since(now.Add(-alongSure), &a.sureAt))
	a.run = max(soon, a.run*(1-1/(2*a.run+8)))
	if now.Sub(a.sized) < time.Millisecond && a.run < 1.125*a.sizedFor {
		return
	}
	a.sized, a.sizedFor = now, a.run
	w, sure := l.weather(), max(sure, a.run)
	a.share = max(
		fec.Enough(w.loss, w.clump, a.run, min(alongSoonMiss*a.run, alongSoonMost))/a.run,
		fec.Enough(w.loss, w.clump, sure, min(alongSureMiss*sure, alongSureMost))/sure)
	if a.run > alongFew && !w.full {
		a.share = max(a.share, fec.Enough(w.lone(), 1, alongFew, alongFewMiss)/alongFew)
	}
	a.share = min(a.share, max(1, alongAtOnce/a.run, 2*w.loss/(1-w.loss)))
	a.reads = min(alongReads, alongReadAll*alongSoon.Seconds()/a.run)
}

// wait is how long after a packet others may follow that bring the repairs it wants. If none is
// to be expected in time, it is only as long as shows that the run is over.
func (a *along) wait() time.Duration {
	if a.gap >= alongSoon {
		return alongQuiet
	}
	return min(alongSoon, max(alongQuiet, a.gap*5/4))
}

// repairAlong makes and seals a repair of the k packets up to number last, share of which go to a
// packet, and reads of them read it again.
func (l *Link) repairAlong(last uint64, k int, share, reads float64, now time.Time) [][]byte {
	a := l.along
	how, coded := a.sent.Repair(last, max(k, 1), share, reads)
	if coded == nil {
		return nil
	}
	l.nRepairsMade.Add(1)
	a.repairs = append(a.repairs, alongRepair{now, a.sent.Next()})
	for now.Sub(a.repairs[0].at) > alongSoon+alongQuiet {
		a.repairs = a.repairs[1:]
	}
	l.pmu.RLock()
	p := sizing.Params{Overhead: l.around(), DataHdr: frame.RepairHdr, FragHdr: frame.RepairHdr, MaxWire: l.baseMaxWire, Win: l.p.Win, Policy: sizing.PadUp}
	l.pmu.RUnlock()
	padTo := 0
	if plan, err := p.Plan(len(coded)); err == nil && len(plan) == 1 {
		padTo = plan[0].PadTo // clear of the lengths that the path loses
	}
	return [][]byte{l.seal(frame.BuildRepair(uint16(last), how, coded, padTo))}
}

// flushAlong makes sure of the end of what went last, once nothing more has gone for a while: of
// however many of the last packets, as many repairs go behind them as they want.
func (l *Link) flushAlong(now time.Time, d *due) (out [][]byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.along
	if a.last.IsZero() {
		return nil
	}
	next := a.sent.Next()
	switch {
	case a.open:
		if at := a.last.Add(a.wait()); now.Before(at) {
			d.by(at)
			return nil
		}
		a.open, a.credit = false, 0
		w := l.weather()
		n, i := 0, len(a.repairs)
		for j := 1; j <= max(a.sent.Since(a.last.Add(-alongSoon), &a.soonAt), 1); j += 1 + j/4 {
			for i > 0 && a.repairs[i-1].n > next-uint64(j) {
				i--
			}
			want := fec.Enough(w.loss, w.clump, float64(j), min(alongSoonMiss*float64(j), alongEndMost))
			n = max(n, int(min(want, alongAtOnce))-(len(a.repairs)-i))
		}
		k := a.sent.Since(a.last.Add(-alongBack), &a.back)
		for range n {
			out = append(out, l.repairAlong(next-1, k, a.share+float64(n)/float64(max(k, 1)), a.reads, now)...)
		}
		if a.later = fec.Enough(w.loss, w.clump, 1, alongSoonMiss) > 0; a.later {
			d.by(a.last.Add(alongLater))
		}
	case a.later:
		if at := a.last.Add(alongLater); now.Before(at) {
			d.by(at)
			return nil
		}
		a.later = false
		out = l.repairAlong(next-1, a.sent.Since(a.last.Add(-alongBack), &a.back), a.share, a.reads, now)
	}
	if at := a.last.Add(alongKeep); now.Before(at) {
		d.by(at)
	} else {
		a.sent.Forget(a.last)
	}
	return out
}

// routeAlong takes a packet or a repair, and returns what it brings.
func (l *Link) routeAlong(f frame.Frame, now time.Time) (evs []Event) {
	a := l.along
	l.symbolsIn.Add(1)
	a.heard = now
	a.late.arrived()
	take := func(p []byte, found bool) {
		e := l.routeInner(p)
		l.count(e, found)
		evs = append(evs, e...)
	}
	var more [][]byte
	if f.Type == frame.TypeSource {
		var first bool
		var late time.Duration
		if first, late, more = a.came.Source(f.Num, f.Data, now); first {
			take(f.Data, false)
		}
		a.late.by(late)
	} else {
		more = a.came.Repair(uint16(f.Num), f.How, f.Data, now)
	}
	for _, p := range more {
		take(p, true)
	}
	if since, _ := a.came.Lacks(); !since.IsZero() {
		l.By(a.asks(since))
	}
	return evs
}

// asks is when it is time to ask, with something missing since then: when it can hardly be under
// way still, and not again right after the last time.
func (a *along) asks(since time.Time) time.Time {
	at := since.Add(max(alongAsks, a.late.wait()))
	if again := a.asked.Add(alongAsks); again.After(at) {
		return again
	}
	return at
}

// askAlong asks for repairs of what has been missing for longer than those that go anyway take
// to find it, and gives up what has been for too long.
//
// It asks for the oldest first, in lots, each of which its repairs find by themselves; and for no
// more at a time than has come since it last did, as the line may not hold more. A lot is asked
// for twice, in case one asking is lost, and under its number answered once. What is missing still
// when the answer would have come is asked for anew.
func (l *Link) askAlong(now time.Time, d *due) (out [][]byte) {
	l.decodeMu.Lock()
	defer l.decodeMu.Unlock()
	a := l.along
	a.came.GiveUp(now.Add(-alongKeep))
	since, _ := a.came.Lacks()
	if since.IsZero() {
		a.lots = nil
		if at := a.heard.Add(alongKeep); a.heard.IsZero() {
		} else if now.Before(at) {
			d.by(at)
		} else {
			a.came.Forget()
		}
		return nil
	}
	if at := a.asks(since); now.Before(at) {
		d.by(at)
		return nil
	}
	if now.Sub(a.round) > l.slowestRTT()+2*alongAsks {
		a.round, a.askedTo = now, 0
	}
	symbols := l.symbolsIn.Load()
	ns := a.came.Wanted(a.askedTo, now.Add(-max(alongAsks, a.late.wait())), max(alongLot, int(symbols-a.symbols)))
	a.asked, a.symbols = now, symbols
	d.by(now.Add(alongAsks))
	again := a.lots
	a.lots = nil
	for len(ns) > 0 {
		n := 1
		for n < min(len(ns), alongLot) && ns[n]-ns[0] < alongLong {
			n++
		}
		a.lot++
		a.askedTo = ns[n-1]
		a.lots = append(a.lots, frame.NackEntry{Gen: uint32(a.lot)<<16 | uint32(uint16(a.askedTo)), Have: uint16(a.askedTo - ns[0] + 1), Try: uint8(n)})
		ns = ns[n:]
	}
	if w := l.sealNack(append(again, a.lots...)); w != nil {
		l.nNacks.Add(1)
		out = append(out, w)
	}
	return out
}

// answerAlong makes the repairs that the peer asks for: for each lot, as many as make sure of the
// e.Try packets that it lacks of the e.Have up to the one whose number ends in the bits of e.Gen.
func (l *Link) answerAlong(lots []frame.NackEntry) (out [][]byte) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.along
	loss := l.weather().lone()
	for _, e := range lots {
		lot := uint16(e.Gen >> 16)
		n := float64(e.Try) + fec.Enough(loss, 1, float64(e.Try), 0.05)
		if int16(lot-a.answered) <= 0 || n > l.harqTokens {
			continue
		}
		a.answered = lot
		l.harqTokens -= n
		next := a.sent.Next()
		last := next - 1 - uint64(uint16(next-1)-uint16(e.Gen))
		for range int(n) {
			w := l.repairAlong(last, int(e.Have), n/float64(max(e.Have, 1)), alongReads, now)
			if w == nil {
				break // they are not kept any more
			}
			l.nAnswered.Add(1)
			out = append(out, w...)
		}
	}
	return out
}
