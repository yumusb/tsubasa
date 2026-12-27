// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"math"
	"slices"
	"sync"
	"time"
)

// weather is what a line loses of itself: the share, and how many times as much that varies as
// if each packet had its own luck. full says that what is sent more only waits, or is lost.
type weather struct {
	loss, clump float64
	full        bool
}

// lone is what it loses here and there: next to nothing, of one that loses all of a moment now and
// then.
func (w weather) lone() float64 { return w.loss / w.clump }

// tally is what became of packets: how many there were, how many are lost, and the squares of
// how far off its share what each report told of was. The older, the less.
type tally struct{ n, lost, off float64 }

const (
	fatesKeep  = 2 * time.Second // in so long a tally fades by e
	fatesClean = 1e5             // the most that is counted since the last loss
	fatesRing  = 1 << 15         // how many packets are remembered until they are told of
)

func (t *tally) fade(keep float64) { t.n, t.lost, t.off = t.n*keep, t.lost*keep, t.off*keep }

func (t *tally) add(n, lost float64) {
	if n == 0 {
		return
	}
	t.n, t.lost = t.n+n, t.lost+lost
	d := lost - t.lost/t.n*n
	t.off += d * d
}

func (t *tally) weather() weather {
	if t.lost < 0.01 {
		return weather{clump: 1}
	}
	p := t.lost / t.n
	return weather{loss: p, clump: max(1, t.off/(t.n*p*(1-p)))}
}

// fates is what becomes of the packets that go on a path, by the peer's reports of which have
// come (frame.Ack.Came).
//
// Behind a full line, or a limiter, what goes too fast is lost, and more so the more repairs of
// it there are: that is no loss to repair. But a packet that goes after a pause finds room there
// again, however short the pause was; what the line loses of itself, it loses all the same. So
// those that go after one have a tally of their own.
type fates struct {
	mu     sync.Mutex
	last   time.Time
	gap    float64  // seconds between two packets, of late
	sent   uint64   // the number of the newest
	rested []uint64 // a bit each: whether it went after a pause, one longer than that
	judged uint64   // up to which number it is known what became of them
	at     time.Time

	all, after tally
	clean      float64          // packets since the last loss
	queues     [4]time.Duration // on the way out, by the last reports
	reports    int
}

const fatesQueue = 3 * time.Millisecond // so long a queue in each of them is one that stands

// went notes that packet number n goes at now.
func (f *fates) went(n uint64, now time.Time) {
	f.mu.Lock()
	if f.rested == nil {
		f.rested = make([]uint64, fatesRing/64)
	}
	gap := now.Sub(f.last).Seconds()
	w, bit := &f.rested[n/64%uint64(len(f.rested))], uint64(1)<<(n%64)
	if gap > f.gap {
		*w |= bit
	} else {
		*w &^= bit
	}
	f.gap += (min(gap, 0.02) - f.gap) / 32
	f.last, f.sent = now, max(f.sent, n)
	f.mu.Unlock()
}

// told takes a report: of the 128 packets up to number n, those have come, and the last waited so
// long on its way.
func (f *fates) told(n uint64, came [2]uint64, queue time.Duration, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queues[f.reports%len(f.queues)] = queue
	f.reports++
	if came == [2]uint64{} || n <= f.judged || n > f.sent {
		return
	}
	// The newest may only have been overtaken: those of the last few milliseconds wait for the
	// next report.
	to := n - min(uint64(0.003/max(f.gap, 1e-6)), (n-f.judged)/2, 64)
	from := max(f.judged+1, n-min(n, 127))
	if f.sent-from >= fatesRing {
		from = f.sent - fatesRing + 1
	}
	var all, lost, holes, after, gone float64
	was := true
	for i := from; i <= to; i++ {
		is := came[(n-i)/64]>>((n-i)%64)&1 != 0
		rested := f.rested[i/64%uint64(len(f.rested))]>>(i%64)&1 != 0
		all++
		if rested {
			after++
		}
		if !is {
			lost++
			if was {
				holes++
			}
			if rested {
				gone++
			}
		}
		was = is
	}
	if all == 0 {
		return
	}
	f.judged = to
	keep := 1.0
	if !f.at.IsZero() {
		keep = math.Exp(-float64(now.Sub(f.at)) / float64(fatesKeep))
	}
	f.at = now
	f.all.fade(keep)
	f.after.fade(keep)
	// Much is lost here and there of a line that has not lost so: the weather has turned, and
	// what was before says nothing any more. (A line that lost all of a moment has one hole.)
	usual := max(f.all.lost, 1) / max(f.all.n, 1) * all
	if holes > usual+4*math.Sqrt(usual)+1 {
		f.all, f.after = tally{}, tally{}
	}
	f.all.add(all, lost)
	f.after.add(after, gone)
	if f.clean = min(f.clean+all, fatesClean); lost > 0 {
		f.clean = 0
	}
}

// weather is what the path loses of itself, and the count that rests on: of the packets after a
// pause, if clearly less is lost of them than of all.
func (f *fates) weather() (weather, float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	all, after := f.all.weather(), f.after.weather()
	all.full = slices.Min(f.queues[:]) > fatesQueue
	if all.loss == 0 {
		return all, max(f.all.n, f.clean)
	}
	if f.after.n > 0 && after.loss+2*math.Sqrt(all.loss*(1-all.loss)*after.clump/f.after.n) < all.loss {
		after.full = true
		return after, f.all.n
	}
	return all, f.all.n
}

// inherit has f go on from what old knew, that of the session whose place this one takes.
func (f *fates) inherit(old *fates) {
	old.mu.Lock()
	all, after, clean := old.all, old.after, old.clean
	old.mu.Unlock()
	f.mu.Lock()
	f.all, f.after, f.clean = all, after, clean
	f.mu.Unlock()
}

// weather is what this end's repairs have to make good: what the paths it sends on lose of
// themselves, at the worst that so few packets as were counted leave likely.
func (l *Link) weather() weather {
	var w weather
	var n float64
	for _, p := range l.activeStates() {
		if x, m := p.fates.weather(); m > 0 {
			n += m
			w.loss += (x.loss - w.loss) * m / n
			w.clump, w.full = max(w.clump, x.clump), w.full || x.full
		}
	}
	// The upper end of Wilson's interval, one-sided, at 95 %; but one packet in ten where next to
	// nothing has been counted, and never more than six.
	const z = 1.645
	n = max(n, 0.001)
	p := w.loss
	p = (p + z*z/(2*n) + z*math.Sqrt(p*(1-p)/n+z*z/(4*n*n))) / (1 + z*z/n)
	return weather{min(p, max(0.1, 1.5*w.loss), 0.6), max(w.clump, 1), w.full}
}

// LineLoss is the share that the line loses of what this end sends, by the repairs that it takes
// (Along).
func (l *Link) LineLoss() float64 { return l.weather().loss }

// come notes that the newest number has moved on by so many, and is there.
func (p *pathState) come(by uint64) {
	switch {
	case by < 64:
		p.came = [2]uint64{p.came[0] << by, p.came[1]<<by | p.came[0]>>(64-by)}
	case by < 128:
		p.came = [2]uint64{0, p.came[0] << (by - 64)}
	default:
		p.came = [2]uint64{}
	}
	p.came[0] |= 1
}

// lossIn is how much is lost of what the peer sends on the active paths.
func (l *Link) lossIn() float64 {
	l.rmu.Lock()
	defer l.rmu.Unlock()
	var lost, n float64
	for _, p := range l.activeStates() {
		if loss, of, ok := p.in.Loss(); ok {
			lost, n = lost+loss*of, n+of
		}
	}
	return lost / max(n, 1)
}
