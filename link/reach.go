// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"math"
	mrand "math/rand/v2"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/cc"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// How long a datagram may be to arrive. What the system knows of the way out, it says (Fits). What it does not shows in what
// arrives. Where none came of the longest that a report tells of, and others did, the path is asked: by PROBEs of eight lengths
// from half of that one up to it, with one of half ahead of them and one behind, and by which of them the peer says have come
// (crypto.CapProbed). Until then nothing goes there that is longer than half, and from then on nothing longer than the longest
// that came. It is asked again between that one and the next, until the two are as good as one, and once more for all that is
// longer, since one may have been lost that was not too long; and after a while, for the way may be another.

// reach is what is known of that on one path. It is under Link.pmu.
type reach struct {
	most        int           // how long a datagram may be; 0: as long as any is
	came        int           // how long the longest was that came since it was in question, 0 before any has
	under, over int           // the PROBEs to go are as long as the one, up to the other,
	whole       bool          // which is as long as any is
	next        time.Time     // when they go, unless zero: with the next report of what goes anyway
	tried       []tried       // the last that went,
	asked       uint64        // the number of the last of them,
	waits       bool          // and what came of them is yet to be told
	answered    time.Time     // when it was last known how long one may be,
	rest        time.Duration // and how long that is taken for granted
}

type tried struct {
	n    uint64 // its number
	long int    // on the wire
	came bool
}

const (
	reachTries = 8  // lengths at once
	reachNear  = 8  // as good as one: so many bytes apart
	reachRoom  = 48 // half of a packet that went goes with so many bytes more: the repair of what was too long (stream.halve)
	reachRest  = time.Second
	reachAgain = 30 * time.Second // at first, and twice as long each time
	reachMost  = 10 * time.Minute
	reachLeast = 508            // in a packet of 576: as long as that all come
	reachSure  = 1220           // in one of 1280, which every link of IPv6 takes: for a peer that does not say what has come
	reachRun   = math.MaxUint32 // of these PROBEs. (Of run 0 they have a client look for a window: calib.)
)

// Fits says how long a datagram may be that goes from here, by what the system knows of the way. The
// longest of two nodes' is one that they hand on (BetweenNodes).
func (l *Link) Fits(n int) {
	l.pmu.Lock()
	defer l.pmu.Unlock()
	l.known = n - l.viaRoom
	l.sizeLocked()
}

// Reached is how long a datagram may be, where that was found out since this was last called, by what arrives; 0 where it was
// not.
func (l *Link) Reached() int { return int(l.reachNews.Swap(0)) }

// InheritReach has the paths begin with what old found of theirs. Whether that holds is asked as soon as something goes.
func (l *Link) InheritReach(old *Link) {
	var most [crypto.MaxPaths]int
	old.pmu.RLock()
	for i, p := range old.paths {
		most[i] = p.reach.most
	}
	old.pmu.RUnlock()
	l.pmu.Lock()
	defer l.pmu.Unlock()
	for i, n := range most {
		if longest := l.longestLocked(); n > 0 && n < longest {
			l.paths[i].reach = reach{most: n, came: n, under: n, over: longest, whole: true, next: l.epoch}
			l.asking.Store(true)
		}
	}
	l.sizeLocked()
}

// longestLocked is how long a datagram would be if all arrived that the system knows nothing against.
func (l *Link) longestLocked() int {
	if l.known > 0 {
		return min(l.given, l.known)
	}
	return l.given
}

// reachAnew is for a path that goes by another network.
func (l *Link) reachAnew(path uint8) {
	l.pmu.Lock()
	defer l.pmu.Unlock()
	l.paths[path].reach = reach{asked: l.paths[path].reach.asked}
	l.paths[path].est.Elsewhere()
	l.sizeLocked()
}

// mostLocked is how long a datagram may be to arrive, by the paths that traffic goes by.
func (l *Link) mostLocked() int {
	most := l.longestLocked()
	l.sizedFor = l.ps.active.Load()
	for i, p := range l.paths {
		n := p.reach.most
		if n > 0 && isActive(*l.sizedFor, uint8(i)) {
			most = min(most, n)
		}
		p.est.Longest(max(n-l.obfsOverhead, 0)) // the account is of what is sealed, and the obfuscation comes to that
	}
	return most
}

// sizeLocked has nothing go that is longer.
func (l *Link) sizeLocked() {
	if most := l.mostLocked(); most != l.baseMaxWire {
		_ = l.setLocked(l.p.Win, most)
	}
}

func (l *Link) setLocked(win sizing.Window, most int) error {
	p := l.p
	p.Win, p.MaxWire = win, most
	if l.fecOn {
		p.MaxWire -= l.fecReserve()
	}
	if err := p.Validate(); err != nil {
		return err
	}
	l.p, l.baseMaxWire = p, most
	for _, p := range l.paths {
		if p != nil {
			p.est.Sizes(most)
		}
	}
	return nil
}

// reached takes what a report of a path says of lengths: of the packets up to number n, of which the last 128 came or not.
func (l *Link) reached(path uint8, n uint64, came [2]uint64, s cc.Sample, now time.Time) {
	if s.Suspect == 0 && s.Drops == 0 && !l.asking.Load() {
		return
	}
	l.pmu.Lock()
	defer l.pmu.Unlock()
	if l.ps.active.Load() != l.sizedFor {
		l.sizeLocked()
	}
	p := l.paths[path]
	r, sent := &p.reach, l.baseMaxWire-l.obfsOverhead
	gone := s.Drops > 0 && s.Drops <= sent // for longer than chance explains
	switch asks := l.sess.Has(crypto.CapProbed); {
	case !asks && gone:
		r.most = min(reachSure, s.Drops+l.obfsOverhead-1)
		l.reachNews.Store(int32(r.most))
		l.sizeLocked()
		l.By(now)
	case !asks:
	case r.take(n, came) && !r.waits, r.waits && n >= r.asked:
		l.answerLocked(p, now)
	case r.waits:
	case (gone || s.Suspect > 0 && s.Suspect <= sent && now.Sub(r.answered) >= r.rest) && (r.next.IsZero() || r.next.After(now)):
		r.under, r.over, r.whole = l.baseMaxWire/2+reachRoom, l.baseMaxWire, false
		r.most, r.came, r.next = r.under, 0, now
		l.asking.Store(true)
		l.sizeLocked()
		l.By(now)
	case !r.next.IsZero() && !now.Before(r.next) && n > r.asked+127:
		l.By(now)
	}
}

// take notes which of the PROBEs came, and says whether one did that is longer than what goes: it was overtaken by a report.
func (r *reach) take(n uint64, came [2]uint64) (longer bool) {
	for i := range r.tried {
		if t := &r.tried[i]; !t.came && t.n <= n && n-t.n < 128 && came[(n-t.n)/64]>>((n-t.n)%64)&1 != 0 {
			t.came = true
			longer = longer || r.most > 0 && t.long > r.most
		}
	}
	return longer
}

// answerLocked goes by which of the PROBEs came.
func (l *Link) answerLocked(p *pathState, now time.Time) {
	r, longest := &p.reach, l.longestLocked()
	most, over := 0, 0 // the longest that came, and the shortest of the longer ones, which did not
	for _, t := range r.tried {
		if t.came {
			most = max(most, t.long)
		}
	}
	for _, t := range r.tried {
		if t.long > most && (over == 0 || t.long < over) {
			over = t.long
		}
	}
	p.est.Passed(most - l.obfsOverhead)
	r.waits, r.next = false, now
	switch {
	case most >= longest:
		*r = reach{asked: r.asked, answered: now, rest: min(max(2*r.rest, reachRest), reachMost)}
	case most == 0 && r.came > 0: // an outage took them
		r.came = 0
	case most == 0 && r.under > reachLeast: // or all are too long
		r.under, r.over, r.whole = max(r.under/2, reachLeast), over, false
		r.most = r.under
	case most <= r.under && r.whole: // that is it
		if r.rest < reachAgain {
			l.reachNews.Store(int32(r.most)) // and not each time that it still is
			l.By(now)
		}
		r.rest = min(max(2*r.rest, reachAgain), reachMost)
		r.answered, r.next = now, now.Add(r.rest)
	default:
		r.came = max(most, reachLeast)
		r.most, r.under, r.over, r.whole = r.came, r.came, over, false
		if over == 0 || over-r.came <= reachNear {
			r.over, r.whole = longest, true
		}
	}
	if r.next == now {
		l.By(now)
	}
	l.sizeLocked()
}

// lengths returns the PROBEs that are due.
func (l *Link) lengths(now time.Time) (out [][]byte) {
	if !l.asking.Load() {
		return nil
	}
	asking := false
	for i, p := range l.paths {
		r := &p.reach
		l.pmu.Lock()
		active := isActive(*l.ps.active.Load(), uint8(i))
		if !active && r.came == 0 && r.most > 0 { // it was in question, and nothing goes there any more
			*r = reach{asked: r.asked}
			l.sizeLocked()
		}
		asking = asking || r.most > 0 || r.waits || !r.next.IsZero()
		due := !r.next.IsZero() && !now.Before(r.next) && active
		under, over, around := r.under, r.over, l.around()
		if due {
			r.next = time.Time{}
		}
		l.pmu.Unlock()
		if !due {
			continue
		}
		longs := []int{under}
		for k := range reachTries {
			longs = append(longs, under+(over-under)*(k+1)/reachTries)
		}
		mrand.Shuffle(reachTries, func(i, k int) { longs[i+1], longs[k+1] = longs[k+1], longs[i+1] })
		longs = append(longs, under)
		went := make([]tried, len(longs))
		for k, long := range longs {
			var want byte
			if k == len(longs)-1 {
				want = frame.FlagWant // the report, at once
			}
			w, ctr := l.sealAs(nil, uint8(i), frame.BuildProbe(reachRun, uint16(long), long-around), want, false, true, now)
			out, went[k] = append(out, w), tried{n: crypto.ParseCounter(ctr).Number, long: long}
		}
		l.pmu.Lock()
		r.tried, r.asked, r.waits = went, went[len(went)-1].n, true
		l.pmu.Unlock()
	}
	l.asking.Store(asking)
	return out
}
