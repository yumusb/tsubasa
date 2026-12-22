// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"sort"
	"time"
)

// A report is the state of the receiver's account, whole each time it is
// sent: how far the numbers that reached it go, up to where nothing more is
// waited for, and what it holds of each stripe it does not know to be
// whole. It is not a list of what arrived since the last one. A report that
// is lost took nothing with it that the next does not say, and none is
// numbered, kept or acknowledged.
//
// It says which packets the far end has, and nothing of the path: when they
// arrived, how fast, how many of all that were sent. That is the tunnel's
// to say, in its own report of the path, which goes with this one
// (Config.Reporting) and counts every datagram, not only this layer's.
//
// What "nothing more is waited for" means is the receiver's to say: it sees
// the order packets come in, and the sender only what it is told. Packets
// spread over paths of different delay arrive out of order by the difference
// of the delays, which is a length of time whatever the rate. The receiver
// measures how late its packets out of order have been, and settles a
// number -- takes one not here as lost -- when the numbers above it have
// been coming for that long.

const (
	// arrivalSpan is how many arrivals back the receiver remembers when
	// each came, and how many numbers it keeps open at once.
	arrivalSpan = 4096
	// lateSpan is how many arrivals the lateness of a packet out of order
	// is remembered for: the latest of the last one to two such spans.
	lateSpan = 512
	// maxStripesNamed is how many stripes one report speaks of, the oldest.
	maxStripesNamed = 32
)

// tally is what a report says.
type tally struct {
	largest uint64 // the largest number that has arrived
	settled uint64 // below this number nothing more is waited for
	next    uint64 // every number below this one, from the watermark up, is there: arrived or rebuilt
	// The stripes it has something of and does not know to be whole, from
	// the one next is in, oldest first; with more, there are others after
	// the last named, of which nothing is said.
	stripes []heldStripe
	more    bool
}

// heldStripe is what a report says of one stripe: whole, or how many of its
// packets are held and how many repairs.
type heldStripe struct {
	first            uint64
	whole            bool
	packets, repairs int
}

// appendTally writes a report.
//
//	TALLY  = 0x0D | largest uv | delay uv | largest+1-settled uv | largest+1-next uv |
//	         missing uv | bytes uv | ahead uv | 2n+more uv | n stripes
//	stripe = gap uv | 0                        whole
//	       | gap uv | packets+1 uv | repairs uv
//
// gap is largest less the stripe's first packet for the first stripe, and
// for the others the first packet less that of the stripe before.
func appendTally(b []byte, t *tally) []byte {
	b = putUv(putUv(putUv(append(b, fTally), t.largest), t.largest+1-t.settled), t.largest+1-t.next)
	n := uint64(len(t.stripes)) << 1
	if t.more {
		n |= 1
	}
	b = putUv(b, n)
	prev := t.largest
	for i, s := range t.stripes {
		if i == 0 {
			b = putUv(b, prev-s.first)
		} else {
			b = putUv(b, s.first-prev)
		}
		prev = s.first
		if s.whole {
			b = append(b, 0)
		} else {
			b = putUv(putUv(b, uint64(s.packets)+1), uint64(s.repairs))
		}
	}
	return b
}

// readTally reads what appendTally wrote, or nil.
func readTally(r *reader) *tally {
	return readTallyInto(r, nil)
}

func readTallyInto(r *reader, dst *tally) *tally {
	var t *tally
	if dst != nil {
		stripes := dst.stripes[:0]
		*dst = tally{stripes: stripes}
		t = dst
	} else {
		t = &tally{}
	}
	t.largest = r.uv()
	settled, next := r.uv(), r.uv()
	n := r.uv()
	if r.err != nil || settled > t.largest+1 || next > t.largest+1 || n>>1 > maxStripesNamed {
		return nil
	}
	t.settled, t.next, t.more = t.largest+1-settled, t.largest+1-next, n&1 != 0
	prev := t.largest
	for i := uint64(0); i < n>>1; i++ {
		gap := r.uv()
		s := heldStripe{}
		switch {
		case i == 0 && gap <= prev:
			s.first = prev - gap
		case i > 0 && gap > 0 && gap <= t.largest-prev:
			s.first = prev + gap
		default:
			return nil
		}
		prev = s.first
		if st := r.uv(); st == 0 {
			s.whole = true
		} else {
			rep := r.uv()
			if st-1 > stripeMax || rep > 4*stripeMax {
				return nil
			}
			s.packets, s.repairs = int(st-1), int(rep)
		}
		if r.err != nil || s.first == 0 {
			return nil
		}
		t.stripes = append(t.stripes, s)
	}
	return t
}

// ---- the receiver's account ----

// arrivals is the receiver's account of the numbered packets.
type arrivals struct {
	top     uint64    // the largest number that has arrived
	topAt   time.Time // and when
	settled uint64    // below this nothing more is waited for
	next    uint64    // every number below this, from the watermark up, is here (Conn.recvNext)
	here    []bool    // from settled up: whether each number has arrived
	open    int       // how many of those have not

	// The numbers the settled mark has passed, and those of them that had
	// not arrived: what the way here loses, as this end counts it.
	passed, gone uint64

	// Each number that was the largest when it arrived, and when: the last
	// arrivalSpan or so. The settled mark has gone past the first `past`.
	tops []topMark
	past int

	late, lateWas time.Duration // the longest a packet out of order was late, this span of arrivals and the last
	lateIn        int           // arrivals this span
}

type topMark struct {
	n  uint64
	at time.Time
}

// lateness is how long a number is waited for after one above it arrived.
func (a *arrivals) lateness() time.Duration { return max(a.late, a.lateWas) }

// add counts a packet that arrived. fresh says that it is not known to have
// been here before, which below the settled mark only the caller can tell.
func (a *arrivals) add(pn uint64, now time.Time, fresh bool) {
	if a.settled == 0 {
		a.settled = 1 // packets are numbered from 1
	}
	if pn >= a.settled {
		if pn-a.settled >= 4*arrivalSpan {
			a.settleTo(pn - arrivalSpan) // too far ahead of what is open to keep it all open
		}
		i := pn - a.settled
		for uint64(len(a.here)) <= i {
			a.here = append(a.here, false)
			a.open++
		}
		if a.here[i] {
			return
		}
		a.here[i] = true
		a.open--
	} else if !fresh {
		return
	}
	if a.lateIn++; a.lateIn >= lateSpan {
		a.lateWas, a.late, a.lateIn = a.late, 0, 0
	}
	if pn > a.top || a.topAt.IsZero() {
		a.top, a.topAt = pn, now
		a.tops = append(a.tops, topMark{pn, now})
		if len(a.tops) >= 2*arrivalSpan {
			drop := len(a.tops) - arrivalSpan
			if a.past < drop {
				a.settleTo(a.tops[drop-1].n + 1)
			}
			a.past -= drop
			a.tops = append(a.tops[:0], a.tops[drop:]...)
		}
		return
	}
	// Out of order: late by as long as it is since a number above it came.
	i := sort.Search(len(a.tops), func(i int) bool { return a.tops[i].n > pn })
	if i < len(a.tops) {
		if d := now.Sub(a.tops[i].at); d > a.late {
			a.late = d
		}
	}
}

// settle moves the settled mark to where it is at now, and says whether it
// passed a number that has not arrived.
func (a *arrivals) settle(now time.Time) bool {
	before := now.Add(-a.lateness())
	i := a.past
	for i < len(a.tops) && !a.tops[i].at.After(before) {
		i++
	}
	if i == a.past {
		return false
	}
	return a.settleTo(a.tops[i-1].n + 1)
}

// settleTo moves the settled mark up to w.
func (a *arrivals) settleTo(w uint64) (lost bool) {
	if a.settled == 0 {
		a.settled = 1
	}
	if w <= a.settled {
		return false
	}
	n := w - a.settled
	a.passed += n
	for _, here := range a.here[:min(n, uint64(len(a.here)))] {
		if !here {
			a.open--
			a.gone++
			lost = true
		}
	}
	if n > uint64(len(a.here)) {
		lost = true
		a.gone += n - uint64(len(a.here))
		a.here = a.here[:0]
	} else {
		a.here = a.here[n:]
	}
	a.settled = w
	for a.past < len(a.tops) && a.tops[a.past].n < w {
		a.past++
	}
	return lost
}

// settleDue is when the settled mark next passes a number that has not
// arrived, if it stands before one: the sender waits to hear of it.
func (a *arrivals) settleDue() time.Time {
	if a.open == 0 || a.past >= len(a.tops) {
		return time.Time{}
	}
	return a.tops[a.past].at.Add(a.lateness())
}

// recvNext is the lowest number, from the watermark up, that is not here.
func (c *Conn) recvNext() uint64 {
	a := &c.arr
	if a.next < c.store.base {
		a.next = c.store.base
	}
	if a.next == 0 {
		a.next = 1
	}
	for a.next <= a.top && c.store.got(a.next) {
		a.next++
	}
	return a.next
}

// appendReport writes the report as it stands at now.
func (c *Conn) appendReport(b []byte, now time.Time) []byte {
	a := &c.arr
	a.settle(now)
	// The watermark may be ahead of all that has arrived: a packet that
	// brought it and could not be kept. The report says no more than next's
	// place among what did arrive.
	next := c.recvNext()
	t := tally{largest: a.top, settled: a.settled, next: min(next, a.top+1)}
	c.setsBelow(next)
	n := min(len(c.sets), maxStripesNamed)
	t.more = n < len(c.sets)
	var named [maxStripesNamed]heldStripe
	for i, set := range c.sets[:n] {
		named[i] = heldStripe{set.first, set.whole, set.got, len(set.repairs)}
	}
	t.stripes = named[:n]
	return appendTally(b, &t)
}

// ---- the sender's reading of it ----

// farState is the far end's account as its last report said it. The next
// is not to say less: reports have no numbers, and an older one may come
// after a newer.
type farState struct {
	largest, settled, next uint64
}

// sent is the packet numbered pn, if the far end's settled mark has not
// passed it.
func (c *Conn) sent(pn uint64) *sentPacket {
	if len(c.unacked) == 0 || pn < c.unacked[0].pn || pn-c.unacked[0].pn >= uint64(len(c.unacked)) {
		return nil
	}
	return c.unacked[pn-c.unacked[0].pn]
}

// onTally takes a report: everything the sender knows of which of its
// packets the far end has.
func (c *Conn) onTally(t *tally, now time.Time) {
	if t.largest > c.pn {
		c.gone()
		return
	}
	was := c.far
	if t.settled < was.settled || t.next < was.next || t.largest < was.largest {
		return // older than one heard already
	}
	c.far = farState{t.largest, t.settled, t.next}
	if p := c.sent(t.largest); p != nil && t.largest > was.largest {
		c.markHeard(p.mark)
	}
	c.settle(t)
	c.stripesHeld(t, now)
}

// settle takes off the list the packets the far end waits for no longer:
// each has arrived or is lost, and its stripe says which.
func (c *Conn) settle(t *tally) {
	n, sent := 0, 0
	for n < len(c.unacked) && c.unacked[n].pn < t.settled {
		sent += c.unacked[n].size
		n++
	}
	if n == 0 {
		return
	}
	for i, p := range c.unacked[:n] {
		c.unacked[i] = nil
		p.release()
	}
	c.unacked = c.unacked[n:]
	c.listed -= sent
	c.settled += uint64(sent)
	c.compact()
}

// stripesHeld takes from a report what the far end holds of each stripe.
// A stripe that is closed, with every packet below the report's next, is
// whole: all of it arrived. One the report names is whole or holds what it
// says. One it does not name, that began before the settled mark and is not
// after the last named of a report cut short, has nothing there: had any
// packet or repair of it arrived, the report would name it. Of the rest the
// report says nothing, and what was known of them stands.
func (c *Conn) stripesHeld(t *tally, now time.Time) {
	named := t.stripes
	var last uint64
	if len(named) > 0 {
		last = named[len(named)-1].first
	}
	for _, s := range c.stripes {
		if s.first >= max(t.settled, t.next) && s.first > last {
			break
		}
		if s.done {
			continue
		}
		for len(named) > 0 && named[0].first < s.first {
			named = named[1:]
		}
		// What its packets below next carried has arrived.
		for s.heard < len(s.members) && s.members[s.heard].pn < t.next {
			c.memberIn(s.members[s.heard])
			s.heard++
		}
		switch {
		case s.closed && s.first+s.span < t.next:
			c.stripeWhole(s)
		case len(named) > 0 && named[0].first == s.first:
			if named[0].whole {
				if s.closed {
					c.stripeWhole(s)
				}
			} else {
				c.stripeCount(s, named[0].packets, named[0].repairs, t.settled)
			}
		case s.first < t.settled && (!t.more || s.first < last):
			below := sort.Search(len(s.members), func(i int) bool { return s.members[i].pn >= t.next })
			c.stripeCount(s, below, 0, t.settled)
		}
	}
	// A report cut short that speaks of stripes this end is done with was
	// made by a far end that has not heard how far the watermark has come.
	// It spends its room on them, and with nothing being sent it would go on
	// doing so, short of the stripes this end waits to hear of. A ping takes
	// the watermark there.
	if t.more && len(t.stripes) > 0 {
		c.stripesReview(now)
		if t.stripes[0].first < c.watermark(c.pn+1) {
			c.pingDue = true
		}
	}
}

// stripeCount sets what the far end holds of a stripe, by a report whose
// settled mark is settled: the packets and repairs of it numbered from there
// up are on their way still, for all the sender knows.
func (c *Conn) stripeCount(s *stripe, packets, repairs int, settled uint64) {
	s.got, s.repGot = min(packets, s.k), repairs
	if s.got == s.k {
		for _, p := range s.members {
			c.memberIn(p)
		}
	}
	s.fly = len(s.members) - sort.Search(len(s.members), func(i int) bool { return s.members[i].pn >= settled })
	s.repFly = len(s.reps) - sort.Search(len(s.reps), func(i int) bool { return s.reps[i].pn >= settled })
	c.touch(s)
}

// stripeWhole takes a stripe to be whole at the far end: every packet of
// it arrived or was rebuilt.
func (c *Conn) stripeWhole(s *stripe) {
	for _, p := range s.members {
		c.memberIn(p)
	}
	s.got, s.fly = s.k, 0
	c.touch(s)
}

// memberIn notes that a packet is at the far end, and with it what it
// carried: this is all that says so of a stream's bytes.
func (c *Conn) memberIn(p *sentPacket) {
	if !p.in {
		p.in = true
		c.onFramesAcked(p)
	}
}
