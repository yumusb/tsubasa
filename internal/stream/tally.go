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
	// A report speaks of the oldest stripes, stripesNamed of them. What those
	// after them lack the sender does not hear, nor make up for, until they
	// are among the oldest; so a peer that reads it is told of as many as fit
	// a packet, stripesAll at most, every eighth of a round trip. (In every
	// report they would take a tenth of a fast path's rate on the way back.)
	stripesNamed = 32
	stripesAll   = 400
	// Bytes a stripe takes in a report, whole and not, and what else a
	// packet with a report alone holds: the few gaps of three bytes too.
	wholeRoom, shortRoom, tallyRoom = 3, 6, 84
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
	if r.err != nil || settled > t.largest+1 || next > t.largest+1 || n>>1 > stripesAll {
		return nil
	}
	t.settled, t.next, t.more = t.largest+1-settled, t.largest+1-next, n&1 != 0
	// Each stripe takes at least two bytes: a gap and a count.
	if count := int(n >> 1); count != 0 && count <= len(r.b)/2 {
		t.stripes = make([]heldStripe, 0, count)
	}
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

// order is the order numbers have come in: all of them, or those that came by one
// path, on which each is behind the one sent before it.
type order struct {
	top   uint64    // the largest number that has come
	topAt time.Time // and when
	below uint64    // nothing below this is waited for any more
	gap   uint64    // a number is known missing below this one, which came (0: none is, that has not been told of)

	// Each number that was the largest when it came, and when: the last
	// arrivalSpan or so. below has gone past the first `past`.
	tops []topMark
	past int

	late, lateWas time.Duration // the longest one out of order was late, this span of arrivals and the last
	lateIn        int           // arrivals this span
}

// lateness is how long a number is waited for after one above it came.
func (o *order) lateness() time.Duration { return max(o.late, o.lateWas) }

// came notes a number that came at now.
func (o *order) came(pn uint64, now time.Time) {
	if o.lateIn++; o.lateIn >= lateSpan {
		o.lateWas, o.late, o.lateIn = o.late, 0, 0
	}
	if pn > o.top || o.topAt.IsZero() {
		o.top, o.topAt = pn, now
		o.tops = append(o.tops, topMark{pn, now})
		if len(o.tops) >= 2*arrivalSpan {
			drop := len(o.tops) - arrivalSpan
			o.pastTo(o.tops[drop-1].n + 1)
			o.past -= drop
			o.tops = append(o.tops[:0], o.tops[drop:]...)
		}
		return
	}
	// Out of order: late by as long as it is since a number above it came.
	i := sort.Search(len(o.tops), func(i int) bool { return o.tops[i].n > pn })
	if i < len(o.tops) {
		if d := now.Sub(o.tops[i].at); d > o.late {
			o.late = d
		}
	}
}

// pass moves below to where it is at now, wait after what is above it came.
func (o *order) pass(now time.Time, wait time.Duration) {
	before := now.Add(-wait)
	i := o.past
	for i < len(o.tops) && !o.tops[i].at.After(before) {
		i++
	}
	if i > o.past {
		o.pastTo(o.tops[i-1].n + 1)
	}
}

func (o *order) pastTo(w uint64) {
	o.below = max(o.below, w)
	for o.past < len(o.tops) && o.tops[o.past].n < o.below {
		o.past++
	}
}

// rest forgets when those came that nothing is waited for behind.
func (o *order) rest() {
	if o.past == len(o.tops) {
		o.tops, o.past = nil, 0
	}
}

// passDue is when below next moves, zero for never.
func (o *order) passDue(wait time.Duration) time.Time {
	if o.past >= len(o.tops) {
		return time.Time{}
	}
	return o.tops[o.past].at.Add(wait)
}

// arrivals is the receiver's account of the numbered packets.
type arrivals struct {
	order
	by      []*order      // and of those that came by each path
	wait    time.Duration // how long a number is waited for after one above it came by any (settle)
	settled uint64        // below this nothing more is waited for
	next    uint64        // every number below this, from the watermark up, is here (Conn.recvNext)
	here    []bool        // from settled up: whether each number has arrived
	open    int           // how many of those have not

	// The numbers the settled mark has passed, and those of them that had
	// not arrived: what the way here loses, as this end counts it.
	passed, gone uint64
	after, again float64 // the numbers that came after one lost, and those of them lost too: over the last againSpan or so
	wasGone      bool    // the last number the mark passed was lost
}

type topMark struct {
	n  uint64
	at time.Time
}

const (
	againSpan = 128  // numbers after a lost one the share of them lost is taken over
	againUnit = 1000 // it is told in thousandths
)

// lostAgain is how likely the way here is to lose the next packet too, once
// it has lost one. A path that loses each packet by itself loses the next as
// often as any; one that loses in spells, for some tens of milliseconds a
// third of what is sent and then nothing, far more often. It is counted as
// the way's own loss until eight have been seen.
func (a *arrivals) lostAgain() float64 {
	if a.passed == 0 || a.gone == 0 {
		return 0
	}
	p := float64(a.gone) / float64(a.passed)
	return max((a.again+8*p)/(a.after+8), p)
}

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
	a.came(pn, now)
	a.settleTo(a.below)
}

// addBy counts it among those that came by path. gap: one sent by it before this
// one has not come.
func (a *arrivals) addBy(path uint8, pn uint64, now time.Time, gap bool) {
	for int(path) >= len(a.by) {
		a.by = append(a.by, nil)
	}
	o := a.by[path]
	if o == nil {
		o = &order{}
		a.by[path] = o
	}
	o.came(pn, now)
	if gap && pn >= o.below {
		o.gap = pn
	}
}

// settle moves the settled mark, and each path's, to where it is at now, and says
// whether one passed a number that has not arrived. Of paths that have both brought
// something in the last round trip, trip, one may yet bring what the other has gone
// past: until it has as well, a number is waited for that long. (By how late the first
// of those had been, none, a page that went by two paths was sent a third over again.)
func (a *arrivals) settle(now time.Time, trip time.Duration) (lost bool) {
	in, all := 0, ^uint64(0)
	for _, o := range a.by {
		if o == nil {
			continue
		}
		if o.pass(now, o.lateness()); o.gap > 0 && o.below > o.gap {
			o.gap, lost = 0, true
		}
		if now.Sub(o.topAt) < trip {
			in, all = in+1, min(all, o.below)
		}
	}
	if a.wait = a.lateness(); in > 1 {
		a.wait = max(a.wait, trip)
		a.pastTo(all)
	}
	a.pass(now, a.wait)
	return a.settleTo(a.below) || lost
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
		if a.wasGone {
			if a.after++; !here {
				a.again++
			}
			if a.after >= againSpan {
				a.after, a.again = a.after/2, a.again/2
			}
		}
		a.wasGone = !here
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
	a.pastTo(w)
	return lost
}

// settleDue is when a mark next passes a number that has not arrived, if one
// stands before one: the sender waits to hear of it.
func (a *arrivals) settleDue() (at time.Time) {
	if a.open > 0 {
		at = a.passDue(a.wait)
	}
	for _, o := range a.by {
		if o != nil && o.gap > 0 {
			if t := o.passDue(o.lateness()); at.IsZero() || !t.IsZero() && t.Before(at) {
				at = t
			}
		}
	}
	return at
}

// appendWays writes how far each path has got beyond what is settled for all of
// them: below that number nothing more is waited for of what went by the path.
//
//	WAYS = 0x13 | n uv | n × (path u8 | largest+1-below uv)
func (a *arrivals) appendWays(b []byte) []byte {
	n := 0
	for _, o := range a.by {
		if o != nil && o.below > a.settled {
			n++
		}
	}
	if n == 0 {
		return b
	}
	b = putUv(append(b, fWays), uint64(n))
	for path, o := range a.by {
		if o != nil && o.below > a.settled {
			b = putUv(append(b, byte(path)), a.top+1-o.below)
		}
	}
	return b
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
	a.settle(now, c.rtt())
	// The watermark may be ahead of all that has arrived: a packet that
	// brought it and could not be kept. The report says no more than next's
	// place among what did arrive.
	next := c.recvNext()
	t := tally{largest: a.top, settled: a.settled, next: min(next, a.top+1)}
	c.setsBelow(next)
	n := min(len(c.sets), stripesNamed)
	c.tellAll = n < len(c.sets) && now.Sub(c.toldAll) >= c.rtt()/8 && c.reads310()
	room := 0
	if c.tellAll {
		room = c.cfg.MaxPacket() - tallyRoom
	}
	c.named = c.named[:0]
	for i, set := range c.sets {
		if room -= shortRoom; set.whole {
			room += shortRoom - wholeRoom
		}
		if i >= n && (room < 0 || i >= stripesAll) {
			break
		}
		c.named = append(c.named, heldStripe{set.first, set.whole, set.got, len(set.repairs)})
	}
	t.more = len(c.named) < len(c.sets)
	t.stripes = c.named
	b = appendTally(b, &t)
	if c.reads310() {
		b = putUv(append(b, fAgain), uint64(a.lostAgain()*againUnit+0.5))
	}
	if c.reads312() {
		b = a.appendWays(b)
	}
	return b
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
// packets the far end has. ways is the WAYS that came with it, if one did.
func (c *Conn) onTally(t *tally, ways []byte, now time.Time) {
	if t.largest > c.pn {
		c.gone()
		return
	}
	was := c.far
	if t.settled < was.settled || t.next < was.next || t.largest < was.largest {
		return // older than one heard already
	}
	c.far, c.thawed = farState{t.largest, t.settled, t.next}, false
	c.readWays(ways, t.largest)
	if p := c.sent(t.largest); p != nil && t.largest > was.largest {
		c.markHeard(p.mark)
	}
	c.settle(t)
	c.stripesHeld(t, now)
	c.briefStale = true
}

// readWays takes how far each path has got at the far end.
func (c *Conn) readWays(ways []byte, largest uint64) {
	r := reader{b: ways}
	for n := r.uv(); n > 0 && r.err == nil; n-- {
		path, short := r.byte(), r.uv()
		if r.err != nil || short > largest+1 {
			return
		}
		for int(path) >= len(c.ways) {
			c.ways = append(c.ways, 0)
		}
		c.ways[path] = max(c.ways[path], largest+1-short)
	}
}

// passed is the number below which the far end waits for nothing more of what went
// by a path.
func (c *Conn) passed(l *lane) uint64 {
	if int(l.id) < len(c.ways) {
		return max(c.far.settled, c.ways[l.id])
	}
	return c.far.settled
}

// flying is how many of the packets ps, in the order they went, are still on their
// way for all this end knows. (Most have gone by one path.)
func (c *Conn) flying(ps []*sentPacket) (n int) {
	for i := len(ps) - 1; i >= 0 && ps[i].pn >= c.far.settled; i-- {
		if ps[i].pn >= c.passed(ps[i].on) {
			n++
		}
	}
	return n
}

// settle takes off the list the packets the far end waits for no longer:
// each has arrived or is lost, and its stripe says which.
func (c *Conn) settle(t *tally) {
	n, sent := 0, 0
	for n < len(c.unacked) && c.unacked[n].pn < max(c.passed(c.unacked[n].on), t.next) { // below next all has arrived
		sent += c.unacked[n].size
		n++
	}
	if n == 0 {
		return
	}
	clear(c.unacked[:n])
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
	past := max(t.settled, t.next)
	for _, w := range c.ways {
		past = max(past, w)
	}
	for _, s := range c.stripes {
		if s.first >= past && s.first > last {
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
				c.stripeCount(s, named[0].packets, named[0].repairs)
			}
		case s.first < c.passed(s.on) && (!t.more || s.first < last):
			below := sort.Search(len(s.members), func(i int) bool { return s.members[i].pn >= t.next })
			c.stripeCount(s, below, 0)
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

// stripeCount sets what the far end holds of a stripe, by its last report: the
// packets and repairs of it that it still waits for are on their way, for all
// the sender knows.
func (c *Conn) stripeCount(s *stripe, packets, repairs int) {
	s.got, s.repGot = min(packets, s.k), repairs
	if s.got == s.k {
		c.stripeWhole(s)
		s.repFly = c.flying(s.reps)
		return
	}
	settled := c.passed(s.on)
	s.fly = len(s.members) - sort.Search(len(s.members), func(i int) bool { return s.members[i].pn >= settled })
	s.repFly = c.flying(s.reps)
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
