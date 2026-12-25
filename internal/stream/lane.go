// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"math"
	"slices"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
)

// Which path a packet goes on.
//
// What there is to send waits in one line, what somebody waits for by itself first
// and downloads last (Conn.ready), and belongs to no path until it goes. A packet
// is its flit: the least that is given to a path, and each on its own. The question
// is always the same: on which path would it be there soonest?
//
// More than a path can take at once has a path of its own, the main one: that which
// is through with all of it soonest. Less than that goes on any, on the one that
// brings the whole of it soonest, and waits for that one if it is busy. So a
// message goes by the quick path past a download that fills the wide one.
//
// Further paths help the main one, from the end of the line: with a packet that
// they surely bring before the main one, left to itself, would have come to it. One
// that shares a line with it takes from it what it carries, and makes the queue there
// longer. Which do is heard from their queues (listen), and tried where those say
// nothing (trial). One that has come to share it since gives way (yields).
//
// It is how a processor's scheduler gives work to its units: whatever is ready goes
// to the unit that is through with it soonest, late, when the units' loads are
// known, and in the step that finds the unit free.

// lane is one of the connection's paths as it sends there: its row of the scheduler's
// scoreboard.
type lane struct {
	id   uint8
	here bool // the tunnel has it now
	// The far end may not be reached by it at the moment (Path.Doubt): nothing goes there
	// that can go by another.
	doubt bool

	// The path's account, as the turn under way found it (look): pv.InFlight
	// with what this turn has sent since added. fated and lostSeen are its
	// counts of packets judged and lost when last looked at.
	path            *cc.Estimator
	pv              cc.View
	changes         uint64 // the account's count of changes by then
	fated, lostSeen uint64
	limited         bool      // less to send than fills the path, as the account was last told (Offer)
	heldAt          time.Time // when the pacing last held back what there was to send; zero once sending again
	nextSend        time.Time

	wentAt time.Time // when something last went by it
	runAt  time.Time // and when the first did since a pause of a round trip, with no more than a few packets unheard of

	loss   lossShare // the share of the path's packets lost lately, by its account
	spells spells    // the path's loss, spells and calm together

	haste haste // how fast what follows a rest goes

	open      *stripe   // the stripe packets on it still join
	quietDue  time.Time // when the sender's stop is taken for its eop and closes it
	quietHeld bool      // it stopped because the window holds it, not for want of anything to send
	quietDone bool      // the stop has been acted on

	// How long the way out by it was, lately, outN times in all, and what that says of
	// it beside the main path (listen).
	outs        [outsKept]outAt
	outN        int
	seen, alike bool

	helps  bool          // it takes from the end of the line beside the main path (widen)
	pinned time.Time     // since when it has given way all the way (yields)
	tryAt  time.Time     // when it may be tried for that again
	tryIn  time.Duration // and how long it was not to be
}

// look takes the paths' accounts as they stand: what the connection sends by
// until its next turn, and what the reports since the last turn said of each
// path's loss. An account is every datagram's on the path, of this connection
// and of whatever else goes there, reports among them: an end that mostly
// listens numbers few packets of its own, and its count of them said little of
// a path it was about to send a request on.
func (c *Conn) look() {
	c.room, c.spread = c.cfg.Paths(c.room[:0])
	for _, l := range c.lanes {
		l.here = false
	}
	c.widest, c.worth = 0, 0
	for _, p := range c.room {
		l := c.laneOf(p.ID)
		if at := p.Account.Changes(); p.Account != l.path || at != l.changes {
			l.changes = at // read first: what changes while it is looked at is seen the next time
			l.look(c, p.Account)
		}
		l.here = len(c.room) == 1 || l.pv.OutKnown // one that has just begun anew can be compared with none
		l.doubt = p.Doubt
		c.widest, c.worth = max(c.widest, l.pv.Window), max(c.worth, uint64(l.pv.BDP))
	}
	if !slices.ContainsFunc(c.lanes, func(l *lane) bool { return l.here }) {
		c.laneOf(c.room[0].ID).here = true // all of them have begun anew since they were named
	}
	sure := slices.ContainsFunc(c.lanes, func(l *lane) bool { return l.here && !l.doubt })
	for _, l := range c.lanes {
		l.doubt = l.doubt && sure // there has to be one
		if !l.here && l.path != nil {
			c.laneGone(l)
		}
	}
	if c.lane == nil || !c.lane.here {
		c.lane = c.laneOf(c.room[0].ID)
	}
	c.listen()
}

// outAt is how long the way out took a packet, by the far end's clock when it came. The
// clocks' difference is in it.
type outAt struct{ at, out time.Duration }

const (
	outsKept  = 128
	outsFew   = 4
	outsEvery = 4 * time.Second / outsKept // a path that carries nothing is heard of four times a second
)

// listen notes how long the way out is by each path, and hears by that which of them wait
// in one line with the main one.
func (c *Conn) listen() {
	if len(c.lanes) == 1 || c.main == nil {
		return
	}
	every, news := max(c.main.pv.SRTT/4, outsEvery), false
	for _, l := range c.lanes {
		if !l.here {
			continue
		}
		switch last := l.outs[(l.outN+outsKept-1)%outsKept].at; {
		case l.outN > 0 && l.pv.At < last:
			l.outN = 0 // the path's flow is another
		case l.outN > 0 && l.pv.At-last < every:
			continue
		}
		l.outs[l.outN%outsKept] = outAt{l.pv.At, l.pv.Out}
		l.outN++
		news = true
	}
	if news {
		for _, l := range c.lanes {
			l.seen, l.alike = l.beside(c.main)
		}
	}
}

// beside sets how long the way out was by l next to what it was by the main path at the same
// moments. seen says that the queue on that one has changed by as much as a trial changes
// it, and alike that the one on l changed with it. Paths that wait in one line see it
// grow and shrink together, whoever makes it.
func (l *lane) beside(main *lane) (seen, alike bool) {
	if l == main || !l.here || !main.here {
		return false, false
	}
	var n, x, y, xx, yy, xy float64
	j := main.outN - 2
	for i := l.outN - 1; i >= max(l.outN-outsKept, 0); i-- {
		o := l.outs[i%outsKept]
		for j >= max(main.outN-outsKept, 0) && main.outs[j%outsKept].at > o.at {
			j--
		}
		if j < max(main.outN-outsKept, 0) {
			break
		}
		from, to := main.outs[j%outsKept], main.outs[(j+1)%outsKept]
		if to.at < o.at {
			continue // what it was by the main path then is still to be heard
		}
		out := from.out + time.Duration(float64(to.out-from.out)*float64(o.at-from.at)/float64(to.at-from.at))
		a, b := (out - main.pv.Out).Seconds(), (o.out - l.pv.Out).Seconds()
		n, x, y, xx, yy, xy = n+1, x+a, y+b, xx+a*a, yy+b*b, xy+a*b
	}
	if n < outsFew {
		return false, false
	}
	xx, yy, xy = xx/n-x*x/n/n, yy/n-y*y/n/n, xy/n-x*y/n/n
	// More than half of what the two vary by is common to them, or not.
	return math.Sqrt(xx) > max(main.pv.MinRTT, tryTrip).Seconds()*tryShare/2, 4*xy > xx+yy
}

func (c *Conn) laneOf(id uint8) *lane {
	for _, l := range c.lanes {
		if l.id == id {
			return l
		}
	}
	l := &lane{id: id}
	if s, ok := c.cfg.Learned[id]; ok {
		if l.told(s); s.main {
			c.main = l
		}
	}
	c.lanes = append(c.lanes, l)
	return l
}

func (l *lane) look(c *Conn, p *cc.Estimator) {
	v := p.View()
	if p == l.path {
		if v.Delivered > l.pv.Delivered {
			c.delivered += v.Delivered - l.pv.Delivered
			c.ptoCount = 0
		}
		l.loss.uneven.fates(v.OwnFated-l.pv.OwnFated, v.OwnLost-l.pv.OwnLost)
	} else {
		// Another path, or this one's flow exchanged for another. Its counts
		// begin where they are, and what it has counted before stands in for
		// them: a first response on a path the tunnel has found to lose a
		// fifth is sized for that.
		c.strange = c.strange || l.path != nil && !c.arr.topAt.IsZero() // it may be another session's
		l.path, l.fated, l.lostSeen, l.outN = p, v.Fated, v.Lost, 0
		if loss, ok := p.Loss(); ok && l.loss.seen == 0 {
			l.loss.remember(loss)
		}
	}
	if n := v.Fated - l.fated; n > 0 {
		l.haste.fates(int(n), int(v.Lost-l.lostSeen), &v)
		l.loss.fates(int(n), int(v.Lost-l.lostSeen))
		l.spells.add(float64(n), float64(v.Lost-l.lostSeen), time.Now())
		c.lostCount += v.Lost - l.lostSeen
		l.fated, l.lostSeen = v.Fated, v.Lost
	}
	l.pv, l.limited = v, v.LimitedUntil > 0
	l.pv.InFlight += c.handed(l.id)
}

// laneGone gives up what is on its way on a path the tunnel no longer has, or that
// answers nothing: it is made good on the others.
func (c *Conn) laneGone(l *lane) {
	l.path, l.open, l.quietDue, l.outN = nil, nil, time.Time{}, 0
	l.helps, l.pinned, l.tryAt, l.tryIn = false, time.Time{}, time.Time{}, 0 // the next flow under its number is another
	if l.id < uint8(len(c.ways)) {
		c.ways[l.id] = c.pn + 1
	}
	for _, s := range c.stripes {
		if s.done {
			continue
		}
		if s.on == l && !s.closed {
			s.closed = true
			if c.openBrief == s {
				c.openBrief, c.briefDue = nil, time.Time{}
			}
			c.stripesClosed++
			c.stripePackets += uint64(len(s.members))
		}
		s.fly, s.repFly = c.flying(s.members), c.flying(s.reps)
		c.touch(s)
	}
}

// each has f done with each path at hand in turn.
func (c *Conn) each(f func()) {
	was := c.lane
	for _, l := range c.lanes {
		if l.here {
			c.lane = l
			f()
		}
	}
	c.lane = was
}

// idle ends a turn: a path that gets nothing more has stopped, and one whose window
// is full is held (quiet). The first sees to itself.
func (c *Conn) idle(first *lane, size int, now time.Time) {
	c.each(func() {
		if c.lane == first || c.pv.InFlight == 0 {
			return
		}
		if c.pv.InFlight+size > c.pv.Window {
			c.quiet(now, true)
		} else if !c.gets(c.lane, first, size, now) {
			c.path.Dry() // it might carry more, and is not asked to
			c.limited = true
			c.quiet(now, false)
		}
	})
	c.lane = first
}

// rate is what the path carries, in bytes per second, for all that is known: what it
// was seen to, and no less than the first window each round trip, which any path
// is taken to.
func (l *lane) rate() float64 {
	rtt := l.pv.SRTT
	if rtt == 0 {
		rtt = cc.InitialRTT
	}
	return max(l.pv.Bandwidth, float64(min(l.pv.First, l.pv.Window))/rtt.Seconds())
}

func (l *lane) takes(size int) time.Duration {
	return time.Duration(float64(size) / l.rate() * float64(time.Second))
}

// bring is how long from now until size more bytes, handed to the path, are at the
// far end, if so many of its windows may be on their way with them. They go when they
// may, wait in the queue that the last reports saw, take their own time and the way's,
// and as often as the path loses a packet the round trip it takes to make up for it.
// The way is by two clocks, and in it what they differ by: it compares paths and says
// nothing by itself.
func (l *lane) bring(size, windows int, now time.Time) time.Duration {
	word, late := l.word(now)
	return l.brings(size, windows, now, word, late)
}

// brings is bring, given word.
func (l *lane) brings(size, windows int, now time.Time, word, late time.Duration) time.Duration {
	if l.doubt {
		return time.Hour
	}
	wait := max(l.nextSend.Sub(now), l.pv.Out-l.pv.OutLeast, late)
	if l.pv.InFlight+size > windows*l.pv.Window {
		wait = max(wait, word)
	}
	return wait + l.takes(size) + l.pv.OutLeast + time.Duration(l.pv.OwnLoss*float64(l.pv.SRTT))
}

// word is how long it is until there is word of the first of what is on its way, or, if
// it is due and nothing at all is heard of the path, for how much longer that is so than
// round trips differ by. It is taken to be as long again then: a path that has died is
// left within a round trip or two, before anyone has said that it has.
func (l *lane) word(now time.Time) (due, late time.Duration) {
	if l.pv.Since.IsZero() {
		return 0, 0
	}
	due = l.pv.Since.Add(l.pv.SRTT).Sub(now)
	return max(due, 0), max(min(-due, now.Sub(l.pv.Heard))-max(4*l.pv.RTTVar, l.pv.SRTT/4), 0)
}

// rested says that the path is silent for no more than the last few packets before a pause:
// lost, they had nothing behind them for the far end to report.
func (l *lane) rested(now time.Time) bool {
	return now.Sub(l.runAt) < l.pv.SRTT || now.Sub(l.wentAt) > l.pv.SRTT && l.pv.InFlight < l.pv.First/8
}

// surely is bring for all that is known. While its rate is still to be found a path
// is sent more than it has been seen to carry. What of that it cannot have carried
// since the last report may be waiting there, and nobody has said yet.
func (l *lane) surely(size, windows int, now time.Time) time.Duration {
	t := l.bring(size, windows, now)
	if !l.pv.Filled && !l.pv.Since.IsZero() {
		t += max(l.takes(l.pv.InFlight)-now.Sub(l.pv.Since), 0)
	}
	return t
}

// yields is the share of its rate that a path is sent at: all of it, but for one that
// helps while as long a queue stands on it as on the main path. They wait in one line
// then, and it is the one to give way, all the way if the queue is what a probe of the
// rate control makes, so that what the main path can carry by itself it comes to.
func (c *Conn) yields(l *lane) float64 {
	if !l.helps || l == c.main {
		return 1
	}
	return min(max(1-4*float64(c.shared(l))/float64(l.pv.MinRTT+1), yieldsMost), 1)
}

const yieldsMost = 1.0 / 16

// shared is the queue the path has in common with the main one: as much of what stood on
// each all through its last round trip as is more than they differ by, beyond what the
// rate control keeps there.
func (c *Conn) shared(l *lane) time.Duration {
	if !l.alike {
		return 0
	}
	its, main := l.pv.Stood, c.main.pv.Stood
	return min(its, main) - (its - main).Abs() - l.pv.Keep
}

// paced has the next packet wait until size bytes have gone at rate, bytes per
// second.
func (l *lane) paced(size int, rate float64, now time.Time) {
	if rate <= 0 {
		return
	}
	if floor := now.Add(-2 * time.Millisecond); l.nextSend.Before(floor) {
		l.nextSend = floor // a quiet spell earns no more than a short burst
	}
	l.nextSend = l.nextSend.Add(time.Duration(float64(size) / rate * float64(time.Second)))
}

// waits has the path send nothing for so long.
func (l *lane) waits(d time.Duration, now time.Time) {
	if l.nextSend.Before(now) {
		l.nextSend = now
	}
	l.nextSend = l.nextSend.Add(d)
}

// done is how long the path is about sending size bytes more, if it does as well as
// it may: at its rate, or, while that is still to be found, at the pace it goes at now
// for a round trip, and so much faster in each after it.
func (l *lane) done(size int) (t time.Duration) {
	if l.pv.Filled || l.pv.SRTT == 0 {
		return l.takes(size)
	}
	left, pace := float64(size), l.pv.Pacing
	for trip := l.pv.SRTT.Seconds(); left > pace*trip; pace *= cc.StartGain {
		left -= pace * trip
		t += l.pv.SRTT
	}
	return t + time.Duration(left/pace*float64(time.Second))
}

// quickest is the path that brings the next flit there soonest: the one that was,
// unless another does by more than what is measured of either is off by.
func (c *Conn) quickest(size int, now time.Time) *lane {
	best, windows := c.quick, c.windows()
	var soonest time.Duration
	if best != nil && best.here {
		soonest = best.bring(size, windows, now)
	} else {
		best = nil
	}
	for _, l := range c.lanes {
		if !l.here || l == best {
			continue
		}
		t := l.bring(size, windows, now)
		if best == nil || t+(l.pv.RTTVar+best.pv.RTTVar)/2 < soonest {
			best, soonest = l, t
		}
	}
	c.quick = best
	return best
}

// choose finds the main path again: the one that was, unless another is surely
// through with all there is in three quarters of the time.
func (c *Conn) choose(size int, now time.Time) {
	all := int(min(c.backlog, 1<<30))
	best := c.main
	if best != nil && !best.here {
		best = nil
	}
	if best != nil && !best.doubt && all <= best.pv.First {
		return // any path takes that at once
	}
	bring := func(l *lane) time.Duration {
		word, late := l.word(now)
		if l == c.main && l.rested(now) {
			late = 0 // that the end of the last page was lost is no reason to begin anew on another
		}
		return l.brings(size, 1, now, word, late)
	}
	for _, l := range c.lanes {
		if !l.here || l == best {
			continue
		}
		if best == nil {
			best = l
			continue
		}
		way := min(l.pv.OutLeast, best.pv.OutLeast) // without what the clocks differ by, which has no three quarters
		if l.surely(size, 1, now)-way+l.takes(all) < (bring(best)-way+best.done(all))*3/4 {
			l.helps, best.helps = false, l.helps
			best = l
		}
	}
	if best != c.main {
		c.tried()
		if c.main != nil {
			c.note("main path %d, which was %d", best.id, c.main.id)
		}
	}
	c.main = best
}

// first is the path that what goes first goes on, and how much of what waits is for
// it: the main one, or, for repairs and datagrams and for a stream that has no more
// to send than goes there at once, the one that is through with that soonest. Repairs
// go first (owing), but for those of a download while somebody waits for something else.
func (c *Conn) first(size int, now time.Time) (l *lane, waiting uint64) {
	c.apart = false
	waiting = c.backlog + uint64(len(c.supply)*size)
	if c.owing = c.stripeOwing(nil); c.owing != nil && !c.owing.waited() && c.waits() {
		c.owing = nil
	}
	if len(c.lanes) == 1 {
		return c.main, waiting
	}
	if c.owing != nil || c.dgWait.Load() || c.probesDue > 0 || len(c.ready) == 0 {
		// Repairs of what nobody waits for by itself are no reason to begin on a path that
		// little has been counted on: the main one finds its rate by what goes there.
		if l = c.quickest(size, now); l == c.main || c.owing != nil && !c.owing.waited() && l.loss.seen < lossHint {
			return c.main, waiting
		}
		return l, uint64(len(c.supply) * size)
	}
	s := c.ready[len(c.ready)-1]
	s.mu.Lock()
	left := s.finOff() - s.sendNext
	s.mu.Unlock()
	if left > uint64(c.widest) {
		return c.main, waiting
	}
	// Another has to be sure of it: the main path is taken to do as well as it may.
	n, windows := int(left), c.windows()
	l, soonest := c.main, c.main.bring(size, windows, now)+c.main.done(n)
	for _, o := range c.lanes {
		if o == c.main || !o.here || o.pv.InFlight+n+size > windows*o.pv.Window {
			continue
		}
		if t := o.surely(size, windows, now) + o.takes(n) + (o.pv.RTTVar+c.main.pv.RTTVar)/2; t < soonest {
			l, soonest = o, t
		}
	}
	if c.apart = l != c.main; !c.apart {
		return l, waiting
	}
	return l, left
}

// waits says whether somebody waits for what the streams send next, by itself: it is
// all there, from sop to eop, a few packets, and of a stream that has sent less than
// half as much lately as another.
func (c *Conn) waits() bool {
	if len(c.ready) == 0 || c.pastSpan() {
		return false
	}
	s := c.ready[len(c.ready)-1]
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lately*2 < c.busiest && s.finOff()-s.sendNext <= uint64(atOnce*c.cfg.MaxPacket())
}

const atOnce = 4 // as many packets as the rate control always lets be on their way

// short says whether what the streams send next is all there and waited for: beside a
// download, or with nothing else to send.
func (c *Conn) short() bool {
	return c.waits() || c.backlog > 0 && c.backlog <= uint64(atOnce*c.cfg.MaxPacket())
}

// gets says whether a path other than first takes from the end of the line.
func (c *Conn) gets(l, first *lane, size int, now time.Time) bool {
	if l == first || !l.here || len(c.ready) == 0 || c.backlog == 0 || c.apart && len(c.ready) == 1 || c.pastSpan() {
		return false
	}
	if l == c.main {
		return true
	}
	if _, late := c.main.word(now); !l.helps && l != c.trial.of && late == 0 {
		return false
	}
	return l.surely(size, 1, now) < c.main.bring(size, 1, now)+c.main.done(int(min(c.backlog, 1<<30)))
}

// another is a path that has room and gets something, first having none; nil for
// none.
func (c *Conn) another(first *lane, size int, now time.Time) *lane {
	if len(c.lanes) == 1 {
		return nil
	}
	var best *lane
	var soonest time.Duration
	for _, l := range c.lanes {
		if !c.gets(l, first, size, now) || l.pv.InFlight+size > l.pv.Window {
			continue
		}
		if l.nextSend.Sub(now) > 2*pacingQuantum {
			if l.heldAt.IsZero() {
				l.heldAt = now
			}
			continue
		}
		if t := l.bring(size, 1, now); best == nil || t < soonest {
			best, soonest = l, t
		}
	}
	return best
}

// trial is a path being tried as a help to the others. What it sends goes in place of
// as much of the main path's, so that a line they share is none the fuller for it,
// until it carries a quarter of what the main path does or all that it can. Then in
// every other round trip it goes on top. If more arrives a second of what went in
// those, by half of what the path brings at least, it helps: as many pairs of them are
// set side by side as it takes to be sure of that. The queue that this left if it does
// not, half a round trip's, the main path waits out.
//
// (Let to find its rate beside the others, as a path that helps is, one on the same
// line filled the queue there: small requests beside a download over 60 ms took up to
// 247.)
type trial struct {
	of    *lane
	began time.Time
	from  time.Time                                // when the first of the round trips began; zero while the path is getting there
	trip  time.Duration                            // how long each is: the longest of all the paths in use
	top   bool                                     // in the one under way it goes on top
	loan  int                                      // bytes that went so
	heard []heard                                  // the paths in use, and it
	got   [2 * tryPairs]struct{ all, its float64 } // bytes per second
	pairs int                                      // those round trips heard of, two by two
	// Of all such pairs in the trial: how much more arrived in the second than half of
	// what the path brought then, bytes per second, and the squares of that.
	n       int
	sum, sq float64
}

// says is what the pairs say so far: 1 that the path helps, -1 that it does not, 0 that
// they differ too much among themselves to say.
func (t *trial) says() int {
	if t.n < 2 {
		return 0
	}
	n := float64(t.n)
	mean := t.sum / n
	// Its standard error, and as many of those as leave it off by chance one time in ten.
	off := math.Sqrt(max(t.sq/n-mean*mean, 0)/(n-1)) * (1 + 2/(n-1))
	switch {
	case mean > off:
		return 1
	case mean < -off:
		return -1
	}
	return 0
}

// heard is how far a path has told of the round trips of a trial.
type heard struct {
	*lane
	ends int    // of round trips, the first one's beginning among them, that it has told of all sent before
	then uint64 // Delivered as of the last, and At
	at   time.Duration
}

const (
	tryShare     = 0.25 // of the main path's rate, what it is sent
	tryPairs     = 8
	tryTrip      = 20 * time.Millisecond // the shortest round trip that a few tens of reports tell of
	tryFor       = 5 * time.Second       // one that has not got there by then is no help
	tryAgain     = 10 * time.Second      // nor is one that was none tried again for so long, twice as long each time
	tryAgainMost = 10 * time.Minute
)

// widen takes on further paths when there is more to send than those in use carry: those
// heard to be on lines of their own (listen), and of the rest what a trial shows to help.
func (c *Conn) widen(now time.Time) {
	t := &c.trial
	if c.long = c.long || c.main.done(int(min(c.backlog, 1<<30))) > cc.FullRounds*c.main.pv.SRTT; !c.long {
		c.longFrom = time.Time{}
	} else if c.longFrom.IsZero() {
		c.longFrom = now
	}
	if !c.long || len(c.lanes) == 1 || t.of != nil && !t.of.here {
		c.tried() // how much is carried says how much there was
		return
	}
	_, late := c.main.word(now)
	in, steady := 0, late == 0
	for _, l := range c.lanes {
		if !l.here || l != c.main && !l.helps {
			continue
		}
		in, steady = in+1, steady && l.pv.Steady
		if c.yields(l) > yieldsMost {
			l.pinned = time.Time{}
		} else if l.pinned.IsZero() {
			l.pinned = now
		} else if now.Sub(l.pinned) > time.Duration(cc.CycleRounds)*l.pv.SRTT {
			c.note("path %d helps no more: %v stands on it and on the main one", l.id, c.shared(l))
			c.main.waits(c.shared(l), now)
			c.noHelp(l, now)
		}
	}
	for l := c.pick(now, true); l != nil && in < c.spread; l = c.pick(now, true) {
		c.cfg.Logf("path %d is on a line of its own: it helps the others", l.id)
		c.tried()
		l.helps, in, steady = true, in+1, false
	}
	switch l := t.of; {
	case l == nil:
		if !steady || in >= c.spread {
			return
		}
		if !c.main.pv.Sought.After(c.longFrom) && c.main.pv.Knee == 0 {
			c.main.path.Seek(now) // what it could carry itself is not to be another's to add
		} else if l := c.pick(now, false); l != nil {
			c.trial = trial{of: l, began: now}
		}
	case t.says() != 0:
		c.verdict(t.says() > 0, now)
	case t.n == tryPairs || now.Sub(t.began) > tryFor:
		// What the paths carry changes by more than the trial does. So does the queue on
		// them, and paths on one line see that change alike.
		c.verdict(t.sum > 0 || !l.alike && l.pv.Bandwidth > 0, now)
	case !steady:
		t.from, t.top = time.Time{}, false // nothing to set it against until they are
	case !t.from.IsZero():
		t.top = now.Sub(t.from)/t.trip%2 == 1
		c.weigh(now)
	case (l.pv.Steady || !l.pv.Filled && l.pv.Pacing >= c.main.pv.Bandwidth*tryShare) && !l.pv.Since.Before(t.began) && !c.main.pv.Since.Before(t.began):
		c.ask(now)
	}
	if t.of != nil {
		for _, l := range c.lanes {
			if l.here && (l == c.main || l.helps || l == t.of) {
				l.path.Still(now.Add(2 * max(l.pv.SRTT, t.trip)))
			}
		}
	}
}

// tried ends the trial.
func (c *Conn) tried() {
	if c.trial.of == nil {
		return
	}
	for _, l := range c.lanes {
		if l.path != nil {
			l.path.Still(time.Time{})
		}
	}
	c.trial = trial{}
}

// pick is the quickest of the paths that might help: with own, of those known to be on a
// line that is not the main path's.
func (c *Conn) pick(now time.Time, own bool) (best *lane) {
	for _, l := range c.lanes {
		if l.here && l != c.main && !l.helps && !now.Before(l.tryAt) && (!own || l.seen && !l.alike) && (best == nil || l.pv.OutLeast < best.pv.OutLeast) {
			best = l
		}
	}
	return best
}

// ask begins the round trips that say whether the path helps.
func (c *Conn) ask(now time.Time) {
	t := &c.trial
	*t = trial{of: t.of, began: t.began, from: now, trip: tryTrip, loan: t.loan, heard: t.heard[:0], n: t.n, sum: t.sum, sq: t.sq}
	for _, l := range c.lanes {
		if l.here && (l == c.main || l.helps || l == t.of) {
			t.heard = append(t.heard, heard{lane: l})
			t.trip = max(t.trip, l.pv.MinRTT)
		}
	}
}

// weigh takes what the paths have told of the round trips since.
func (c *Conn) weigh(now time.Time) {
	t := &c.trial
	told := len(t.got)
	for i := range t.heard {
		h := &t.heard[i]
		for h.ends <= len(t.got) {
			if end := t.from.Add(time.Duration(h.ends) * t.trip); now.Before(end) || h.pv.Since.Before(end) && !h.pv.Since.IsZero() {
				break
			}
			if h.ends > 0 && h.pv.At > h.at {
				got, rate := &t.got[h.ends-1], float64(h.pv.Delivered-h.then)/(h.pv.At-h.at).Seconds()
				if got.all += rate; h.lane == t.of {
					got.its = rate
				}
			}
			h.then, h.at, h.ends = h.pv.Delivered, h.pv.At, h.ends+1
		}
		told = min(told, h.ends-1)
	}
	for ; 2*t.pairs+2 <= told && t.n < tryPairs; t.pairs++ {
		beside, top := t.got[2*t.pairs], t.got[2*t.pairs+1]
		more := top.all - beside.all - top.its/2
		t.n, t.sum, t.sq = t.n+1, t.sum+more, t.sq+more*more
	}
}

func (c *Conn) verdict(helps bool, now time.Time) {
	l := c.trial.of
	c.cfg.Logf("path %d tried beside the others for %v: helps %v (%d pairs, %.1f Mbit/s, alike %v)", l.id, now.Sub(c.trial.began), helps, c.trial.n, c.trial.sum/float64(max(c.trial.n, 1))*8e-6, l.alike)
	if helps {
		l.helps = true
		l.path.Reach(now)
	} else {
		c.main.paced(c.trial.loan, c.main.pv.Pacing, now)
		c.noHelp(l, now)
	}
	c.tried()
}

func (c *Conn) noHelp(l *lane, now time.Time) {
	l.helps, l.pinned = false, time.Time{}
	l.tryIn = min(max(2*l.tryIn, tryAgain), tryAgainMost)
	l.tryAt = now.Add(l.tryIn)
}
