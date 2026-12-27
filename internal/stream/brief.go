// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"math"
	"time"
)

// Datagrams go in packets of their own, and those in stripes of their own:
// brief ones (stripe.brief). In a stripe with a download's packets, one that
// was lost waited for the last of them before a repair of it went, and a
// round trip more if that did not do.
//
// A brief stripe is open for briefSpan at most, and closes at once when the
// next datagram is not to be expected in that time. It is made certain of
// ahead of loss, by what the path loses in a spell (coveredSpells). What
// that falls short by is asked for as a stream's packets are, until the
// datagrams are datagramLife old.
//
// Datagrams and their repairs go before a download, and are not held to the
// window it has filled. The repairs of small ones go in its packets, where
// there is one.

const (
	briefSpan    = 8 * time.Millisecond
	datagramLife = time.Second
	spellSpan    = 10 * time.Second
)

// reads312 is Config.Reads312.
func (c *Conn) reads312() bool { return c.cfg.Reads312 != nil && c.cfg.Reads312() }

// reads310 is Config.Reads310, which one that Reads312 does as well.
func (c *Conn) reads310() bool {
	return c.reads312() || c.cfg.Reads310 != nil && c.cfg.Reads310()
}

// briefWaits says whether a datagram, or a repair of some, is next to go.
func (c *Conn) briefWaits() bool {
	if len(c.supply) > 0 && c.supply[0].brief {
		return true
	}
	if !c.reads312() {
		return false
	}
	c.mu.Lock()
	waits := len(c.dgOut) > 0
	c.mu.Unlock()
	return waits && !c.pastSpan()
}

// briefBorrows says whether what goes next may go ahead of the pacing: a
// datagram, or a repair of some that no download's packet is to take.
func (c *Conn) briefBorrows(now time.Time) bool {
	if c.nextSend.Sub(now) >= briefSpan || !c.briefWaits() {
		return false
	}
	return c.datagramHead() > 0 || !c.rides(c.supply[0], now)
}

// rides says whether the next repair of s goes in a packet of a download: one
// is about to go. By itself it would be as much again in headers.
func (c *Conn) rides(s *stripe, now time.Time) bool {
	if !now.Before(s.rideBy) || c.pastSpan() || c.pv.InFlight+c.cfg.MaxPacket()+c.cfg.Overhead > c.pv.Window {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	left := c.creditLeft()
	for _, st := range c.streams {
		st.mu.Lock()
		w := st.hasSendable(left)
		st.mu.Unlock()
		if w {
			return true
		}
	}
	return false
}

// briefFlight is the bytes on their way of brief stripes and their repairs.
// A report can leave many stripes wholly in flight. Count those by their
// totals and walk only the lists with some packets no longer on the way.
func (c *Conn) briefFlight() int {
	if !c.briefStale {
		return c.briefOut
	}
	c.briefOut, c.briefStale = 0, false
	for _, s := range c.briefs {
		if s.done {
			continue
		}
		if s.fly == len(s.members) {
			c.briefOut += s.mBytes + len(s.members)*c.cfg.Overhead
		} else {
			for _, p := range s.members[max(len(s.members)-s.fly, 0):] {
				c.briefOut += p.size + c.cfg.Overhead
			}
		}
		if s.repFly == len(s.reps) {
			c.briefOut += s.rBytes + len(s.reps)*c.cfg.Overhead
		} else {
			for _, p := range s.reps[max(len(s.reps)-s.repFly, 0):] {
				c.briefOut += p.size + c.cfg.Overhead
			}
		}
	}
	return c.briefOut
}

// briefEnd is when the open brief stripe s has its eop, a datagram having
// gone at now.
func (c *Conn) briefEnd(s *stripe, now time.Time) time.Time {
	gap := briefSpan
	if !c.briefAt.IsZero() {
		gap = min(now.Sub(c.briefAt), briefSpan)
	}
	c.briefAt = now
	c.briefGap = max(gap, c.briefGap-c.briefGap/16)
	end := s.began.Add(briefSpan)
	if c.briefGap >= briefSpan || now.Add(c.briefGap).After(end) {
		return now
	}
	if quiet := now.Add(2 * c.briefGap); quiet.Before(end) {
		return quiet
	}
	return end
}

// briefClose closes the open brief stripe and supplies it.
func (c *Conn) briefClose(now time.Time) {
	s := c.openBrief
	for _, p := range s.members {
		s.longest = max(s.longest, len(p.b))
	}
	mp := c.cfg.MaxPacket()
	s.uncut = !s.beside && s.longest+repairHeader <= mp*7/8
	if s.longest+repairHeader <= mp/4 {
		s.rideBy = now.Add(briefSpan)
	}
	// Where datagrams are more than the path has room for, the repairs that
	// make certain of some take the place of others.
	s.crowded = !c.crowded.IsZero() && now.Sub(c.crowded) < c.rtt()
	conf := certain
	if s.crowded {
		conf = bulk
	}
	s.tail = !s.crowded
	c.stripeClose(s, now, conf)
}

// briefTimer closes the open brief stripe when that is due, and gives up on
// those past use.
func (c *Conn) briefTimer(now time.Time) {
	if c.openBrief != nil && !now.Before(c.briefDue) {
		c.openClose(c.openBrief, now)
	}
	for len(c.briefs) > 0 && c.briefs[0] != c.openBrief && (c.briefs[0].done || now.Sub(c.briefs[0].began) > datagramLife) {
		c.giveUp(c.briefs[0])
		c.briefs[0] = nil
		c.briefs = c.briefs[1:]
		c.briefStale = true
	}
}

// giveUp has nothing more sent for a stripe of datagrams alone.
func (c *Conn) giveUp(s *stripe) {
	if s.beside {
		return
	}
	s.must, s.aim, s.poke = 0, 0, 0
	c.touch(s)
}

// spells is the share of packets lost over about the last spellSpan, spells
// and calm together: lossShare, which follows the path, has forgotten one
// spell when the next begins.
type spells struct {
	n, lost float64
	at      time.Time
}

func (s *spells) add(n, lost float64, now time.Time) {
	if !s.at.IsZero() {
		k := math.Exp(-float64(now.Sub(s.at)) / float64(spellSpan))
		s.n, s.lost = s.n*k, s.lost*k
	}
	s.n, s.lost, s.at = s.n+n, s.lost+lost, now
}

func (s *spells) share() float64 {
	if s.n == 0 {
		return 0
	}
	return min(s.lost/s.n, maxLoss)
}

// coveredSpells is covered, the chance of full coverage, on a path that
// loses in spells: q of what is sent in one and nothing between them, p in
// all. What is sent together is in one or it is not. A path that loses each
// packet by itself has q equal to p.
func (o *odds) coveredSpells(p, q float64, cut, need, srcs, reps int) float64 {
	if need > 0 || q <= 0 {
		return o.coveredCut(q, cut, need, srcs, reps)
	}
	return 1 - p/q*(1-o.coveredCut(q, cut, 0, srcs, reps))
}
