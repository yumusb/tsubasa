// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
)

// calm is how an end comes to ask its peer to spend less on repairs than one
// to a generation, on a path that has lost nothing for long.
//
// Repairs sent ahead of loss are paid for whether the path loses or not, and
// the least an end asked for was one to a generation. Of a full stream that
// is one packet in sixteen. On a stream of 200 small datagrams a second,
// whose generations the flush timer closes after a few, it was half as many
// bytes again on a path that lost nothing (1.47 bytes on the wire for each
// carried, where a tunnel that repairs nothing spends 1.20). The redundancy
// asked for is sized to leave no more than the target unrecovered, and a path
// that has lost none of 3/target packets is within the target with no repairs
// at all, nineteen times in twenty.
//
// There are two things to ask of a peer then, and a path earns them
// separately.
//
// To widen (frame.FecCfgWide): a peer that fills a generation and more in a
// flush interval makes its generations as large as the interval fills, with
// the one repair each. That costs a hundredth where it cost a sixteenth, and
// the packet that is lost after all is still rebuilt within the interval. It
// is a wrong guess only when the repair does not cover what is lost: two
// packets gone from one generation.
//
// To rest (frame.FecCfgRest): a peer that sends less than that, for whom one
// repair is a large part of what it sends, sends none, and its datagrams go
// plain, as with error correction off. (As the sources of generations that
// get no repair they could not be told complete at the far end, which then
// asked for a repair of every one of them.) Here any packet lost is lost
// outright, so any loss at all makes it a wrong guess -- also one that a
// wide generation rebuilt, on a stream that was full at the time: the path
// loses, and the thin stream that comes after would have paid.
//
// Both are guesses about the packets to come, and loss comes in episodes: so
// they are made as a processor guesses a branch, quick to give up and slow to
// trust again. One packet missing ends both at once, at the next flush. A
// wrong guess makes the next one take twice the clean packets, up to calmMost
// times the first count; a guess left undisturbed eight times as long as it
// took to earn halves that again. What is counted is the session's own
// packet numbers (link.Arrived), not the decoder's symbols, of which a plain
// stream has none; whether a missing packet was rebuilt is seen a moment
// later (the wait), when its generation's repair has had time to come.
//
// An end whose least redundancy was set (FECConfig.MinRedundancy above 0)
// asks for neither.
type calm struct {
	got, of uint64 // the session's counts when last looked at
	rebuilt uint64 // and how many of the missing had been rebuilt from repairs
	clean   uint64 // packets counted since one was last missing
	wide    uint64 // how many of those widening takes
	bare    uint64 // and how many a rest takes
	level   int    // what the path had earned at the last look: calmWide, calmRest or neither

	// A guess that a missing packet ended, while it waits to be seen whether
	// the packet was rebuilt: how many have gone missing since and not been,
	// and when that is looked at.
	judging bool
	owed    int64
	due     time.Time
}

const (
	calmWide = 1 // the peer may widen its generations
	calmRest = 2 // and send no repairs at all where it sends little

	calmMost = 64
)

// look takes the session's counts as they are now and says what the path has
// earned. wait is how long a missing packet is given to be rebuilt.
func (c *calm) look(got, of, rebuilt uint64, now time.Time, wait time.Duration, target float64) int {
	base := uint64(3/target) + 1
	c.wide, c.bare = max(c.wide, base), max(c.bare, base)
	if of < c.of || got < c.got || rebuilt < c.rebuilt {
		c.got, c.of, c.rebuilt = 0, 0, 0 // another session's counts: they begin again
		c.judging = false
	}
	// Missing, or late: a packet still on its way behind a later one reads
	// the same, and is taken the same until it comes.
	gone, back, sent := int64(of-got)-int64(c.of-c.got), int64(rebuilt-c.rebuilt), of-c.of
	c.got, c.of, c.rebuilt = got, of, rebuilt
	if gone > 0 && c.level > 0 && !c.judging {
		c.bare = min(2*c.bare, calmMost*base)             // the path loses: no time to send nothing
		c.judging, c.owed, c.due = true, 0, now.Add(wait) // and whether widening was wrong is seen at due
	}
	if c.judging {
		c.owed += gone - back
		switch {
		case c.owed <= 0: // rebuilt, or come late: widening cost nothing
			c.judging = false
		case !now.Before(c.due):
			c.wide = min(2*c.wide, calmMost*base)
			c.bare = max(c.bare, c.wide)
			c.judging = false
		}
	}
	if gone > 0 {
		c.clean, c.level = 0, 0
		return 0
	}
	c.clean += sent
	switch {
	case c.clean >= c.bare:
		c.level = calmRest
		if c.bare > base && c.clean >= 8*c.bare {
			c.bare = max(c.bare/2, c.wide)
		}
	case c.clean >= c.wide:
		c.level = calmWide
	}
	if c.level > 0 && c.wide > base && c.clean >= 8*c.wide {
		c.wide /= 2
	}
	return c.level
}

// wait is how long a missing packet is given before it is held not to have
// been rebuilt: a wide generation is closed, and its repair sent, within a
// flush interval of the loss, and the repair is here well within another.
func (f FECConfig) wait() time.Duration { return 2*f.flushInterval() + 10*time.Millisecond }

// ask is what to tell the peer of l now, sealed, with the redundancy it asks
// for, the loss, the symbols that rests on and the generation size it was
// sized by. On a path that has earned it and with no least redundancy set
// the peer is asked to rest (r is 0) or told it may widen; and nothing but
// the least is said (r is -1: the peer keeps to what it sends, if that is no
// less) when none of the peer's symbols has been counted.
func (f FECConfig) ask(l *link.Link, rest *calm) (wire []byte, r int, loss float64, symbols, k int) {
	minR := f.minR()
	loss, symbols = l.InboundLossSample()
	k = f.generationFor(int(l.PeerGenerationSize() + 0.5))
	got, of := l.Arrived()
	level := rest.look(got, of, l.Rebuilt(), time.Now(), f.wait(), f.target())
	if f.MinRedundancy > 0 {
		level = 0
	}
	if level == calmRest {
		return l.EncodeFecRest(minR), 0, 0, symbols, k
	}
	if symbols == 0 {
		return l.EncodeFecKeep(minR, level == calmWide), -1, 0, 0, k
	}
	r = f.redundancyFor(loss, symbols, k, minR)
	if level == calmWide {
		// Sized for the peer's generations as they are, wide ones too: on a
		// path this clean that is the least.
		return l.EncodeFecWide(r, int(loss*1e6)), r, loss, symbols, k
	}
	return l.EncodeFecCfg(r, int(loss*1e6)), r, loss, symbols, k
}

// fecAsk is what an end last asked of its peer: to rest, or r repairs to a
// generation for the loss it counted, in generations it may widen or not.
type fecAsk struct {
	l    *link.Link // the session it was asked on
	of   string     // and the peer's address
	rest bool
	wide bool
	r    int
	loss float64
}

// again is the same asked on l, a session made in place of the one it was
// asked on.
func (a fecAsk) again(l *link.Link, minR int) []byte {
	switch {
	case a.rest:
		return l.EncodeFecRest(minR)
	case a.wide:
		return l.EncodeFecWide(a.r, int(a.loss*1e6))
	}
	return l.EncodeFecCfg(a.r, int(a.loss*1e6))
}

// stirred says, of a path that had earned something, that a packet has gone
// missing since it was last looked at: that is over, and the peer is to be
// told now, not at the next report. It also looks while a guess that has
// ended waits to be judged.
func (f FECConfig) stirred(l *link.Link, c *calm) bool {
	if c.level == 0 && !c.judging {
		return false
	}
	was := c.level
	got, of := l.Arrived()
	return c.look(got, of, l.Rebuilt(), time.Now(), f.wait(), f.target()) == 0 && was > 0
}
