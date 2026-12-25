// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
)

// calm is how an end comes to ask its peer to spend less on repairs than one to a generation,
// on a path that has lost nothing for long: one packet in sixteen of a full stream, and half as
// many bytes again on one of 200 small datagrams a second. A path that has lost none of 3/target
// packets is within the target with no repairs at all, nineteen times in twenty.
//
// It earns two things separately. To widen (frame.FecCfgWide): a peer that fills a generation
// and more in a flush interval makes its generations as large as the interval fills, with the
// one repair each; a wrong guess when two packets are gone from one. To rest
// (frame.FecCfgRest): a peer that sends less than that sends none, and its datagrams go plain;
// a wrong guess at any loss, also one that a wide generation rebuilt.
//
// Both are made as a processor guesses a branch, quick to give up and slow to trust again. One
// packet missing ends both at the next flush. A wrong guess makes the next one take twice the
// clean packets, up to calmMost times the first count; one left undisturbed eight times as long
// as it took to earn halves that again. What is counted is the session's own packet numbers
// (link.Arrived); whether a missing one was rebuilt is seen a moment later (the wait).
//
// An end whose least redundancy was set (FECConfig.MinRedundancy above 0) asks for neither.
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
// sized by; so many of the peer's last n packets are missing. On a path that has earned it and with no least redundancy set
// the peer is asked to rest (r is 0) or told it may widen; and nothing but
// the least is said (r is -1: the peer keeps to what it sends, if that is no
// less) when none of the peer's symbols has been counted.
func (f FECConfig) ask(l *link.Link, rest *calm, now time.Time, missing, n uint64) (wire []byte, r int, loss float64, symbols, k int) {
	minR := f.minR()
	loss, symbols = l.InboundLossSample()
	k = f.generationFor(int(l.PeerGenerationSize() + 0.5))
	got, of := l.Arrived()
	level := rest.look(got, of, l.Rebuilt(), now, f.wait(), f.target())
	if f.MinRedundancy > 0 {
		level = 0
	}
	if level == calmRest {
		return l.EncodeFecRest(minR), 0, 0, symbols, k
	}
	if symbols == 0 {
		return l.EncodeFecKeep(minR, level == calmWide), -1, 0, 0, k
	}
	if r = f.redundancyFor(loss, symbols, k, minR); k <= link.SparseGen {
		r = f.repairsFor(missing, n, k)
	}
	if level == calmWide {
		// Sized for the peer's generations as they are, wide ones too: on a
		// path this clean that is the least.
		return l.EncodeFecWide(r, int(loss*1e6)), r, loss, symbols, k
	}
	return l.EncodeFecCfg(r, int(loss*1e6)), r, loss, symbols, k
}

// repairsFor is how many repairs a peer that sends little is to add to a generation of k, when so
// many of its last n packets are missing: for the loss that is likely then. For the worst that a
// few packets leave possible, one datagram that had come whole over a clean path asked for sixteen
// repairs to each of a call that began then.
func (f FECConfig) repairsFor(missing, n uint64, k int) int {
	return f.redundancyFor(float64(missing+1)/float64(n+2), 0, k, f.minR())
}

// fecAsk is what an end last asked of its peer: to rest, or r repairs to a
// generation for the loss it counted, in generations it may widen or not.
type fecAsk struct {
	rest bool
	wide bool
	r    int // 0, and no rest: nothing yet
	loss float64
}

// stirred looks at a path that had earned something and has lost a packet, or
// at a guess that has ended and waits to be judged, and says whether what the
// path had earned is over: the peer is to be told now, not at the next count.
func (f FECConfig) stirred(l *link.Link, c *calm, now time.Time) bool {
	was := c.level
	got, of := l.Arrived()
	return c.look(got, of, l.Rebuilt(), now, f.wait(), f.target()) == 0 && was > 0
}
