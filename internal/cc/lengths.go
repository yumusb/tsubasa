// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import (
	"math"
	"math/bits"
)

// A path may let nothing of certain lengths through: a filter that drops the datagrams
// between two lengths, or a link that takes none above one. The sender knows the length
// of each it sent, and a report how many came and how many bytes in all: what did not
// come is known by its length as well.
//
// lengths counts, by steps of length, the packets that went since one of the step is
// known to have come, by reports that say so without a doubt and have others come. And it
// counts those of a step and all longer ones, by reports that none of them need have come
// by: what a path takes no longer packets than is lost of several steps at once.
type lengths struct {
	// The span under way: the packets that tell something, by step, and those that do not
	// (add); the steps there are some of; and how many there are in all.
	tells, early [64]alike
	some, someE  uint64
	n            int

	gone  [64]struct{ n, reports, others, othersLost int }
	above [64]struct{ n, came, reports, others, othersLost int } // came: of the n, at the most

	passes  int // View.Passes
	drops   int // View.Drops
	suspect int // Sample.Suspect
}

// alike is so many packets of lengths between two, and their bytes.
type alike struct{ n, least, most, bytes int }

func (a *alike) add(b alike) {
	if b.n > 0 {
		if a.n == 0 {
			a.least = b.least
		}
		a.n, a.least, a.most, a.bytes = a.n+b.n, min(a.least, b.least), max(a.most, b.most), a.bytes+b.bytes
	}
}

const (
	lengthStep = 32 // so that the last of the steps ends at 2048 bytes
	// None of a step comes when as many losses in a row are chance less often than
	// lengthDoubt, at the loss of the others by the same reports; and not by one or two
	// of them, for an outage that began in the middle of what one tells of looks the
	// same.
	lengthDoubt   = 1e-9
	lengthReports = 3
	lengthFew     = 4 // of the longest, for a report by itself to have them suspected
)

// add enters a packet of the span. One the last report would have spoken of had it come in
// time (early) tells nothing: it is here because it did not, and those that did are not.
// Counted, such a length was taken to vanish that only came last in its flights.
func (l *lengths) add(bytes int, early bool) {
	k := min(bytes/lengthStep, len(l.tells)-1)
	of, some := &l.tells[k], &l.some
	if early {
		of, some = &l.early[k], &l.someE
	}
	of.add(alike{1, bytes, bytes, bytes})
	*some |= 1 << k
	l.n++
}

// came notes that a packet of so many bytes did, and forgets what is held against its step.
func (l *lengths) came(bytes int) {
	k := min(bytes/lengthStep, len(l.gone)-1)
	clear(l.gone[k : k+1])
	clear(l.above[:k+1])
	l.passes = max(l.passes, bytes)
	if bytes >= l.drops {
		l.drops = 0
	}
}

// judge ends the span: lost of its packets did not come, with lostBytes in them. It
// returns the shortest length of a step nothing comes of any more, and 0 for none. lost
// is negative where the report does not say.
func (l *lengths) judge(lost, lostBytes int) (vanished int) {
	if lost >= 0 && l.some != 0 {
		vanished = l.tooLong(lost, lostBytes)
	}
	for left := l.some; left != 0 && lost >= 0; left &= left - 1 {
		k := bits.TrailingZeros64(left)
		n, g := l.tells[k].n, &l.gone[k]
		came := l.tells[k].least // of some that came: this long at the least
		if lost == 0 {
			came = l.tells[k].most
		}
		most, least := l.among(k, lost, lostBytes)
		switch {
		case most < 0: // the two ends do not count the same
		case most < n:
			l.came(came)
		case least == n && lost < l.n:
			g.n, g.reports, g.others, g.othersLost = g.n+n, g.reports+1, g.others+l.n-n, g.othersLost+lost-n
			// The others' loss, with one more lost and one more come: three that
			// all came do not say that the path loses none.
			loss := float64(g.othersLost+1) / float64(g.others+2)
			if g.reports >= lengthReports && float64(g.n) >= math.Log(lengthDoubt)/math.Log(loss) && vanished == 0 {
				vanished = max(k*lengthStep, 1)
				clear(l.gone[k : k+1]) // it is said once, and again when it shows again
				if l.passes <= vanished+lengthStep {
					l.passes, l.drops = 0, vanished // nothing longer is known to pass
				}
			}
		}
	}
	for left := l.some | l.someE; left != 0; left &= left - 1 {
		k := bits.TrailingZeros64(left)
		l.tells[k], l.early[k] = alike{}, alike{}
	}
	l.some, l.someE, l.n = 0, 0, 0
	return vanished
}

// doubt notes whether there are a few packets of the longest step that has any, and not one came though others did, nor has any
// so long before. (A limiter that is out of tokens passes the short ones too.) That is cheap to be wrong about, and so counts
// those as well that the last report was too early for.
func (l *lengths) doubt(lost, lostBytes int) {
	l.suspect = 0
	k := bits.Len64(l.some|l.someE) - 1
	if k < 0 || lost < lengthFew || lost >= l.n {
		return
	}
	var own, others alike
	for i := range k {
		others.add(l.tells[i])
		others.add(l.early[i])
	}
	own.add(l.tells[k])
	own.add(l.early[k])
	if own.n < lengthFew || lost < own.n || own.least <= l.passes {
		return
	}
	for j := own.n - 1; j >= 0 && lost-j <= others.n; j-- { // may one have come, by the bytes?
		if rest := lostBytes - j*own.least; rest >= (lost-j)*others.least && lostBytes-j*own.most <= (lost-j)*others.most {
			return
		}
	}
	l.suspect = max(k*lengthStep, 1)
}

// among is how many of the packets of step k that tell something can be among the lost, at the
// most and at the least, if the lost have lostBytes in them; -1 where that cannot be. The
// others are taken to be of any length between the shortest and the longest of theirs.
func (l *lengths) among(k, lost, lostBytes int) (most, least int) {
	var others alike
	for left := l.some&^(1<<k) | l.someE; left != 0; left &= left - 1 {
		if i := bits.TrailingZeros64(left); i != k {
			others.add(l.tells[i])
		}
		others.add(l.early[bits.TrailingZeros64(left)])
	}
	own := l.tells[k]
	most, least = -1, -1
	for j := min(own.n, lost); j >= 0 && lost-j <= others.n; j-- {
		rest := lost - j
		if lostBytes-j*own.least >= rest*others.least && lostBytes-j*own.most <= rest*others.most {
			if most < 0 {
				most = j
			}
			least = j
		}
	}
	return most, least
}

// tooLong looks for a length from which none comes. Of what came, no more can be of some
// length than its bytes allow; and none need be, where the shorter ones account for it.
func (l *lengths) tooLong(lost, lostBytes int) (from int) {
	var long, short, shortEarly alike // long: early or not
	for left := l.some | l.someE; left != 0; left &= left - 1 {
		k := bits.TrailingZeros64(left)
		short.add(l.tells[k])
		shortEarly.add(l.early[k])
	}
	arrived, in := l.n-lost, short.bytes+shortEarly.bytes-lostBytes
	n, surest := 0, 0.0 // n: of the long, those that tell something
	for k := len(l.tells) - 1; k > 0; k-- {
		if t, e := l.tells[k], l.early[k]; t.n+e.n > 0 {
			long.add(t)
			long.add(e)
			n += t.n
			short.n, short.bytes = short.n-t.n, short.bytes-t.bytes
			shortEarly.n, shortEarly.bytes = shortEarly.n-e.n, shortEarly.bytes-e.bytes
			if arrived > short.n+shortEarly.n || in > short.bytes+shortEarly.bytes {
				l.came(long.least)
				break
			}
		}
		if n == 0 {
			continue
		}
		came := min(n, in/long.least)
		shortCame := arrived - came - shortEarly.n // at the least
		if shortCame <= 0 {
			continue
		}
		g := &l.above[k]
		g.n, g.came, g.reports, g.others, g.othersLost = g.n+n, g.came+came, g.reports+1, g.others+short.n, g.othersLost+short.n-shortCame
		if g.reports >= lengthReports {
			// How unlikely so few are by chance, where as many come as of the others.
			pass, share := 1-float64(g.othersLost+1)/float64(g.others+2), float64(g.came)/float64(g.n)
			if share < pass {
				if u := float64(g.n) * (xlog(share, pass) + xlog(1-share, 1-pass)); u > max(surest, -math.Log(lengthDoubt)) {
					surest, from = u, k*lengthStep
				}
			}
		}
	}
	if from > 0 {
		clear(l.above[:]) // it is said once, and again when it shows again
		l.passes, l.drops = 0, from
	}
	return from
}

// xlog is x log(x/y), and nothing of nothing.
func xlog(x, y float64) float64 {
	if x == 0 {
		return 0
	}
	return x * math.Log(x/y)
}
