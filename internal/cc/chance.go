// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import (
	"math"
	"slices"
)

// LossAlarm is how unlikely a count of lost packets has to be, under the
// share a path has shown, for the path to be taken to lose otherwise: at
// another rate, or since a change.
const LossAlarm = 5e-4

// BinomRow is the chance of each count 0..n of n things happening, each with
// chance q (0 < q < 1), in row's place where it has the room: from the
// likeliest count outwards, each from its neighbour, so that neither end of a
// long row is lost to rounding, and no further than negligible, past which
// they are 0.
func BinomRow(row []float64, n int, q float64) []float64 {
	row = slices.Grow(row[:0], n+1)[:n+1]
	clear(row)
	if n == 0 {
		row[0] = 1
		return row
	}
	mode := min(int(float64(n+1)*q), n)
	top := math.Exp(logFactorial(n) - logFactorial(mode) - logFactorial(n-mode) + float64(mode)*math.Log(q) + float64(n-mode)*math.Log1p(-q))
	odds := q / (1 - q)
	row[mode] = top
	for i, p := mode, top; i < n && p > negligible; i++ {
		p *= float64(n-i) / float64(i+1) * odds
		row[i+1] = p
	}
	odds = 1 / odds
	for i, p := mode, top; i > 0 && p > negligible; i-- {
		p *= float64(i) / float64(n-i+1) * odds
		row[i-1] = p
	}
	return row
}

// negligible is a chance that changes no decision taken here: they are of
// parts in ten thousand and more.
const negligible = 1e-15

// logFactorial is ln x!, from a table for the counts of a stripe.
func logFactorial(x int) float64 {
	if x < len(logFactorials) {
		return logFactorials[x]
	}
	v, _ := math.Lgamma(float64(x) + 1)
	return v
}

var logFactorials = func() (t [1200]float64) {
	for i := range t {
		t[i], _ = math.Lgamma(float64(i) + 1)
	}
	return
}()

// TooMany reports whether k or more of n things happening, each with chance
// q, is less likely than LossAlarm; TooFew, k or fewer. A count on the usual
// side of nq is neither, nor is one within two standard deviations of it, and
// is told so at once.
func TooMany(n, k int, q float64) bool {
	d := float64(k) - float64(n)*q
	return d > 0 && d*d > 4*float64(n)*q*(1-q) && tail(n, k, q, LossAlarm) < LossAlarm
}
func TooFew(n, k int, q float64) bool { return TooMany(n, n-k, 1-q) }

// AtLeast is the chance of k or more of n things happening, each with chance
// q (0 < q < 1): the end of a BinomRow, without the rest of it.
func AtLeast(n, k int, q float64) float64 {
	switch {
	case k <= 0:
		return 1
	case k > n:
		return 0
	case float64(k) <= float64(n+1)*q: // no more than the likeliest: the other end is the shorter
		return 1 - tail(n, n-k+1, 1-q, 1)
	}
	return tail(n, k, q, 1)
}

// tail is the chance of k or more of n, for k above nq, summed from k
// upwards and no further than it takes to pass enough: a count near nq is
// settled by its own chance.
func tail(n, k int, q, enough float64) float64 {
	t := math.Exp(logFactorial(n) - logFactorial(k) - logFactorial(n-k) + float64(k)*math.Log(q) + float64(n-k)*math.Log1p(-q))
	sum, odds := t, q/(1-q)
	for i := k; i < n && sum < enough && t > sum*1e-13; i++ {
		t *= float64(n-i) / float64(i+1) * odds
		sum += t
	}
	return sum
}

// moreThan is the chance that, of n1 and n2 things of which k1 and k2
// happened, k1 or more fall in the first lot if every one of them had the
// same chance, whatever it is (Fisher's exact test): how likely it is that
// the first lot's share is no higher than the second's. Neither share is
// taken for the chance itself, so that one counted on a few dozen things
// weighs as little as it says.
func moreThan(n1, k1, n2, k2 int) float64 {
	n, k := n1+n2, k1+k2
	if k1 <= 0 {
		return 1
	}
	lc := func(a, b int) float64 { return logFactorial(a) - logFactorial(b) - logFactorial(a-b) }
	all := lc(n, n1)
	sum := 0.0
	for x := k1; x <= min(k, n1); x++ {
		if k-x > n2 {
			continue // the second lot cannot hold the rest
		}
		t := math.Exp(lc(k, x) + lc(n-k, n1-x) - all)
		sum += t
		if t < sum*1e-12 {
			break
		}
	}
	return min(sum, 1)
}
