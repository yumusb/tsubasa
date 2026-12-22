// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import "math"

// LossAlarm is how unlikely a count of lost packets has to be, under the
// share a path has shown, for the path to be taken to lose otherwise: at
// another rate, or since a change.
const LossAlarm = 5e-4

// BinomRow is the chance of each count 0..n of n things happening, each with
// chance q (0 < q < 1): from the likeliest count outwards, each from its
// neighbour, so that neither end of a long row is lost to rounding.
func BinomRow(n int, q float64) []float64 {
	row := make([]float64, n+1)
	if n == 0 {
		row[0] = 1
		return row
	}
	mode := int(float64(n+1) * q)
	if mode > n {
		mode = n
	}
	lg := func(x int) float64 { v, _ := math.Lgamma(float64(x) + 1); return v }
	row[mode] = math.Exp(lg(n) - lg(mode) - lg(n-mode) + float64(mode)*math.Log(q) + float64(n-mode)*math.Log1p(-q))
	odds := q / (1 - q)
	for i := mode; i < n; i++ {
		row[i+1] = row[i] * float64(n-i) / float64(i+1) * odds
	}
	for i := mode; i > 0; i-- {
		row[i-1] = row[i] * float64(i) / float64(n-i+1) / odds
	}
	return row
}

// TooMany reports whether k or more of n things happening, each with chance
// q, is less likely than LossAlarm; TooFew, k or fewer. A count on the usual
// side of nq is neither, and is told so at once.
func TooMany(n, k int, q float64) bool { return float64(k) > float64(n)*q && tail(n, k, q) < LossAlarm }
func TooFew(n, k int, q float64) bool {
	return float64(k) < float64(n)*q && tail(n, n-k, 1-q) < LossAlarm
}

// tail is the chance of k or more of n, for k above nq, summed from k
// upwards and no further than it takes to pass LossAlarm: a count near nq is
// settled by its own chance.
func tail(n, k int, q float64) float64 {
	lg := func(x int) float64 { v, _ := math.Lgamma(float64(x) + 1); return v }
	t := math.Exp(lg(n) - lg(k) - lg(n-k) + float64(k)*math.Log(q) + float64(n-k)*math.Log1p(-q))
	sum, odds := t, q/(1-q)
	for i := k; i < n && sum < LossAlarm && t > sum*1e-17; i++ {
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
	lg := func(x int) float64 { v, _ := math.Lgamma(float64(x) + 1); return v }
	lc := func(a, b int) float64 { return lg(a) - lg(b) - lg(a-b) }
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
