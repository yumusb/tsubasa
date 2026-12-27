// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import (
	"math"
	"testing"
)

func pmf(n, k int, q float64) float64 {
	lg := func(x int) float64 { v, _ := math.Lgamma(float64(x) + 1); return v }
	return math.Exp(lg(n) - lg(k) - lg(n-k) + float64(k)*math.Log(q) + float64(n-k)*math.Log1p(-q))
}

func TestBinomRowIsTheDistribution(t *testing.T) {
	for _, q := range []float64{0.0005, 0.01, 0.2, 0.5, 0.7, 0.9, 0.997, 0.99995} {
		for _, n := range []int{0, 1, 2, 7, 64, 200, 600} {
			row := BinomRow(nil, n, q)
			sum := 0.0
			for k, got := range row {
				sum += got
				if want := pmf(n, k, q); math.Abs(got-want) > 1e-9+1e-6*want {
					t.Fatalf("q %v n %d: the chance of %d is %v, by the definition %v", q, n, k, got, want)
				}
			}
			if math.Abs(sum-1) > 1e-9 {
				t.Fatalf("q %v n %d: the chances add up to %v", q, n, sum)
			}
		}
	}
}

// moreThan is Fisher's exact test, one way: the figures are exact sums of
// the hypergeometric tail.
func TestMoreThanIsFishersExactTest(t *testing.T) {
	for _, c := range []struct {
		n1, k1, n2, k2 int
		want           float64
	}{
		{123, 63, 32, 11, 0.0660226}, // a top that lost half, against a sample of 32 that lost a third
		{272, 145, 34, 10, 0.00680607},
		{3355, 3047, 37, 2, 1.61478e-33}, // a limiter's top against what drain lost
		{3355, 3047, 37, 16, 8.72211e-13},
		{100, 50, 100, 50, 0.556208},
		{40, 1, 40, 0, 0.5},
		{10, 10, 10, 0, 5.41254e-06},
		{10, 0, 10, 5, 1},
	} {
		if got := moreThan(c.n1, c.k1, c.n2, c.k2); math.Abs(got-c.want) > 1e-5*c.want {
			t.Errorf("moreThan(%d, %d, %d, %d) = %.6g, want %.6g", c.n1, c.k1, c.n2, c.k2, got, c.want)
		}
	}
}

// TooMany, TooFew and AtLeast say what the whole row summed says, without making it.
func TestTheTailsAreTheRowsTails(t *testing.T) {
	for _, n := range []int{1, 2, 7, 64, 333, 4000} {
		for _, q := range []float64{1.0 / 512, 0.01, 0.05, 0.2, 0.5, 0.6, 0.9, 1 - 1.0/512} {
			row := BinomRow(nil, n, q)
			above := make([]float64, n+2) // above[k]: the chance of k or more
			for k := n; k >= 0; k-- {
				above[k] = above[k+1] + row[k]
			}
			below := 0.0
			for k := -1; k <= n+1; k++ {
				if got, want := AtLeast(n, k, q), above[max(k, 0)]; math.Abs(got-want) > 1e-9 {
					t.Fatalf("AtLeast(%d, %d, %g) = %v; the row's end is %v", n, k, q, got, want)
				}
				if k < 0 || k > n {
					continue
				}
				below += row[k]
				for _, c := range []struct {
					name string
					got  bool
					sum  float64
				}{{"TooMany", TooMany(n, k, q), above[k]}, {"TooFew", TooFew(n, k, q), below}} {
					if math.Abs(c.sum-LossAlarm) < 1e-9*LossAlarm {
						continue // on the line: either answer
					}
					if c.got != (c.sum < LossAlarm) {
						t.Fatalf("%s(%d, %d, %g) = %v; the row's tail is %.3g", c.name, n, k, q, c.got, c.sum)
					}
				}
			}
		}
	}
}

// What the loss share asks of every packet costs it no allocation.
func TestTooManyAllocatesNothing(t *testing.T) {
	if a := testing.AllocsPerRun(100, func() { TooMany(64, 9, 0.05); TooFew(64, 0, 0.2) }); a != 0 {
		t.Fatalf("%.0f allocations a question", a)
	}
}

func BenchmarkLossShareQuestion(b *testing.B) {
	for i := 0; i < b.N; i++ {
		k := i % 8
		_ = TooFew(64, k, 0.05) || TooMany(64, k, 0.05)
	}
}

func BenchmarkLossShareQuestionByRow(b *testing.B) {
	for i := 0; i < b.N; i++ {
		k := i % 8
		var below, above float64
		for j, p := range BinomRow(nil, 64, 0.05) {
			if j <= k {
				below += p
			}
			if j >= k {
				above += p
			}
		}
		_ = below < LossAlarm || above < LossAlarm
	}
}
