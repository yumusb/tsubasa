// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
)

// The second pivot is in column 2. Back substitution must put the
// recovered symbols in column order, not the order of the pivots.
func TestRecoveryPivotOrder(t *testing.T) {
	basis := [][]byte{{1, 1, 1}, {0, 0, 1}, {0, 1, 0}}
	ops := [][]byte{{1, 0, 0}, {1, 1, 0}, {0, 1, 1}}
	got := make([][]byte, 3)
	inverse(got, basis, ops, []int{0, 2, 1})
	want := [][]byte{{0, 0, 1}, {0, 1, 1}, {1, 1, 0}}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("row %d: got %v, want %v", i, got[i], want[i])
		}
	}
}

// A stream stripe loses both halves of a packet together. Make the
// repairs outside the timed loop and check that exactly 2*lost suffice.
func BenchmarkRebuildStripe(b *testing.B) {
	for _, tc := range [][2]int{{64, 1}, {64, 19}, {128, 38}, {256, 5}, {256, 26}, {256, 77}, {256, 102}} {
		n, lost := tc[0], tc[1]
		b.Run(fmt.Sprintf("packets=%d/lost=%d", n, lost), func(b *testing.B) {
			rng := rand.New(rand.NewSource(47))
			src := make([][]byte, 2*n)
			for i := range src {
				src[i] = make([]byte, 700)
				rng.Read(src[i])
			}
			have := append([][]byte(nil), src...)
			for _, i := range rng.Perm(n)[:lost] {
				have[2*i], have[2*i+1] = nil, nil
			}
			block := NewBlock(src)
			repairs := block.Repairs(0, 2*lost)
			e := block.E()
			got := make(map[int][]byte, 2*lost)
			if !Rebuild(have, repairs, e, func(i int, p []byte) {
				got[i] = append([]byte(nil), p...)
			}) {
				b.Fatal("rebuild failed")
			}
			for i, p := range have {
				if p == nil && !bytes.Equal(got[i], src[i]) {
					b.Fatalf("source %d not recovered", i)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				Rebuild(have, repairs, e, func(int, []byte) {})
			}
		})
	}
}

func BenchmarkRebuildEach(b *testing.B) {
	prev := best
	best = nil
	defer func() { best = prev }()
	for _, tc := range [][2]int{{64, 1}, {64, 19}, {128, 38}} {
		n, lost := tc[0], tc[1]
		b.Run(fmt.Sprintf("packets=%d/lost=%d", n, lost), func(b *testing.B) {
			rng := rand.New(rand.NewSource(47))
			src := make([][]byte, 2*n)
			for i := range src {
				src[i] = make([]byte, 700)
				rng.Read(src[i])
			}
			have := append([][]byte(nil), src...)
			for _, i := range rng.Perm(n)[:lost] {
				have[2*i], have[2*i+1] = nil, nil
			}
			block := NewBlock(src)
			repairs := block.Repairs(0, 2*lost)
			e := block.E()
			if !Rebuild(have, repairs, e, func(i int, p []byte) {
				if !bytes.Equal(p, src[i]) {
					b.Fatalf("source %d not recovered", i)
				}
			}) {
				b.Fatal("not recovered")
			}
			b.ReportAllocs()
			for b.Loop() {
				Rebuild(have, repairs, e, func(int, []byte) {})
			}
		})
	}
}
