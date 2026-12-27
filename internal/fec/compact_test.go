// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
)

// Leave gaps between the columns not handled by the first four lengths.
func TestRebuildInterleavedLengths(t *testing.T) {
	rng := rand.New(rand.NewSource(23))
	src := make([][]byte, 32)
	for i := range src {
		src[i] = make([]byte, 65+i%7)
		rng.Read(src[i])
	}
	block := NewBlock(src)
	have := append([][]byte(nil), src...)
	for _, i := range []int{0, 6, 9, 13, 22, 31} {
		have[i] = nil
	}
	repairs := block.Repairs(0, 8)
	for _, m := range []int{6, 5} {
		got := make(map[int][]byte, m)
		if !Rebuild(have, repairs, block.E(), func(i int, p []byte) {
			got[i] = append([]byte(nil), p...)
		}) {
			t.Fatalf("rebuild failed for %d missing sources", m)
		}
		if len(got) != m {
			t.Fatalf("rebuilt %d sources, want %d", len(got), m)
		}
		for i, p := range have {
			if p == nil && !bytes.Equal(got[i], src[i]) {
				t.Fatalf("source %d rebuilt wrong", i)
			}
		}
		have[0] = src[0]
	}
}

// A stripe of 256 packets with 77 lost, two symbols per packet.
func BenchmarkRebuildLengths(b *testing.B) {
	for _, n := range []int{1, 4, 5, 8, 32} {
		b.Run(fmt.Sprintf("lengths=%d", n), func(b *testing.B) {
			rng := rand.New(rand.NewSource(47))
			src := make([][]byte, 512)
			for i := range src {
				src[i] = make([]byte, 700-(i/2)%n)
				rng.Read(src[i])
			}
			block := NewBlock(src)
			have := append([][]byte(nil), src...)
			for _, i := range rng.Perm(256)[:77] {
				have[2*i], have[2*i+1] = nil, nil
			}
			repairs := block.Repairs(0, 156)
			e := block.E()
			got := make(map[int][]byte, 154)
			if !Rebuild(have, repairs, e, func(i int, p []byte) {
				got[i] = append([]byte(nil), p...)
			}) {
				b.Fatal("rebuild failed")
			}
			for i, p := range have {
				if p == nil && !bytes.Equal(got[i], src[i]) {
					b.Fatalf("source %d rebuilt wrong", i)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				Rebuild(have, repairs, e, func(int, []byte) {})
			}
		})
	}
}
