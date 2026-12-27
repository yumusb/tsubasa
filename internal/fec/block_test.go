// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"bytes"
	"math/rand"
	"testing"
)

// A block's repairs rebuild whatever sources are missing, whichever repairs
// they are: the first few, or ones made long after.
func TestBlockRepairsRebuildWhateverIsMissing(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for trial := 0; trial < 200; trial++ {
		k := 1 + rng.Intn(128)
		src := make([][]byte, k)
		for i := range src {
			src[i] = make([]byte, 1+rng.Intn(700))
			rng.Read(src[i])
		}
		blk := NewBlock(src)
		if blk.K() != k {
			t.Fatalf("K %d of %d sources", blk.K(), k)
		}
		lost := map[int]bool{}
		for n := 1 + rng.Intn(k); len(lost) < n; {
			lost[rng.Intn(k)] = true
		}
		dec := NewDecoder(1)
		for i, s := range src {
			if !lost[i] {
				dec.AddSource(0, i, s)
			}
		}
		// Repairs from anywhere in the sequence, as a sender topping up
		// round after round would send them, two more than are needed.
		from := rng.Intn(1000)
		got := map[int][]byte{}
		for r := from; r < from+len(lost)+2 && len(got) < len(lost); r++ {
			seed, coded := blk.Repair(r)
			for _, rec := range dec.AddRepair(RepairMeta{K: uint16(k), E: uint16(blk.E()), Seed: seed, Mixed: true}, coded) {
				if !rec.Reconstructed || !lost[rec.Idx] {
					t.Fatalf("trial %d: source %d handed up, rebuilt %v, lost %v", trial, rec.Idx, rec.Reconstructed, lost[rec.Idx])
				}
				got[rec.Idx] = rec.Payload
			}
		}
		if len(got) != len(lost) {
			t.Fatalf("trial %d: %d of %d lost sources rebuilt from %d repairs", trial, len(got), len(lost), len(lost)+2)
		}
		for i, p := range got {
			if !bytes.Equal(p, src[i]) {
				t.Fatalf("trial %d: source %d rebuilt wrong", trial, i)
			}
		}
	}
}

// A block's repair is the encoder's for the same sources: what a Decoder is
// told of one holds of the other.
func TestBlockRepairIsTheEncoders(t *testing.T) {
	src := [][]byte{[]byte("one"), []byte("the second"), []byte("3")}
	enc := NewEncoder()
	enc.Mixed = true
	for _, s := range src {
		enc.AddSource(s)
	}
	metas, coded := enc.Seal(4)
	blk := NewBlock(src)
	for r := range metas {
		seed, c := blk.Repair(r)
		if seed != metas[r].Seed || !bytes.Equal(c, coded[r]) || blk.E() != int(metas[r].E) {
			t.Fatalf("repair %d differs from the encoder's", r)
		}
	}
}

// Rebuild rebuilds what is missing from as many independent repairs as there
// are sources missing, whatever else it is given -- more repairs than that,
// one of them twice -- and with fewer, or with one given twice in place of
// the last, rebuilds nothing. What it is given stays as it was.
func TestRebuildTakesWhatItNeeds(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	for trial := 0; trial < 200; trial++ {
		k := 2 + rng.Intn(511)
		src := make([][]byte, k)
		for i := range src {
			src[i] = make([]byte, 1+rng.Intn(700))
			rng.Read(src[i])
		}
		blk := NewBlock(src)
		have := append([][]byte(nil), src...)
		lost := 0
		for n := 1 + rng.Intn(min(k, 40)); lost < n; {
			if i := rng.Intn(k); have[i] != nil {
				have[i] = nil
				lost++
			}
		}
		from := rng.Intn(1000)
		var reps []Repair
		for r := from; r <= from+lost; r++ {
			seed, coded := blk.Repair(r)
			reps = append(reps, Repair{Seed: seed, Coded: coded})
		}
		if Rebuild(have, reps[:lost-1], blk.E(), func(int, []byte) { t.Fatalf("trial %d: emit called on incomplete rebuild", trial) }) {
			t.Fatalf("trial %d: rebuilt %d sources from %d repairs", trial, lost, lost-1)
		}
		if lost > 1 && Rebuild(have, append(append([]Repair(nil), reps[:lost-1]...), reps[0]), blk.E(), func(int, []byte) { t.Fatalf("trial %d: emit called with duplicate repair", trial) }) {
			t.Fatalf("trial %d: rebuilt with a repair given twice in place of another", trial)
		}
		got := make(map[int][]byte, lost)
		prev := -1
		if !Rebuild(have, append([]Repair{reps[0]}, reps...), blk.E(), func(i int, p []byte) {
			if i <= prev {
				t.Fatalf("trial %d: indices out of order (%d after %d)", trial, i, prev)
			}
			prev = i
			got[i] = append([]byte(nil), p...)
		}) {
			t.Fatalf("trial %d: rebuild failed", trial)
		}
		if len(got) != lost {
			t.Fatalf("trial %d: %d of %d missing sources rebuilt", trial, len(got), lost)
		}
		for i, p := range got {
			if have[i] != nil || !bytes.Equal(p, src[i]) {
				t.Fatalf("trial %d: source %d rebuilt wrong", trial, i)
			}
		}
		if _, coded := blk.Repair(from); !bytes.Equal(coded, reps[0].Coded) {
			t.Fatalf("trial %d: a repair was changed", trial)
		}
	}
}

// Repairs made together are the repairs made one by one, whatever the count.
func TestBlockRepairsTogetherAreTheRepairsOneByOne(t *testing.T) {
	rng := rand.New(rand.NewSource(14))
	src := make([][]byte, 40)
	for i := range src {
		src[i] = make([]byte, 1+rng.Intn(700))
		rng.Read(src[i])
	}
	b, one := NewBlock(src), NewBlock(src)
	for _, n := range []int{1, 2, 9, 3, 4, 5} { // fewer after more: in the same memory
		for i, rep := range b.Repairs(3, n) {
			seed, coded := one.Repair(3 + i)
			if rep.Seed != seed || !bytes.Equal(rep.Coded, coded) {
				t.Fatalf("repair %d of %d made together differs from the one made alone", i, n)
			}
		}
	}
}

// A block of sources of few lengths, as a stripe's halves are, which the
// kernel that has sum adds where they are, makes the repairs the field does.
func TestBlockOfFewLengthsRepairsAsTheFieldDoes(t *testing.T) {
	rng := rand.New(rand.NewSource(15))
	with(t, func(name string) {
		for _, sizes := range [][]int{{1}, {601, 600}, {64, 63, 1, 0}, {1454, 1453, 700, 62}, {5, 6, 7, 8, 9}} {
			src := make([][]byte, 2+rng.Intn(300))
			for i := range src {
				b := make([]byte, sizes[rng.Intn(len(sizes))]+64)
				rng.Read(b)
				off := rng.Intn(64)
				src[i] = b[off : off+len(b)-64 : off+len(b)-64]
			}
			blk := NewBlock(src)
			if inPlace := blk.syms == nil; inPlace != (best != nil && best.group > 0 && len(sizes) <= 4) {
				t.Fatalf("%s, sources of %v bytes: kept where they are %v", name, sizes, inPlace)
			}
			for i, rep := range blk.Repairs(5, 6) {
				c := genCoeffsMixed(RepairSeed(0, 5+i), len(src))
				want := make([]byte, blk.E())
				for s, sym := range padded(src, blk.E()) {
					for x := range want {
						want[x] ^= product(c[s], sym[x])
					}
				}
				if !bytes.Equal(rep.Coded, want) {
					t.Fatalf("%s, sources of %v bytes: repair %d differs", name, sizes, 5+i)
				}
			}
		}
	})
}
