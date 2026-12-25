// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestGFInverse(t *testing.T) {
	for a := 1; a < 256; a++ {
		if got := gmul(byte(a), ginv(byte(a))); got != 1 {
			t.Fatalf("%d * inv(%d) = %d, want 1", a, a, got)
		}
	}
}

// event is either a source (idx) or a repair (r).
type event struct {
	isRepair bool
	n        int
}

func TestEncodeDecodeRandomAndBurstLoss(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for trial := 0; trial < 3000; trial++ {
		k := 1 + rng.Intn(16)
		maxLen := 200
		if trial%3 == 0 {
			maxLen = 1300 // exercise bulk-sized symbols too
		}
		srcs := make([][]byte, k)
		for i := range srcs {
			srcs[i] = make([]byte, 1+rng.Intn(maxLen))
			rng.Read(srcs[i])
		}

		enc := NewEncoder()
		for _, s := range srcs {
			enc.AddSource(s)
		}
		loss := rng.Intn(k + 1) // lose 0..k sources
		repairs := loss + 2     // enough repairs to recover, with slack for independence
		metas, coded := enc.Seal(repairs)

		lost := make(map[int]bool)
		if loss > 0 {
			if rng.Intn(2) == 0 { // burst loss
				start := rng.Intn(k)
				for j := 0; j < loss && start+j < k; j++ {
					lost[start+j] = true
				}
			} else { // scattered loss
				for len(lost) < loss {
					lost[rng.Intn(k)] = true
				}
			}
		}

		// Deliver surviving sources and all repairs, in random order.
		var events []event
		for i := 0; i < k; i++ {
			if !lost[i] {
				events = append(events, event{false, i})
			}
		}
		for r := range metas {
			events = append(events, event{true, r})
		}
		rng.Shuffle(len(events), func(a, b int) { events[a], events[b] = events[b], events[a] })

		got := make(map[int][]byte)
		dec := NewDecoder(0)
		for _, ev := range events {
			var rec []Recovered
			if ev.isRepair {
				rec = dec.AddRepair(metas[ev.n], coded[ev.n])
			} else {
				rec = dec.AddSource(0, ev.n, srcs[ev.n])
			}
			for _, r := range rec {
				got[r.Idx] = r.Payload
			}
		}

		for i := 0; i < k; i++ {
			if !bytes.Equal(got[i], srcs[i]) {
				t.Fatalf("trial %d (k=%d loss=%d): source %d not recovered (got %d B, want %d B)",
					trial, k, loss, i, len(got[i]), len(srcs[i]))
			}
		}
	}
}

// All sources lost; recovery must come purely from repairs.
func TestRecoverFromRepairsOnly(t *testing.T) {
	rng := rand.New(rand.NewSource(99))
	const k = 10
	srcs := make([][]byte, k)
	enc := NewEncoder()
	for i := range srcs {
		srcs[i] = make([]byte, 1+rng.Intn(300))
		rng.Read(srcs[i])
		enc.AddSource(srcs[i])
	}
	metas, coded := enc.Seal(k + 2) // every source lost -> need >= k repairs

	got := make(map[int][]byte)
	dec := NewDecoder(0)
	for r := range metas {
		for _, rec := range dec.AddRepair(metas[r], coded[r]) {
			got[rec.Idx] = rec.Payload
		}
	}
	for i := 0; i < k; i++ {
		if !bytes.Equal(got[i], srcs[i]) {
			t.Fatalf("source %d not recovered from repairs alone", i)
		}
	}
}

// Too few repairs: the decoder must not crash or emit wrong data.
func TestUnrecoverableIsSafe(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	const k = 8
	srcs := make([][]byte, k)
	enc := NewEncoder()
	for i := range srcs {
		srcs[i] = make([]byte, 1+rng.Intn(100))
		rng.Read(srcs[i])
		enc.AddSource(srcs[i])
	}
	metas, coded := enc.Seal(1) // 1 repair, but we will lose 3 sources -> unrecoverable

	dec := NewDecoder(0)
	delivered := make(map[int]bool)
	for i := 3; i < k; i++ { // deliver sources 3..k-1 (lose 0,1,2)
		for _, r := range dec.AddSource(0, i, srcs[i]) {
			delivered[r.Idx] = true
		}
	}
	for _, r := range dec.AddRepair(metas[0], coded[0]) {
		delivered[r.Idx] = true
	}
	for i := 0; i < 3; i++ { // unrecoverable -> must not be (wrongly) delivered
		if delivered[i] {
			t.Fatalf("lost source %d wrongly delivered with insufficient repairs", i)
		}
	}
	for i := 3; i < k; i++ { // received ones must be delivered
		if !delivered[i] {
			t.Fatalf("received source %d not delivered", i)
		}
	}
}

// A peer that tags a source with an index beyond the generation's declared k (or
// beyond any plausible generation) must never panic the decoder when it solves.
func TestDecoderRejectsOutOfRangeIndex(t *testing.T) {
	dec := NewDecoder(0)
	// Source arrives before any repair with a wild index; a later repair fixes k
	// small. trySolve must not index row[99] out of range.
	dec.AddSource(0, 99, []byte("x"))
	for _, r := range dec.AddRepair(RepairMeta{Gen: 0, K: 3, E: 10, Seed: 12345}, make([]byte, 10)) {
		if r.Idx < 0 || r.Idx >= 3 {
			t.Fatalf("decoder emitted out-of-range idx %d", r.Idx)
		}
	}
	// A source beyond k once k is known is dropped silently.
	dec.AddSource(0, 50, []byte("y"))
	// An index past the hard cap is rejected outright (no map bloat).
	if got := dec.AddSource(1, MaxGenK+5, []byte("z")); got != nil {
		t.Fatalf("source past MaxGenK should be dropped, got %v", got)
	}
}

// Repairs whose K/E disagree within a generation, or whose coded length does not
// match E, or whose dimensions are implausible, must be rejected rather than
// panic in solve.
func TestDecoderRejectsInconsistentRepairDims(t *testing.T) {
	dec := NewDecoder(0)
	dec.AddRepair(RepairMeta{Gen: 1, K: 3, E: 10, Seed: 1}, make([]byte, 10))           // establishes k=3,e=10
	dec.AddRepair(RepairMeta{Gen: 1, K: 3, E: 20, Seed: 2}, make([]byte, 20))           // inconsistent e -> dropped
	dec.AddRepair(RepairMeta{Gen: 1, K: 3, E: 10, Seed: 3}, make([]byte, 5))            // coded len != E -> dropped
	dec.AddRepair(RepairMeta{Gen: 2, K: MaxGenK + 1, E: 10, Seed: 4}, make([]byte, 10)) // k too large -> dropped
	dec.AddRepair(RepairMeta{Gen: 3, K: 0, E: 10, Seed: 5}, make([]byte, 10))           // k=0 -> dropped
}

func TestDecoderDeduplicatesAndBoundsRepairs(t *testing.T) {
	dec := NewDecoder(0)
	meta := RepairMeta{Gen: 7, K: 4, E: 8, Seed: 11}
	coded := make([]byte, meta.E)
	dec.AddRepair(meta, coded)
	for i := 0; i < 100; i++ {
		dec.AddRepair(meta, coded)
	}
	gs := dec.gens[meta.Gen]
	if len(gs.repairs) != 1 || len(gs.repairIDs) != 1 {
		t.Fatalf("duplicate equation grew state to repairs=%d ids=%d, want 1/1", len(gs.repairs), len(gs.repairIDs))
	}

	max := int(meta.K) + 8
	gs.repairs = make([]repairRow, max) // model a full-rank-resistant generation
	meta.Seed = 99
	dec.AddRepair(meta, coded)
	if len(gs.repairs) != max {
		t.Fatalf("repair state grew past cap: got %d, want %d", len(gs.repairs), max)
	}
}

// A generation decodes from exactly as many repairs as it lost symbols, however
// many that is: repair equations are independent. Seeds in an arithmetic
// progression with the GF(2)-linear coefficients of genCoeffs made a score of
// repairs dependent more often than not, and more than 33 always; hashed seeds
// keep genCoeffs independent up to some 30 repairs, and the mixed coefficients
// beyond.
func TestExactlyEnoughRepairsDecode(t *testing.T) {
	cases := []struct {
		mixed bool
		lost  []int
	}{
		{false, []int{1, 4, 8, 16, 24}},
		{true, []int{1, 8, 24, 48, 80}},
	}
	for _, cs := range cases {
		for _, m := range cs.lost {
			const k, trials = 100, 200
			rng := rand.New(rand.NewSource(int64(m)))
			ok := 0
			for trial := 0; trial < trials; trial++ {
				src := make([][]byte, k)
				for i := range src {
					src[i] = make([]byte, 100+rng.Intn(600))
					rng.Read(src[i])
				}
				enc := NewEncoder()
				enc.Mixed = cs.mixed
				for _, s := range src {
					enc.AddSource(s)
				}
				metas, coded := enc.Seal(m)
				lost := rng.Perm(k)[:m]
				gone := make(map[int]bool, m)
				for _, i := range lost {
					gone[i] = true
				}
				dec := NewDecoder(1)
				for i, s := range src {
					if !gone[i] {
						dec.AddSource(0, i, s)
					}
				}
				got := 0
				for r := range metas {
					for _, rec := range dec.AddRepair(metas[r], coded[r]) {
						if rec.Reconstructed && bytes.Equal(rec.Payload, src[rec.Idx]) {
							got++
						}
					}
				}
				if got == m {
					ok++
				}
			}
			// Random equations over GF(256) are dependent some 0.4 % of the time.
			t.Logf("mixed %v, %d of %d lost: decoded %d of %d from exactly %d repairs", cs.mixed, m, k, ok, trials, m)
			if ok < trials*97/100 {
				t.Errorf("mixed %v, %d of %d lost: decoded %d of %d generations from exactly enough repairs", cs.mixed, m, k, ok, trials)
			}
		}
	}
}

// Reusing one Encoder across generations must keep earlier generations' repair
// bytes independent from later sources, preserve full-slice bounds across
// repairs, handle varying source counts and sizes (including empty payloads),
// and keep retained generations isolated for MoreRepairs.
func TestEncoderReuseAcrossGenerations(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	enc := NewEncoder()
	type saved struct {
		gen   uint32
		srcs  [][]byte
		metas []RepairMeta
		coded [][]byte
	}
	checkRecover := func(label string, g saved, extraMeta []RepairMeta, extraCoded [][]byte) {
		t.Helper()
		dec := NewDecoder(4)
		for i := 2; i < len(g.srcs); i++ {
			dec.AddSource(g.gen, i, g.srcs[i])
		}
		got := make(map[int][]byte)
		feed := func(metas []RepairMeta, coded [][]byte) {
			for r := range metas {
				for _, rec := range dec.AddRepair(metas[r], coded[r]) {
					got[rec.Idx] = rec.Payload
				}
			}
		}
		feed(g.metas, g.coded)
		feed(extraMeta, extraCoded)
		for i := 0; i < 2; i++ {
			v, ok := got[i]
			if !ok || !bytes.Equal(v, g.srcs[i]) {
				t.Fatalf("%s gen %d: source %d not recovered (ok=%v)", label, g.gen, i, ok)
			}
		}
	}

	var gens []saved
	for gen := uint32(0); gen < 4; gen++ {
		k := 8 - int(gen%3)*2
		srcs := make([][]byte, k)
		for i := range srcs {
			if gen == 2 && i == 0 {
				srcs[i] = nil // empty payload
			} else {
				srcs[i] = make([]byte, 50+rng.Intn(1200))
				rng.Read(srcs[i])
			}
			enc.AddSource(srcs[i])
		}
		metas, coded := enc.Seal(3)
		// Appending to one repair slice must not overwrite the next repair.
		_ = append(coded[0], 0xff)
		gens = append(gens, saved{gen, srcs, metas, coded})
	}
	for _, g := range gens {
		checkRecover("reuse", g, nil, nil)
	}

	// Enabling retention after reuse must isolate kept generations for MoreRepairs.
	enc.SetRetention(4, 0, 0)
	var kept []saved
	for gen := 0; gen < 3; gen++ {
		srcs := make([][]byte, 6)
		var gID uint32
		for i := range srcs {
			srcs[i] = make([]byte, 100+rng.Intn(900))
			rng.Read(srcs[i])
			gID, _ = enc.AddSource(srcs[i])
		}
		metas, coded := enc.Seal(1)
		kept = append(kept, saved{gID, srcs, metas, coded})
	}
	for _, g := range kept {
		moreMeta, moreCoded := enc.MoreRepairs(g.gen, 2)
		if len(moreMeta) != 2 || len(moreCoded) != 2 {
			t.Fatalf("retained gen %d: MoreRepairs returned %d/%d, want 2", g.gen, len(moreMeta), len(moreCoded))
		}
		checkRecover("retained", g, moreMeta, moreCoded)
	}
}

// An encoder's repairs are what the field makes of its sources, with every
// kernel: of one length, of several, of a length each, some or all of them
// empty, for every count of repairs around the kernels' groups.
func TestRepairsAreTheFieldsSums(t *testing.T) {
	rng := rand.New(rand.NewSource(18))
	with(t, func(name string) {
		for _, lens := range [][]int{{1302}, {0}, {1302, 0}, {1302, 1302, 40}, {5, 700, 1302, 1301, 64, 62, 1}} {
			for _, k := range []int{1, 2, 5, 33} {
				src := make([][]byte, k)
				for i := range src {
					b := make([]byte, 1400)
					rng.Read(b)
					src[i] = b[:lens[i%len(lens)]] // others' bytes after it, as in a buffer used again
				}
				e := symbolSize(src)
				for n := 1; n <= 9; n++ {
					metas, coded := encodeRepairs(7, 3, n, src, e, true)
					for i, c := range coded {
						want := make([]byte, e)
						f := coeffsFor(metas[i].Seed, k, true)
						for j, sym := range padded(src, e) {
							for x, v := range sym {
								want[x] ^= product(f[j], v)
							}
						}
						if !bytes.Equal(c, want) {
							t.Fatalf("%s, %d sources of %v bytes: repair %d of %d differs", name, k, lens, i, n)
						}
					}
				}
			}
		}
	})
}

// coeffsFor returns the coefficient row of a repair under either scheme.
func coeffsFor(seed uint32, n int, mixed bool) []byte {
	out := make([]byte, n)
	fillCoeffs(out, seed, mixed)
	return out
}

// genCoeffsMixed derives n non-zero coefficients through splitmix64.
func genCoeffsMixed(seed uint32, n int) []byte {
	out := make([]byte, (n+7)&^7)
	fillCoeffsMixed(out, seed)
	return out[:n]
}
