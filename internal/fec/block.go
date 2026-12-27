// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"encoding/binary"
	"slices"
)

// Block is a fixed set of sources, of which repairs are made, as many as are
// ever wanted: where an Encoder decides at sealing how many repairs a
// generation gets, the holder of a Block makes another whenever its receiver
// turns out to need one.
//
// A repair of it is what encodeRepair makes of the same sources as generation
// 0: Rebuild, or a Decoder given the sources that arrived at their indices in
// generation 0 and the repairs with RepairMeta{K: K(), E: E(), Mixed: true},
// rebuilds the rest.
type Block struct {
	k, e int
	syms [][]byte // each source, its length before it, padded with zeros to e bytes
	// Or, with a kernel that adds sources where they are and as few lengths
	// among them as it is given (lengths), the sources themselves.
	src  [][]byte
	lens []int
	// What the last repairs were made in, and the next are (Repairs).
	reps []Repair
	rows [][]byte
	buf  []byte
}

// Repair is a repair of a Block as it arrived: the seed of its coefficients
// and the symbol.
type Repair struct {
	Seed  uint32
	Coded []byte
}

// Rebuild reconstructs the sources of a Block missing from have (nil where
// missing), from repairs of it of e bytes, calling emit(idx, sym) in
// ascending index order once all missing sources are recovered and returning
// true. If the repairs do not determine the missing sources, emit is not
// called and Rebuild returns false.
//
// sym aliases pooled memory valid only for the duration of emit; callers that
// keep it must copy. Rebuild keeps no reference to have or repairs.
func Rebuild(have [][]byte, repairs []Repair, e int, emit func(idx int, sym []byte)) bool {
	return rebuild(have, len(repairs), func(i int) (uint32, []byte, bool) {
		return repairs[i].Seed, repairs[i].Coded, true
	}, e, emit)
}

// padded lays sources out as symbols of e bytes, in one allocation of its
// own (see layOut).
func padded(src [][]byte, e int) [][]byte {
	return layOut(wideBuf(len(src)*wide(e)), src, e)
}

// layOut lays sources out in all, which has room for them, as symbols of e
// bytes: each source with its length before it, and zeros after. Each
// begins wide(e) bytes after the one before and has room for whole runs of
// 64 (see addSum).
func layOut(all []byte, src [][]byte, e int) [][]byte {
	stride := wide(e)
	syms := make([][]byte, len(src))
	for i, s := range src {
		sym := all[i*stride : i*stride+e : (i+1)*stride]
		binary.BigEndian.PutUint16(sym, uint16(len(s)))
		n := copy(sym[symLenHdr:], s)
		clear(sym[symLenHdr+n:])
		syms[i] = sym
	}
	return syms
}

// NewBlock lays the sources out, or keeps them: they are not to change
// while it is in use.
func NewBlock(src [][]byte) *Block {
	b := &Block{k: len(src), e: symbolSize(src)}
	if best != nil && best.group > 0 {
		if lens, rest := lengths(src, b.e); !rest {
			b.src, b.lens = src, lens
			return b
		}
	}
	b.syms = padded(src, b.e)
	return b
}

// Source is source i of the block, as it was given.
func (b *Block) Source(i int) []byte {
	if b.syms == nil {
		return b.src[i]
	}
	return b.syms[i][symLenHdr:][:binary.BigEndian.Uint16(b.syms[i])]
}

// Copied says the block has the sources' bytes in memory of its own: they may
// change.
func (b *Block) Copied() bool { return b.syms != nil }

// K is the number of sources.
func (b *Block) K() int { return b.k }

// E is the size of a repair symbol: the longest source and its length.
func (b *Block) E() int { return b.e }

// Repair makes repair r of the block: the seed of its coefficients, which
// goes with it, and the symbol. Repairs of different r are different
// equations (but for a clash of seeds, one in four thousand million).
func (b *Block) Repair(r int) (seed uint32, coded []byte) {
	rep := b.Repairs(r, 1)[0]
	return rep.Seed, slices.Clone(rep.Coded)
}

// Repairs makes repairs r0 to r0+n-1 of the block, as Repair makes each, at
// once: each source is read once for as many of them as the kernel adds it
// into together (Together). They stand until the next are made, in their place.
func (b *Block) Repairs(r0, n int) []Repair {
	stride := wide(b.e)
	if n > len(b.reps) {
		b.reps, b.rows, b.buf = make([]Repair, n), make([][]byte, 2*n), wideBuf(n*stride)
	} else {
		clear(b.buf[:n*stride]) // the kernels add to what is there
	}
	reps, buf := b.reps[:n], b.buf
	dsts, cs := b.rows[:n:n], b.rows[n:2*n]
	coeffs := scratch(n * b.k)
	defer coeffs.release()
	for i := range reps {
		seed := RepairSeed(0, r0+i)
		dsts[i], cs[i] = buf[i*stride:][:b.e:stride], coeffs.b[i*b.k:][:b.k]
		fillCoeffsMixed(cs[i], seed)
		reps[i] = Repair{Seed: seed, Coded: dsts[i]}
	}
	if b.syms != nil {
		addSum(dsts, b.syms, cs)
	}
	for _, l := range b.lens {
		sumBy(dsts, b.src, cs, wide(l+symLenHdr), l)
	}
	return reps
}

// Together is how many repairs of a Block are best made at once: as many as
// the kernel adds a source into at once (four cost about what two made one
// by one do), else one.
func Together() int {
	if best != nil && best.group > 0 {
		return best.group
	}
	return 1
}
