// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package fec is tsubasa's forward-error-correction core: a generation-based
// random linear code over GF(256). Source datagrams are sent verbatim
// (systematic -- zero decode cost when nothing is lost); a tunable number of
// repair symbols per generation lets the receiver reconstruct losses, including
// bursts, without a retransmit round trip. This is the loss-resilience half of
// "a good experience even on a bad line"; the redundancy ratio is meant to be
// driven by the measured loss rate.
//
// GF(256) uses the primitive polynomial 0x11D (x^8+x^4+x^3+x^2+1), the same
// field as Reed-Solomon. The two operations the code spends its time in --
// a symbol times a coefficient, added to another or in place -- go through a
// table of products, and on processors that have them through vector
// instructions (kernel.go).
package fec

import (
	"encoding/binary"
	"sync"
	"unsafe"
)

// The field's tables. They are initialised as variables, not in an init
// function: the tables the kernels use are made from them, and a variable is
// initialised after those it is made from, whatever file it stands in.
var gfExp, gfLog = func() (exp [512]byte, log [256]byte) {
	x := 1
	for i := 0; i < 255; i++ {
		exp[i] = byte(x)
		log[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		exp[i] = exp[i-255]
	}
	return exp, log
}()

// gfMul[c][x] is c times x: a symbol is multiplied by a coefficient with one
// row of it, a lookup a byte and no branch.
var gfMul = func() *[256][256]byte {
	var t [256][256]byte
	for c := 1; c < 256; c++ {
		for x := 1; x < 256; x++ {
			t[c][x] = gfExp[int(gfLog[c])+int(gfLog[x])]
		}
	}
	return &t
}()

func gmul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

// ginv returns 1/a in GF(256); a must be non-zero.
func ginv(a byte) byte { return gfExp[255-int(gfLog[a])] }

// addMul does dst[i] ^= src[i]*c over GF(256), element-wise. dst and src must be
// the same length.
func addMul(dst, src []byte, c byte) {
	if c == 0 {
		return
	}
	src = src[:len(dst)]
	n := 0
	if k := best; k != nil && len(dst) >= k.block {
		if n = len(dst); !k.tail {
			n &^= k.block - 1
		}
		k.mulAdd(dst[:n], src[:n], c)
	}
	row := &gfMul[c]
	for i := n; i < len(dst); i++ {
		dst[i] ^= row[src[i]]
	}
}

// addSum does dsts[j] ^= coeffs[j][i]*srcs[i] over GF(256) for every
// destination j and source i: the destinations of one length, the sources at
// least as long, and all of them with room for whole runs of 64 bytes (laid
// out by wideBuf and layOut), which a kernel that has sum reads and writes up
// to. It adds every source, read once, into as many destinations at once as
// the kernel takes.
func addSum(dsts, srcs, coeffs [][]byte) {
	if len(dsts) == 0 || len(dsts[0]) == 0 || len(srcs) == 0 {
		return
	}
	if k := best; k == nil || k.group == 0 {
		for j, d := range dsts {
			for i, s := range srcs {
				addMul(d, s[:len(d)], coeffs[j][i])
			}
		}
		return
	}
	sumBy(dsts, srcs, coeffs, wide(len(dsts[0])), 0)
}

// sumBy hands the destinations to the kernel that has sum as many at a time
// as it takes (group), else two or one, cut to n bytes: the sources laid out
// where l is 0, else those of length l among them where they are, each taken
// as the symbol layOut would make of it, and the rest passed over (n is then
// wide(l+symLenHdr), and the coefficients are of every source).
func sumBy(dsts, srcs, coeffs [][]byte, n, l int) {
	var group [4][]byte
	for len(dsts) > 0 {
		r := 1
		if g := best.group; len(dsts) >= g {
			r = g
		} else if len(dsts) >= 2 {
			r = 2
		}
		for j := 0; j < r; j++ {
			group[j] = dsts[j][:n]
		}
		sumRuns(group[:r], srcs, coeffs[:r], l)
		dsts, coeffs = dsts[r:], coeffs[r:]
	}
}

// wide is n rounded up to whole runs of 64 bytes.
func wide(n int) int { return (n + 63) &^ 63 }

// scratchPool keeps the room rebuilding lays the arrived sources out in.
var scratchPool sync.Pool

type scratchBuf struct {
	raw []byte
	b   []byte // n bytes of raw, the first at a multiple of 64
}

// scratch is n bytes of room, as wideBuf gives, kept for the next taker
// once released.
func scratch(n int) *scratchBuf {
	sb, _ := scratchPool.Get().(*scratchBuf)
	if sb == nil || cap(sb.raw) < n+63 {
		sb = &scratchBuf{raw: make([]byte, n+63)}
	}
	off := int(-uintptr(unsafe.Pointer(unsafe.SliceData(sb.raw))) & 63)
	sb.b = sb.raw[off : off+n]
	return sb
}

func (sb *scratchBuf) release() { scratchPool.Put(sb) }

// wideBuf is n bytes with room for whole runs of 64 after them, the first at
// an address that is a multiple of 64.
func wideBuf(n int) []byte {
	b := make([]byte, wide(n)+63)
	off := int(-uintptr(unsafe.Pointer(unsafe.SliceData(b))) & 63)
	return b[off : off+n : off+wide(n)]
}

// scale does v[i] *= c over GF(256), in place.
func scale(v []byte, c byte) {
	if c == 1 {
		return
	}
	if c == 0 {
		clear(v)
		return
	}
	n := 0
	if k := best; k != nil && len(v) >= k.block {
		n = len(v) &^ (k.block - 1)
		k.mul(v[:n], v[:n], c)
	}
	row := &gfMul[c]
	for i := n; i < len(v); i++ {
		v[i] = row[v[i]]
	}
}

// fillCoeffs writes len(dst) non-zero GF(256) coefficients into dst, derived
// deterministically from seed. Encoder and decoder call this with the same
// (seed, len(dst), mixed), so repair coefficients need not be transmitted.
//
// xorshift is linear over GF(2): the coefficients of seeds a^b are those of a
// plus those of b, byte by byte -- which is addition in GF(256). Repairs whose
// seeds are dependent over GF(2) are dependent equations, and no more than 33
// seeds can be independent: a generation that needs more repairs than that
// never decodes, and one that needs a score of them decodes only if its seeds
// happen to be independent. Seeds spread by a hash (repairSeed) make the
// latter likely; mixed (splitmix64), which peers must agree to use, removes
// the limit.
func fillCoeffs(dst []byte, seed uint32, mixed bool) {
	if mixed {
		fillCoeffsMixed(dst, seed)
		return
	}
	s := uint64(seed)<<1 | 1
	for i := range dst {
		s ^= s << 13
		s ^= s >> 7
		s ^= s << 17
		c := byte(s)
		if c == 0 {
			c = 1
		}
		dst[i] = c
	}
}

// fillCoeffsMixed writes len(dst) non-zero coefficients through splitmix64,
// whose multiplications make them no linear function of the seed: repairs
// behave as random equations, as many as a generation needs.
func fillCoeffsMixed(dst []byte, seed uint32) {
	const lo7 = 0x7f7f7f7f7f7f7f7f
	x := uint64(seed) * 0x9e3779b97f4a7c15
	if k := best; k != nil && k.coeffs && len(dst) > 0 {
		coeffsWide(dst, x)
		return
	}
	for i := 0; i < len(dst); i += 8 {
		x += 0x9e3779b97f4a7c15
		z := x
		z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
		z = (z ^ z>>27) * 0x94d049bb133111eb
		z ^= z >> 31
		zero := ^((z&lo7 + lo7) | z | lo7) // the top bit of each byte that is 0
		v := z | zero>>7
		if i+8 <= len(dst) {
			binary.LittleEndian.PutUint64(dst[i:], v)
		} else {
			for j := i; j < len(dst); j++ {
				dst[j] = byte(v)
				v >>= 8
			}
		}
	}
}

// genCoeffsMixed derives n non-zero coefficients through splitmix64.
func genCoeffsMixed(seed uint32, n int) []byte {
	out := make([]byte, (n+7)&^7)
	fillCoeffsMixed(out, seed)
	return out[:n]
}

// coeffsFor returns the coefficient row of a repair under either scheme.
func coeffsFor(seed uint32, n int, mixed bool) []byte {
	out := make([]byte, n)
	fillCoeffs(out, seed, mixed)
	return out
}
