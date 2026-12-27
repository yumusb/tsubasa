// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build arm64 && !purego

package fec

import (
	"encoding/binary"
	"sync"
	"unsafe"

	"golang.org/x/sys/cpu"
)

//go:noescape
func mulAddEOR3(tab *[32]byte, dst, src *byte, n int)

//go:noescape
func mulAddNEON(tab *[32]byte, dst, src *byte, n int)

//go:noescape
func mulNEON(tab *[32]byte, dst, src *byte, n int)

//go:generate go run gen_sumarm64.go

// sum1 adds the first n bytes, no fewer than 128, of up to 32 sources, each
// times its coefficient, to dst, and sum2, 64 and up, to two destinations at
// once, each with coefficients of its own.
//
//go:noescape
func sum1(dst *byte, srcs *[]byte, coefs *byte, k, n int)

//go:noescape
func sum2(dst1, dst2 *byte, srcs *[]byte, coefs1, coefs2 *byte, k, n int)

// Every arm64 processor has NEON. Those with the SHA-3 instructions (Apple's
// since the A13 and M1, Arm's Neoverse V1 and N2 and later) add three values
// in one instruction, EOR3, where the sum of the two halves' products and
// what was there takes NEON two. They also add many sources at once, by PMULL,
// and Apple's by AMX where that is faster (amx_arm64.go), on macOS. Of the
// others none has been measured, and the manual of the Neoverse N1 has it do
// half of those multiplications at half the rate.
var kernels = append(amxKernels(), []kernel{
	{name: "neon-pmull", block: 16, tail: true, usable: cpu.ARM64.HasSHA3, why: "no SHA-3 instructions",
		mulAdd: func(dst, src []byte, c byte) {
			mulAddEOR3(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
		},
		mul: func(dst, src []byte, c byte) {
			mulNEON(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
		},
		group: 4},
	{name: "neon", block: 16, tail: true, usable: true,
		mulAdd: func(dst, src []byte, c byte) {
			mulAddNEON(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
		},
		mul: func(dst, src []byte, c byte) {
			mulNEON(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
		}},
}...)

// coeffsWide is not called: no kernel here has coeffs.
func coeffsWide(dst []byte, x uint64) { panic("fec: no kernel makes coefficients") }

// sumRoom is the sources that sumRuns adds and their coefficients, where those
// are not all.
type sumRoom struct {
	src  [][]byte
	coef [4][]byte
}

var sumPool = sync.Pool{New: func() any { return new(sumRoom) }}

// sumRuns adds every source into the destinations, no more than four, of whole
// runs of 64 bytes, each times its coefficient in the destination's row: laid
// out where l is 0, else those of length l where they are (sumBy).
func sumRuns(dsts, srcs, coeffs [][]byte, l int) {
	n, at, k := len(dsts[0]), 0, len(srcs)
	if l > 0 {
		n, at, k = l, symLenHdr, 0
		for _, s := range srcs {
			if len(s) == l {
				k++
			}
		}
	}
	if k < len(srcs) {
		room := sumPool.Get().(*sumRoom)
		defer sumPool.Put(room)
		src := room.src[:0]
		for j := range dsts {
			room.coef[j] = room.coef[j][:0]
		}
		for i, s := range srcs {
			if len(s) == l {
				src = append(src, s)
				for j := range dsts {
					room.coef[j] = append(room.coef[j], coeffs[j][i])
				}
			}
		}
		defer clear(src)
		room.src, srcs, coeffs = src, src, room.coef[:]
	}
	if l > 0 { // the first two bytes of each symbol are the same length: one product for all of them
		for j, d := range dsts {
			c := added(coeffs[j][:k])
			d[0] ^= gfMul[c][byte(l>>8)]
			d[1] ^= gfMul[c][byte(l)]
		}
	}
	if best.many != nil && len(dsts) == 3 && k >= best.from && n >= 64 {
		best.many(dsts, srcs, coeffs, at, n)
	} else {
		sumPMULL(dsts, srcs, coeffs, at, n)
	}
}

// sumPMULL adds n bytes of each source, times their coefficients, to the
// destinations from byte at on.
func sumPMULL(dsts, srcs, coeffs [][]byte, at, n int) {
	k := len(srcs)
	for len(dsts) > 0 {
		r, step := 1, 128
		if len(dsts) > 1 {
			r, step = 2, 64
		}
		// Few sources, or much done twice at the end, go one by one as fast.
		if whole := (n + step - 1) &^ (step - 1); k < 5 || n < step || 3*whole > 4*n {
			for j, d := range dsts[:r] {
				for i, s := range srcs {
					addMul(d[at:at+n], s[:n], coeffs[j][i])
				}
			}
		} else {
			for i, runs := 0, (k+31)/32; runs > 0; runs-- {
				m := (k - i + runs - 1) / runs
				if r == 2 {
					sum2(&dsts[0][at], &dsts[1][at], &srcs[i], &coeffs[0][i], &coeffs[1][i], m, n)
				} else {
					sum1(&dsts[0][at], &srcs[i], &coeffs[0][i], m, n)
				}
				i += m
			}
		}
		dsts, coeffs = dsts[r:], coeffs[r:]
	}
}

// added is the sum of all bytes of b.
func added(b []byte) byte {
	x := uint64(0)
	for ; len(b) >= 8; b = b[8:] {
		x ^= binary.NativeEndian.Uint64(b)
	}
	x ^= x >> 32
	x ^= x >> 16
	x ^= x >> 8
	for _, c := range b {
		x ^= uint64(c)
	}
	return byte(x)
}
