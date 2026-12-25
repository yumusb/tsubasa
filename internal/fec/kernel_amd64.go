// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build amd64 && !purego

package fec

import (
	"sync"
	"unsafe"

	"golang.org/x/sys/cpu"
)

// The processor's own report of what it has (leaf 7 of CPUID): x/sys/cpu
// reports GFNI only together with AVX-512, and the 256-bit form needs AVX
// alone.
func cpuid7() (ebx, ecx, edx uint32)

//go:noescape
func mulAddSSSE3(tab *[32]byte, dst, src *byte, n int)

//go:noescape
func mulSSSE3(tab *[32]byte, dst, src *byte, n int)

//go:noescape
func mulAddAVX2(tab *[32]byte, dst, src *byte, n int)

//go:noescape
func mulAVX2(tab *[32]byte, dst, src *byte, n int)

//go:noescape
func mulAddGFNI512(m uint64, dst, src *byte, n int)

//go:noescape
func mulGFNI512(m uint64, dst, src *byte, n int)

//go:generate go run gen_sum.go

//go:noescape
func sumGFNI512(dst *byte, n int, srcs *[]byte, nsrc int, c0 *byte, tab *[256]uint64)

//go:noescape
func sum2GFNI512(dst0, dst1 *byte, n int, srcs *[]byte, nsrc int, c0, c1 *byte, tab *[256]uint64)

//go:noescape
func sum4GFNI512(dst0, dst1, dst2, dst3 *byte, n int, srcs *[]byte, nsrc int, c0, c1, c2, c3 *byte, tab *[256]uint64)

//go:noescape
func sumInGFNI512(dst *byte, n int, srcs *[]byte, nsrc int, c0 *byte, tab *[256]uint64, l int)

//go:noescape
func sumIn2GFNI512(dst0, dst1 *byte, n int, srcs *[]byte, nsrc int, c0, c1 *byte, tab *[256]uint64, l int)

//go:noescape
func sumIn4GFNI512(dst0, dst1, dst2, dst3 *byte, n int, srcs *[]byte, nsrc int, c0, c1, c2, c3 *byte, tab *[256]uint64, l int)

//go:generate go run gen_sum256.go

//go:noescape
func sum2GFNI(dsts *[4]*byte, n int, srcs **byte, k int, coef *byte, tab *[256]uint64)

//go:noescape
func sum4GFNI(dsts *[4]*byte, n int, srcs **byte, k int, coef *byte, tab *[256]uint64)

//go:noescape
func sum2AVX2(dsts *[4]*byte, n int, srcs **byte, k int, coef *byte, tab *[256][32]byte)

//go:noescape
func sum4AVX2(dsts *[4]*byte, n int, srcs **byte, k int, coef *byte, tab *[256][32]byte)

//go:noescape
func coeffs512(dst *byte, n int, x uint64)

//go:noescape
func mulAddGFNI(m uint64, dst, src *byte, n int)

//go:noescape
func mulGFNI(m uint64, dst, src *byte, n int)

// affine[c] is multiplication by c as GF2P8AFFINEQB takes it: eight rows of
// eight bits, the row for bit i of the product in byte 7-i, its bit j set
// when bit i of c times 2^j is. (The instruction's own multiply, GF2P8MULB,
// is in another field: AES's, 0x11B.)
var affine = func() *[256]uint64 {
	var t [256]uint64
	for c := 0; c < 256; c++ {
		var m uint64
		for i := 0; i < 8; i++ {
			var row uint64
			for j := 0; j < 8; j++ {
				if gmul(byte(c), 1<<j)>>i&1 == 1 {
					row |= 1 << j
				}
			}
			m |= row << (8 * (7 - i))
		}
		t[c] = m
	}
	return &t
}()

// sumRuns adds every source into the one, two or four destinations, of
// whole runs of 64 bytes, each times its coefficient in the destination's
// row: laid out where l is 0, else those of length l where they are (sumBy).
func sumRuns(dsts, srcs, coeffs [][]byte, l int) {
	if best.block == 32 {
		sumRuns256(dsts, srcs, coeffs, l)
		return
	}
	d := func(j int) *byte { return unsafe.SliceData(dsts[j]) }
	c := func(j int) *byte { return unsafe.SliceData(coeffs[j]) }
	n, s, k := len(dsts[0])/64, unsafe.SliceData(srcs), len(srcs)
	switch {
	case l == 0 && len(dsts) == 1:
		sumGFNI512(d(0), n, s, k, c(0), affine)
	case l == 0 && len(dsts) == 2:
		sum2GFNI512(d(0), d(1), n, s, k, c(0), c(1), affine)
	case l == 0:
		sum4GFNI512(d(0), d(1), d(2), d(3), n, s, k, c(0), c(1), c(2), c(3), affine)
	case len(dsts) == 1:
		sumInGFNI512(d(0), n, s, k, c(0), affine, l)
	case len(dsts) == 2:
		sumIn2GFNI512(d(0), d(1), n, s, k, c(0), c(1), affine, l)
	default:
		sumIn4GFNI512(d(0), d(1), d(2), d(3), n, s, k, c(0), c(1), c(2), c(3), affine, l)
	}
}

// sumRoom is where sumRuns256 gathers the sources it adds, and of each the
// coefficients in four bytes.
type sumRoom struct {
	src  []*byte
	coef []byte
}

// sumAhead is how many sources on the 256-bit kernels fetch: so many more addresses follow
// the last one's.
const sumAhead = 8

var sumPool = sync.Pool{New: func() any { return new(sumRoom) }}

// sumRuns256 is sumRuns in 256-bit registers, without masks: where l is not 0
// the first two bytes of every symbol are the same length, one product for
// all of them, and what follows is added from the sources as they are.
func sumRuns256(dsts, srcs, coeffs [][]byte, l int) {
	n, at := len(dsts[0]), 0
	if l > 0 {
		n, at = l, symLenHdr
	}
	length := func(d []byte, c byte) { // c: the coefficients of those added into d, added up
		if l > 0 {
			d[0] ^= gfMul[c][byte(l>>8)]
			d[1] ^= gfMul[c][byte(l)]
		}
	}
	if len(dsts) == 1 || len(srcs) < 3 || n < 32 { // reading each once for all of them saves nothing
		for j, d := range dsts {
			c := byte(0)
			for i, s := range srcs {
				if l == 0 || len(s) == l {
					c ^= coeffs[j][i]
					addMul(d[at:at+n], s[:n], coeffs[j][i])
				}
			}
			length(d, c)
		}
		return
	}
	room := sumPool.Get().(*sumRoom)
	src, coef := room.src[:0], room.coef[:0]
	var all [4]byte
	for i, s := range srcs {
		if l > 0 && len(s) != l {
			continue
		}
		var c [4]byte
		for j := range dsts {
			c[j] = coeffs[j][i]
			all[j] ^= c[j]
		}
		src, coef = append(src, unsafe.SliceData(s)), append(coef, c[:]...)
	}
	if k := len(src); k > 0 {
		var to [4]*byte
		for j, d := range dsts {
			length(d, all[j])
			to[j] = unsafe.SliceData(d[at:])
		}
		for range sumAhead {
			src = append(src, src[0])
		}
		s, c := unsafe.SliceData(src), unsafe.SliceData(coef)
		switch gfni, four := best.name == "gfni", len(dsts) == 4; {
		case gfni && four:
			sum4GFNI(&to, n, s, k, c, affine)
		case gfni:
			sum2GFNI(&to, n, s, k, c, affine)
		case four:
			sum4AVX2(&to, n, s, k, c, nibbles)
		default:
			sum2AVX2(&to, n, s, k, c, nibbles)
		}
	}
	clear(src)
	room.src, room.coef = src, coef
	sumPool.Put(room)
}

// coeffsWide makes the coefficients of fillCoeffsMixed, dst not empty, from x,
// the seed spread.
func coeffsWide(dst []byte, x uint64) { coeffs512(unsafe.SliceData(dst), len(dst), x) }

var kernels = func() []kernel {
	// x/sys/cpu reports AVX2 only where the system keeps the wide registers
	// across switches of thread, which the 256-bit GFNI form needs as well.
	_, ecx, _ := cpuid7()
	gfni := ecx>>8&1 == 1
	// The 512-bit form wants AVX-512 with byte masks (for the last bytes of a
	// run, which it does itself) and BMI2 (to make the mask). Every processor
	// with GFNI and AVX-512 has both, and none of them slows its clock for
	// 512-bit instructions as light as these, as the first AVX-512
	// processors did -- which have no GFNI, and use the avx2 kernel.
	wide := cpu.X86.HasAVX512F && cpu.X86.HasAVX512BW && cpu.X86.HasAVX512DQ && cpu.X86.HasAVX512GFNI && cpu.X86.HasBMI2
	ks := []kernel{
		{name: "gfni512", block: 1, usable: wide, why: "no GFNI with AVX-512",
			mulAdd: func(dst, src []byte, c byte) {
				mulAddGFNI512(affine[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
			},
			mul: func(dst, src []byte, c byte) {
				mulGFNI512(affine[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
			},
			group: 4, lone: true, coeffs: true},
		{name: "gfni", block: 32, tail: true, usable: cpu.X86.HasAVX2 && gfni, why: "no GFNI with AVX2",
			mulAdd: func(dst, src []byte, c byte) {
				mulAddGFNI(affine[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
			},
			mul: func(dst, src []byte, c byte) {
				mulGFNI(affine[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
			},
			group: 4},
		{name: "avx2", block: 32, tail: true, usable: cpu.X86.HasAVX2, why: "no AVX2",
			mulAdd: func(dst, src []byte, c byte) {
				mulAddAVX2(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
			},
			mul: func(dst, src []byte, c byte) {
				mulAVX2(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
			},
			group: 4},
		{name: "ssse3", block: 16, tail: true, usable: cpu.X86.HasSSSE3, why: "no SSSE3",
			mulAdd: func(dst, src []byte, c byte) {
				mulAddSSSE3(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
			},
			mul: func(dst, src []byte, c byte) {
				mulSSSE3(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
			}},
	}
	return ks
}()
