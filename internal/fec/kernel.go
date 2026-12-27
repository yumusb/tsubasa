// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

// A kernel multiplies a run of bytes by one coefficient with the processor's
// vector instructions. There are six: on amd64 GFNI at 512 bits and at 256,
// AVX2, and SSSE3 for every processor without it; on arm64 NEON, with and
// without the three-way exclusive-or of the SHA-3 instructions. A processor
// of another kind uses the table of products in Go, which is what the kernels
// are checked against, coefficient by coefficient. Apple's processors add a
// seventh, with their matrix unit for many sources (amx_arm64.go).
//
// Both functions take slices of equal length, a multiple of block and not
// empty (a kernel whose block is 1 takes any length). mulAdd does
// dst[i] ^= c*src[i]; mul does dst[i] = c*src[i], and dst may be src.
type kernel struct {
	name   string
	block  int  // a power of two
	tail   bool // mulAdd takes any length from block up
	usable bool
	why    string // when not usable: what the processor lacks
	mulAdd func(dst, src []byte, c byte)
	mul    func(dst, src []byte, c byte)
	// group, where not 0, says the kernel adds every source into one, two or
	// group destinations at once, over whole runs of 64 bytes (sumRuns).
	group int
	// lone says that pays for a single source as well.
	lone bool
	// coeffs says coeffsWide makes coefficients (fillCoeffsMixed).
	coeffs bool
	// many, where there is one, is what sumRuns has add from sources and more
	// into three destinations (amx_arm64.go).
	many func(dsts, srcs, coeffs [][]byte, at, n int)
	from int
}

// best is the kernel in use: the first usable one of this architecture's, or
// none.
var best = func() *kernel {
	for i := range kernels {
		if kernels[i].usable {
			return &kernels[i]
		}
	}
	return nil
}()

// Kernel names what multiplies symbols by coefficients on this processor.
func Kernel() string {
	if best == nil {
		return "table"
	}
	return best.name
}

// nibbles[c] is two tables of sixteen products of c: by the values a low half
// of a byte can take, and by those of a high half. A byte's product is the
// sum of the two, which a processor that shuffles bytes by a table (PSHUFB,
// TBL) finds sixteen or thirty-two at a time.
var nibbles = func() *[256][32]byte {
	var t [256][32]byte
	for c := 0; c < 256; c++ {
		for x := 0; x < 16; x++ {
			t[c][x] = gmul(byte(c), byte(x))
			t[c][16+x] = gmul(byte(c), byte(x<<4))
		}
	}
	return &t
}()
