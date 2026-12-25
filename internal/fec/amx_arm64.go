// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin && !ios && !purego

package fec

import (
	"math/bits"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/cpu"
)

// AMX is the matrix unit of Apple's processors, which Apple neither documents
// nor supports; its instructions are as corsix/amx describes them. It has no
// exclusive-or, but one of its integer outer products counts the bits each
// lane of an X register shares with each lane of a Y register and adds the
// counts up (matint, ALU mode 9: z[j][i] += popcount(^(x[i] ^ y[j]))), and a
// product over GF(2) is the parity of the bits two vectors share.
//
// Multiplication by c is an 8x8 matrix over GF(2). X is 64 bytes of a source
// as it lies: lane i is positions 2i and 2i+1. A Y lane holds row t of the
// matrix of a coefficient in one byte and zero in the other, rows for the
// even positions in one set of lanes and for the odd in another, and one lane
// is zero in both: its row of Z counts the zero bits of each column over all
// the sources, 16n-P. Every other row starts at its own ones |A| and gains
// 16-|x^y| a source, 16n-P+2S in all, S the bits x and a share: the row less
// the count is 2S, and S's lowest bit is the repair's.
//
// Z holds 64 rows of 32 columns: for three repairs, 64 positions at a time
// (eight rows a repair for the even positions and eight for the odd, and the
// count) with two Y vectors a source; for one, 128 with one. Z is stored a
// block at a time and read after the last: reading it sooner waits for AMX.
//
//go:noescape
func amxSum(dsts *[3]*byte, r, nb int, src **byte, k int, coef, ys, corr, head, tail, z, rows, ones, idx *byte, shift, l int)

// Whether the processor runs AMX is found by running it: with SIGILL caught
// for the moment (sigaction, through libSystem as x/sys/unix calls it), an
// instruction it does not have is stepped over and noted. Go's own handler
// would end the program.
//
//go:cgo_import_dynamic libc_sigaction sigaction "/usr/lib/libSystem.B.dylib"

//go:linkname syscall_rawSyscall syscall.rawSyscall
func syscall_rawSyscall(fn, a1, a2, a3 uintptr) (r1, r2 uintptr, err syscall.Errno)

var libc_sigaction_trampoline_addr uintptr

// amxTry sets AMX up and clears it; udfTry runs an undefined instruction.
// Each reports whether nothing was stepped over.
func amxTry() bool
func udfTry() bool

// amxIllAddr is the SIGILL handler: it steps the instruction over and sets
// amxFaulted.
func amxIllAddr() uintptr

var amxFaulted uint32

// withIllCaught runs try with SIGILL caught on its thread.
func withIllCaught(try func() bool) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	type sigaction struct {
		handler uintptr
		mask    uint32
		flags   int32
	}
	const sigill, saOnstack, saSiginfo = 4, 0x1, 0x40
	act, old := sigaction{handler: amxIllAddr(), flags: saOnstack | saSiginfo}, sigaction{}
	if _, _, e := syscall_rawSyscall(libc_sigaction_trampoline_addr, sigill, uintptr(unsafe.Pointer(&act)), uintptr(unsafe.Pointer(&old))); e != 0 {
		return false
	}
	ok := try()
	syscall_rawSyscall(libc_sigaction_trampoline_addr, sigill, uintptr(unsafe.Pointer(&old)), 0)
	return ok
}

func amxKernels() []kernel {
	mulAdd := mulAddNEON
	if cpu.ARM64.HasSHA3 {
		mulAdd = mulAddEOR3
	}
	return []kernel{{name: "amx", block: 16, tail: true, usable: withIllCaught(amxTry), why: "no AMX",
		mulAdd: func(dst, src []byte, c byte) {
			mulAdd(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
		},
		mul: func(dst, src []byte, c byte) {
			mulNEON(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
		},
		group: 3}}
}

// amxRows[c] is c's matrix as Y lanes: row t in the low byte of lane t, then
// in the high byte. amxOnes[c] is the ones of each row.
var amxRows, amxOnes = func() (*[256][32]byte, *[256][8]byte) {
	var rows [256][32]byte
	var ones [256][8]byte
	for c := 0; c < 256; c++ {
		for t := 0; t < 8; t++ {
			var row byte
			for b := 0; b < 8; b++ {
				row |= gmul(byte(c), 1<<b) >> t & 1 << b
			}
			rows[c][2*t] = row
			rows[c][16+2*t+1] = row
			ones[c][t] = byte(bits.OnesCount8(row))
		}
	}
	return &rows, &ones
}()

// amxMin is the fewest sources AMX is given: with fewer, NEON a source at a
// time is as quick (measured on an M1).
const amxMin = 16

type amxRoom struct {
	raw  []byte
	src  []*byte
	coef []byte
}

var amxPool = sync.Pool{New: func() any { return new(amxRoom) }}

// sumRuns adds every source into the one, two or three destinations, of
// whole runs of 64 bytes, each times its coefficient in the destination's
// row: laid out where l is 0, else those of length l where they are (sumBy).
func sumRuns(dsts, srcs, coeffs [][]byte, l int) {
	room := amxPool.Get().(*amxRoom)
	defer amxPool.Put(room)
	r, n := len(dsts), len(dsts[0])
	src, coef := room.src[:0], room.coef[:0]
	for i, s := range srcs {
		if l > 0 && len(s) != l {
			continue
		}
		src = append(src, unsafe.SliceData(s))
		coef = append(coef, coeffs[0][i], 0, 0, 0)
		for j := 1; j < r; j++ {
			coef[len(coef)-4+j] = coeffs[j][i]
		}
	}
	room.src, room.coef = src[:0], coef[:0]
	defer clear(src)
	k := len(src)
	if k == 0 {
		return
	}
	if k < amxMin || l > 0 && l < 64 { // the start and end of each could not be read whole
		for j, d := range dsts {
			for i, s := range srcs {
				c := coeffs[j][i]
				switch {
				case l == 0:
					addMul(d, s[:n], c)
				case len(s) == l:
					d[0] ^= gmul(c, byte(l>>8))
					d[1] ^= gmul(c, byte(l))
					addMul(d[symLenHdr:symLenHdr+l], s, c)
				}
			}
		}
		return
	}
	nb := n / 64
	ysz, zsz := k*128, nb*4096
	if r == 1 {
		ysz, zsz = (k*64+127)&^127, (nb+1)/2*4096 // Z is stored in pairs of rows: 128 bytes aligned
	}
	size := ysz + 128 + 256 + zsz
	if l > 0 {
		size += 2 * k * 64
	}
	if cap(room.raw) < size+127 {
		room.raw = make([]byte, size+127)
	}
	off := int(-uintptr(unsafe.Pointer(unsafe.SliceData(room.raw))) & 127)
	buf := room.raw[off : off+size]
	at := func(o int) *byte { return &buf[o] }
	ys, corr, idx, z := at(0), at(ysz), at(ysz+128), at(ysz+384)
	var head, tail *byte
	shift := 0
	if l > 0 {
		// Block 0 is the length, then the start; the last block, the end of
		// the source (read from its last 64 bytes), then zeros: shuffled
		// into place by these indices (TBL makes 0 of any past 63).
		head, tail, shift = at(ysz+384+zsz), at(ysz+384+zsz+k*64), symLenHdr
		ix := buf[ysz+128 : ysz+384]
		ix[0], ix[1] = 0xff, 0xff
		for i := 2; i < 64; i++ {
			ix[i] = byte(i - 2)
		}
		end := 64*(nb-1) + 62 - l
		for i := 0; i < 64; i++ {
			ix[64+i] = byte(min(i+end, 0xff))
		}
		clear(ix[128:144])
		ix[128], ix[129] = byte(l>>8), byte(l)
	}
	var d [3]*byte
	for j := range dsts {
		d[j] = unsafe.SliceData(dsts[j])
	}
	amxSum(&d, r, nb, unsafe.SliceData(src), k, unsafe.SliceData(coef), ys, corr, head, tail, z,
		&amxRows[0][0], &amxOnes[0][0], idx, shift, l)
}
