// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin && !ios && !purego

package fec

import (
	"math"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// AMX is the matrix unit of Apple's processors, which Apple neither documents
// nor supports; its instructions are as corsix/amx describes them. It has no
// exclusive-or, but one of its integer outer products counts the bits each
// lane of an X register shares with each lane of a Y register and adds the
// counts up (matint, ALU mode 9: z[j][i] += popcount(^(x[i] ^ y[j]))), and a
// product over GF(2) is the parity of the bits two vectors share.
//
// Multiplication by c is an 8x8 matrix over GF(2). X is 64 bytes of a source
// as it lies: lane i is positions 2i and 2i+1. Lane 8r+t of Y is row t of the
// matrix of repair r's coefficient, in the byte for the even positions, with
// zero in the other: from a byte earlier on, the same Y has it the other way
// round. So two outer products do 64 bytes of a source for three repairs, the
// first into rows 2j of Z and the second into rows 2j+1.
//
// With P the ones of a column over all sources so far, A those of the row and
// S the bits that they share, a row is -P-A+2S modulo a power of two. Lane 24
// of Y is zero: its row is -P. That gives the parity of S from bit 1 of the
// others (amxPack). Rows are never cleared, as that would have the unit wait:
// what a block adds is what its bits differ in from those of the last.
//
// The processor must not read what AMX is reading, or for each line it waits
// until the unit has done all it was given. It reads the sources no more once
// this has begun, and the planes when it is over.
//
// amxCount does n bytes, 64 and up, of k sources; planes gets for each block
// of 64 eight times 64 bytes for each repair, whose lowest bits are the bits t
// of the repair, and 64 of -P; ones, eight for each repair, A.
//
//go:noescape
func amxCount(planes, ones *byte, srcs *[]byte, coefs *[3]*byte, k, n int, rows *[8]byte, ys *byte)

// amxPack adds a repair, whose planes are at planes, to dst.
//
//go:noescape
func amxPack(dst, planes, zeros, ones *byte, n int)

const amxBlock = 3*512 + 128 // the planes of 64 bytes

// amxRows[c] is c's matrix, a row a byte.
var amxRows = func() *[256][8]byte {
	var rows [256][8]byte
	for c := range rows {
		for b := range 8 {
			for t, p := 0, gmul(byte(c), 1<<b); t < 8; t++ {
				rows[c][t] |= p >> t & 1 << b
			}
		}
	}
	return &rows
}()

var amxPool = sync.Pool{New: func() any { return new([]byte) }}

// sumAMX adds the sources, n bytes of each, times their coefficients to three
// destinations from byte at on.
func sumAMX(dsts, srcs, coeffs [][]byte, at, n int) {
	room := amxPool.Get().(*[]byte)
	defer amxPool.Put(room)
	ys := (64*len(srcs) + 127) &^ 127
	if size := ys + wide(n)/64*amxBlock + 127; len(*room) < size {
		*room = make([]byte, size)
	}
	b := (*room)[-uintptr(unsafe.Pointer(unsafe.SliceData(*room)))&127:]
	coefs, ones := [3]*byte{&coeffs[0][0], &coeffs[1][0], &coeffs[2][0]}, [24]byte{}
	amxCount(&b[ys], &ones[0], &srcs[0], &coefs, len(srcs), n, &amxRows[0], &b[0])
	for j, d := range dsts {
		d = d[at : at+n]
		amxPack(&d[0], &b[ys+512*j], &b[ys+3*512], &ones[8*j], n)
	}
}

func amxKernels() []kernel {
	return []kernel{{name: "amx", block: 16, tail: true, usable: withIllCaught(amxTry), why: "no AMX",
		mulAdd: func(dst, src []byte, c byte) {
			mulAddEOR3(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
		},
		mul: func(dst, src []byte, c byte) {
			mulNEON(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
		},
		group: 3, many: sumAMX}}
}

func init() {
	if kernels[0].usable {
		kernels[0].from = amxFrom()
	}
}

// amxFrom is how many sources there have to be for AMX to be the faster. A
// block costs it more to begin and end, and a source less, but how much differs
// from one of Apple's processors to the next: so both ways are timed, with few
// sources and with many, a tenth of a millisecond in all, and are taken to
// meet where the lines through those times do.
func amxFrom() int {
	const few, many, n = 16, 128, 1400
	srcs, row := make([][]byte, many), make([]byte, many)
	for i := range srcs {
		srcs[i], row[i] = make([]byte, n), byte(i+2)
	}
	dsts, rows := [][]byte{make([]byte, n), make([]byte, n), make([]byte, n)}, [][]byte{row, row, row}
	least := func(sum func(dsts, srcs, coeffs [][]byte, at, n int), k int) time.Duration {
		least := time.Hour
		for range 5 {
			t := time.Now()
			sum(dsts, srcs[:k], rows, 0, n)
			least = min(least, time.Since(t))
		}
		return least
	}
	return meet(few, many, least(sumPMULL, few), least(sumPMULL, many), least(sumAMX, few), least(sumAMX, many))
}

// meet is from where on b is less than a, of which each is a line: at few and
// at many it is what is given.
func meet(few, many int, aFew, aMany, bFew, bMany time.Duration) int {
	gain := (aMany - aFew) - (bMany - bFew)
	if gain <= 0 {
		return math.MaxInt
	}
	return max(few, few+1+int((bFew-aFew)*time.Duration(many-few)/gain))
}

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
