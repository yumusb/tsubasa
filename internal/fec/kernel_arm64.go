// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build arm64 && !purego

package fec

import (
	"unsafe"

	"golang.org/x/sys/cpu"
)

//go:noescape
func mulAddEOR3(tab *[32]byte, dst, src *byte, n int)

//go:noescape
func mulAddNEON(tab *[32]byte, dst, src *byte, n int)

//go:noescape
func mulNEON(tab *[32]byte, dst, src *byte, n int)

// Every arm64 processor has NEON. Those with the SHA-3 instructions (Apple's
// since the A13 and M1, Arm's Neoverse V1 and N2 and later) add three values
// in one instruction, EOR3, where the sum of the two halves' products and
// what was there takes NEON two. Apple's add many sources at once with AMX
// (amx_arm64.go), on macOS.
var kernels = append(amxKernels(), []kernel{
	{name: "neon-eor3", block: 16, tail: true, usable: cpu.ARM64.HasSHA3, why: "no SHA-3 instructions",
		mulAdd: func(dst, src []byte, c byte) {
			mulAddEOR3(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
		},
		mul: func(dst, src []byte, c byte) {
			mulNEON(&nibbles[c], unsafe.SliceData(dst), unsafe.SliceData(src), len(dst))
		}},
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
