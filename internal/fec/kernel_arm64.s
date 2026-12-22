// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build arm64 && !purego

#include "textflag.h"

// The NEON kernels: a byte's product is the low half's plus the high half's,
// each found by a table lookup (TBL) in its table of sixteen. n is a multiple
// of 16 and not zero. The adding ones take two runs of 16 a turn, after one
// alone where n is an odd number of them: the two are independent, which a
// core that does not reorder (Cortex-A53, A55) overlaps, and the loop's own
// instructions are half as many.

// func mulAddNEON(tab *[32]byte, dst, src *byte, n int)
TEXT ·mulAddNEON(SB), NOSPLIT, $0-32
	MOVD  tab+0(FP), R0
	MOVD  dst+8(FP), R1
	MOVD  src+16(FP), R2
	MOVD  n+24(FP), R3
	VLD1  (R0), [V0.B16, V1.B16]
	VMOVI $15, V2.B16
	TBZ   $4, R3, addloop
	VLD1.P 16(R2), [V3.B16]
	VLD1   (R1), [V5.B16]
	VUSHR  $4, V3.B16, V4.B16
	VAND   V2.B16, V3.B16, V3.B16
	VTBL   V3.B16, [V0.B16], V3.B16
	VTBL   V4.B16, [V1.B16], V4.B16
	VEOR   V3.B16, V4.B16, V3.B16
	VEOR   V5.B16, V3.B16, V3.B16
	VST1.P [V3.B16], 16(R1)
	SUBS   $16, R3
	BEQ    adddone

addloop:
	VLD1.P 32(R2), [V3.B16, V4.B16]
	VLD1   (R1), [V5.B16, V6.B16]
	VUSHR  $4, V3.B16, V7.B16
	VUSHR  $4, V4.B16, V8.B16
	VAND   V2.B16, V3.B16, V3.B16
	VAND   V2.B16, V4.B16, V4.B16
	VTBL   V3.B16, [V0.B16], V3.B16
	VTBL   V7.B16, [V1.B16], V7.B16
	VTBL   V4.B16, [V0.B16], V4.B16
	VTBL   V8.B16, [V1.B16], V8.B16
	VEOR   V3.B16, V7.B16, V3.B16
	VEOR   V4.B16, V8.B16, V4.B16
	VEOR   V5.B16, V3.B16, V16.B16
	VEOR   V6.B16, V4.B16, V17.B16
	VST1.P [V16.B16, V17.B16], 32(R1)
	SUBS   $32, R3
	BNE    addloop

adddone:
	RET

// func mulNEON(tab *[32]byte, dst, src *byte, n int)
TEXT ·mulNEON(SB), NOSPLIT, $0-32
	MOVD  tab+0(FP), R0
	MOVD  dst+8(FP), R1
	MOVD  src+16(FP), R2
	MOVD  n+24(FP), R3
	VLD1  (R0), [V0.B16, V1.B16]
	VMOVI $15, V2.B16

mulloop:
	VLD1.P 16(R2), [V3.B16]
	VUSHR  $4, V3.B16, V4.B16
	VAND   V2.B16, V3.B16, V3.B16
	VTBL   V3.B16, [V0.B16], V3.B16
	VTBL   V4.B16, [V1.B16], V4.B16
	VEOR   V3.B16, V4.B16, V3.B16
	VST1.P [V3.B16], 16(R1)
	SUBS   $16, R3
	BNE    mulloop
	RET

// The adding kernel where the processor adds three values at once (EOR3, of
// the SHA-3 instructions).

// func mulAddEOR3(tab *[32]byte, dst, src *byte, n int)
TEXT ·mulAddEOR3(SB), NOSPLIT, $0-32
	MOVD  tab+0(FP), R0
	MOVD  dst+8(FP), R1
	MOVD  src+16(FP), R2
	MOVD  n+24(FP), R3
	VLD1  (R0), [V0.B16, V1.B16]
	VMOVI $15, V2.B16
	TBZ   $4, R3, eor3loop
	VLD1.P 16(R2), [V3.B16]
	VLD1   (R1), [V5.B16]
	VUSHR  $4, V3.B16, V4.B16
	VAND   V2.B16, V3.B16, V3.B16
	VTBL   V3.B16, [V0.B16], V3.B16
	VTBL   V4.B16, [V1.B16], V4.B16
	VEOR3  V3.B16, V4.B16, V5.B16, V3.B16
	VST1.P [V3.B16], 16(R1)
	SUBS   $16, R3
	BEQ    eor3done

eor3loop:
	VLD1.P 32(R2), [V3.B16, V4.B16]
	VLD1   (R1), [V5.B16, V6.B16]
	VUSHR  $4, V3.B16, V7.B16
	VUSHR  $4, V4.B16, V8.B16
	VAND   V2.B16, V3.B16, V3.B16
	VAND   V2.B16, V4.B16, V4.B16
	VTBL   V3.B16, [V0.B16], V3.B16
	VTBL   V7.B16, [V1.B16], V7.B16
	VTBL   V4.B16, [V0.B16], V4.B16
	VTBL   V8.B16, [V1.B16], V8.B16
	VEOR3  V3.B16, V7.B16, V5.B16, V16.B16
	VEOR3  V4.B16, V8.B16, V6.B16, V17.B16
	VST1.P [V16.B16, V17.B16], 32(R1)
	SUBS   $32, R3
	BNE    eor3loop

eor3done:
	RET
