// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin && !ios && !purego

#include "textflag.h"

// AMX instructions as corsix/amx gives them: 0x00201000 | op<<5 | the
// register that holds the operand. Each kind keeps a register of its own.
#define NOP3    WORD $0xd503201f; WORD $0xd503201f; WORD $0xd503201f
#define SET     NOP3; WORD $0x00201220
#define CLR     NOP3; WORD $0x00201221
#define LDX_R9  WORD $0x00201009
#define LDX_R8  WORD $0x00201008
#define LDY_R10 WORD $0x0020102a
#define STZ_R13 WORD $0x002010ad
#define POPA    WORD $0x00201293 // matint R19
#define POPB    WORD $0x00201294 // matint R20
#define ZEROA   WORD $0x00201295 // matint R21
#define ZEROB   WORD $0x00201296 // matint R22
#define ADDA    WORD $0x00201297 // matint R23
#define ADDB    WORD $0x00201298 // matint R24
#define HALFA   WORD $0x00201299 // matint R25
#define HALFB   WORD $0x00201290 // matint R16

#define PAIR (1<<62)

// One row of Z, 16 columns from R8, less the count (V2, V3), stepping R8
// back a row: bit 0 of each 16-bit value, one a byte, in out.
#define ROW(out) \
	VLD1  (R8), [V8.H8, V9.H8]; \
	SUB   $128, R8; \
	VSUB  V2.H8, V8.H8, V8.H8; \
	VSUB  V3.H8, V9.H8, V9.H8; \
	VUZP1 V9.B16, V8.B16, out.B16

// Eight rows of Z from R8 down (R8 at the last), less the count at R7: bit 0
// of row t in bit t of each byte of V11.
#define BITS8 \
	VLD1 (R7), [V2.H8, V3.H8]; \
	ROW(V10); \
	ROW(V11); VSLI $1, V10.B16, V11.B16; \
	ROW(V10); VSLI $1, V11.B16, V10.B16; \
	ROW(V11); VSLI $1, V10.B16, V11.B16; \
	ROW(V10); VSLI $1, V11.B16, V10.B16; \
	ROW(V11); VSLI $1, V10.B16, V11.B16; \
	ROW(V10); VSLI $1, V11.B16, V10.B16; \
	ROW(V11); VSLI $1, V10.B16, V11.B16

// 32 bytes of a repair at R6: the even positions from the rows at R4, the
// odd from those at R5, with their counts at R3 and R3+R17, added in.
#define PACK32 \
	ADD   $896, R4, R8; \
	MOVD  R3, R7; \
	BITS8; \
	VORR  V11.B16, V11.B16, V12.B16; \
	ADD   $896, R5, R8; \
	ADD   R17, R3, R7; \
	BITS8; \
	VLD2  (R6), [V14.B16, V15.B16]; \
	VEOR  V12.B16, V14.B16, V14.B16; \
	VEOR  V11.B16, V15.B16, V15.B16; \
	VST2  [V14.B16, V15.B16], (R6)

// func amxSum(dsts *[3]*byte, r, nb int, src **byte, k int, coef, ys, corr, head, tail, z, rows, ones, idx *byte, shift, l int)
TEXT ·amxSum(SB), NOSPLIT, $0-128
	// The Y vectors: per source, three repairs' rows (two vectors of 64
	// bytes, the even positions' lanes and the odd's), or one repair's (one
	// vector); and each row's ones over all the sources.
	MOVD  ys+48(FP), R0
	MOVD  coef+40(FP), R1
	MOVD  k+32(FP), R2
	MOVD  rows+88(FP), R3
	MOVD  ones+96(FP), R4
	MOVD  r+8(FP), R5
	VEOR  V0.B16, V0.B16, V0.B16
	VEOR  V1.B16, V1.B16, V1.B16
	VEOR  V2.B16, V2.B16, V2.B16
	VEOR  V3.B16, V3.B16, V3.B16
	VEOR  V17.B16, V17.B16, V17.B16
	VEOR  V18.B16, V18.B16, V18.B16
	VEOR  V19.B16, V19.B16, V19.B16
	VEOR  V22.B16, V22.B16, V22.B16
	VEOR  V23.B16, V23.B16, V23.B16
	CMP   $1, R5
	BEQ   rows1

rows3:
	MOVBU (R1), R6
	ADD   R6<<5, R3, R7
	FLDPQ (R7), (F16, F20)
	ADD   R6<<3, R4, R7
	VLD1  (R7), [V6.B8]
	VADD  V6.B8, V0.B8, V0.B8
	MOVBU 1(R1), R6
	ADD   R6<<5, R3, R7
	FLDPQ (R7), (F17, F21)
	ADD   R6<<3, R4, R7
	VLD1  (R7), [V6.B8]
	VADD  V6.B8, V1.B8, V1.B8
	CMP   $3, R5
	BNE   rows3store
	MOVBU 2(R1), R6
	ADD   R6<<5, R3, R7
	FLDPQ (R7), (F18, F22)
	ADD   R6<<3, R4, R7
	VLD1  (R7), [V6.B8]
	VADD  V6.B8, V2.B8, V2.B8

rows3store:
	VST1.P [V16.B16, V17.B16, V18.B16, V19.B16], 64(R0)
	VST1.P [V20.B16, V21.B16, V22.B16, V23.B16], 64(R0)
	ADD   $4, R1
	SUBS  $1, R2
	BNE   rows3
	VUXTL V0.B8, V0.H8
	VUXTL V1.B8, V1.H8
	VUXTL V2.B8, V2.H8
	B     rowsdone

rows1:
	MOVBU (R1), R6
	ADD   R6<<5, R3, R7
	FLDPQ (R7), (F16, F18)
	ADD   R6<<3, R4, R7
	VLD1  (R7), [V6.B8]
	VADD  V6.B8, V0.B8, V0.B8
	VST1.P [V16.B16, V17.B16, V18.B16, V19.B16], 64(R0)
	ADD   $4, R1
	SUBS  $1, R2
	BNE   rows1
	VUXTL V0.B8, V0.H8
	VORR  V0.B16, V0.B16, V2.B16

rowsdone:
	MOVD  corr+56(FP), R7
	VST1  [V0.H8, V1.H8, V2.H8, V3.H8], (R7)

	// Sources where they are: block 0 (the length, then the start) and the
	// last block (the end, then zeros) of each, made whole in head and tail.
	MOVD  head+64(FP), R6
	MOVD  tail+72(FP), R7
	CBZ   R6, notemps
	MOVD  idx+104(FP), R8
	VLD1.P 64(R8), [V16.B16, V17.B16, V18.B16, V19.B16]
	VLD1.P 64(R8), [V20.B16, V21.B16, V22.B16, V23.B16]
	VLD1  (R8), [V24.B16]
	MOVD  l+120(FP), R9
	SUB   $64, R9
	MOVD  src+24(FP), R12
	MOVD  k+32(FP), R15

temps:
	MOVD.P 8(R12), R10
	VLD1  (R10), [V0.B16, V1.B16, V2.B16, V3.B16]
	VTBL  V16.B16, [V0.B16, V1.B16, V2.B16, V3.B16], V4.B16
	VTBL  V17.B16, [V0.B16, V1.B16, V2.B16, V3.B16], V5.B16
	VTBL  V18.B16, [V0.B16, V1.B16, V2.B16, V3.B16], V6.B16
	VTBL  V19.B16, [V0.B16, V1.B16, V2.B16, V3.B16], V7.B16
	VORR  V24.B16, V4.B16, V4.B16
	VST1.P [V4.B16, V5.B16, V6.B16, V7.B16], 64(R6)
	ADD   R9, R10
	VLD1  (R10), [V0.B16, V1.B16, V2.B16, V3.B16]
	VTBL  V20.B16, [V0.B16, V1.B16, V2.B16, V3.B16], V4.B16
	VTBL  V21.B16, [V0.B16, V1.B16, V2.B16, V3.B16], V5.B16
	VTBL  V22.B16, [V0.B16, V1.B16, V2.B16, V3.B16], V6.B16
	VTBL  V23.B16, [V0.B16, V1.B16, V2.B16, V3.B16], V7.B16
	VST1.P [V4.B16, V5.B16, V6.B16, V7.B16], 64(R7)
	SUBS  $1, R15
	BNE   temps

notemps:
	MOVD  $(9<<47), R19                 // count agreeing bits: x0, y0, into Z rows 2j
	MOVD  $(3<<32), R21                 // Z rows 2j to 0
	MOVD  $(3<<32|1<<20), R22           // Z rows 2j+1 to 0
	MOVD  $(2<<47|448<<10|128), R23     // Z rows 2j += x7 (zeros) + y2 (each row's ones)
	MOVD  $(2<<47|1<<20|448<<10|128), R24
	MOVD  $(4<<47|1<<58), R25           // Z rows 2j >>= 1
	MOVD  $(4<<47|1<<58|1<<20), R16
	MOVD  nb+16(FP), R1
	MOVD  src+24(FP), R2
	MOVD  k+32(FP), R3
	MOVD  ys+48(FP), R4
	MOVD  z+80(FP), R5
	MOVD  r+8(FP), R7
	MOVD  $0, R0
	SET
	MOVD  corr+56(FP), R10
	ORR   $(2<<56), R10
	LDY_R10
	CMP   $1, R7
	BEQ   amx1

	// Three repairs: a block of 64 positions at a time, Y rows for the even
	// positions into Z rows 2j and for the odd into 2j+1.
	MOVD  $(9<<47|1<<20|64), R20        // x0, y1, into Z rows 2j+1

block3:
	MOVD  $0, R11                       // where the block is made whole, if it is
	CBNZ  R0, block3notfirst
	MOVD  head+64(FP), R11

block3notfirst:
	SUB   $1, R1, R8
	CMP   R8, R0
	BNE   block3notlast
	MOVD  tail+72(FP), R8
	CBZ   R8, block3notlast
	MOVD  R8, R11

block3notlast:
	MOVD  shift+112(FP), R8
	LSL   $6, R0, R17
	SUB   R8, R17                       // the block's offset in each source
	ZEROA
	ZEROB
	ADDA
	ADDB
	MOVD  R2, R12
	MOVD  R4, R14
	MOVD  R3, R15

src3:
	MOVD.P 8(R12), R9
	ADD   R17, R9
	CBZ   R11, src3direct
	MOVD  R11, R9
	ADD   $64, R11

src3direct:
	ORR   $PAIR, R14, R10
	LDY_R10
	LDX_R9
	POPA
	POPB
	ADD   $128, R14
	SUBS  $1, R15
	BNE   src3

	HALFA
	HALFB
	MOVD  r+8(FP), R15
	LSL   $3, R15
	MOVD  R5, R9
	MOVD  $PAIR, R10

store3:
	ORR   R10, R9, R13
	STZ_R13
	ADD   $128, R9
	ADD   $(2<<56), R10
	SUBS  $1, R15
	BNE   store3
	ADD   $3072, R5, R9                 // the count: row 24
	MOVD  $(48<<56|PAIR), R10
	ORR   R10, R9, R13
	STZ_R13
	ADD   $4096, R5
	ADD   $1, R0
	CMP   R1, R0
	BNE   block3
	CLR

	// Each block's repairs into bytes, added into the destinations.
	MOVD  z+80(FP), R2
	MOVD  $0, R0
	MOVD  $64, R17

out3:
	MOVD  dsts+0(FP), R1
	MOVD  r+8(FP), R15
	MOVD  R2, R4

out3repair:
	MOVD  (R1), R6
	ADD   R0<<6, R6
	ADD   $64, R4, R5
	ADD   $3072, R2, R3
	PACK32
	ADD   $32, R4
	ADD   $32, R5
	ADD   $32, R3
	ADD   $32, R6
	PACK32
	ADD   $8, R1
	ADD   $992, R4                      // 8 rows on, less the 32 bytes
	SUBS  $1, R15
	BNE   out3repair
	ADD   $4096, R2
	ADD   $1, R0
	MOVD  nb+16(FP), R1
	CMP   R1, R0
	BNE   out3
	RET

	// One repair: two blocks at a time, Y rows for the even positions in lanes
	// 0-7, for the odd in 16-23, the count in 8; the first block into Z rows
	// 2j, the second into 2j+1.
amx1:
	MOVD  $(9<<47|1<<20|64<<10), R20    // x1, y0, into Z rows 2j+1

block1:
	MOVD  $0, R11                       // where each block is made whole, if it is
	MOVD  $0, R6
	CBNZ  R0, block1notfirst
	MOVD  head+64(FP), R11

block1notfirst:
	SUB   $1, R1, R8
	CMP   R8, R0
	BNE   block1second
	MOVD  tail+72(FP), R11              // the last block, alone

block1second:
	ADD   $1, R0, R9
	CMP   R8, R9
	BNE   block1offset
	MOVD  tail+72(FP), R6

block1offset:
	MOVD  shift+112(FP), R8
	LSL   $6, R0, R17
	SUB   R8, R17
	ZEROA
	ZEROB
	ADDA
	ADDB
	MOVD  R2, R12
	MOVD  R4, R14
	MOVD  R3, R15
	SUB   $1, R1, R8
	CMP   R8, R0
	BEQ   src1alone

src1:
	MOVD.P 8(R12), R7
	ADD   R17, R7, R9
	ADD   $64, R9, R8
	CBZ   R11, src1a
	MOVD  R11, R9
	ADD   $64, R11

src1a:
	CBZ   R6, src1b
	MOVD  R6, R8
	ADD   $64, R6

src1b:
	ORR   $(1<<56), R8
	MOVD  R14, R10
	LDY_R10
	LDX_R9
	LDX_R8
	POPA
	POPB
	ADD   $64, R14
	SUBS  $1, R15
	BNE   src1
	B     store1

src1alone:
	MOVD.P 8(R12), R9
	ADD   R17, R9
	CBZ   R11, src1alonea
	MOVD  R11, R9
	ADD   $64, R11

src1alonea:
	MOVD  R14, R10
	LDY_R10
	LDX_R9
	POPA
	ADD   $64, R14
	SUBS  $1, R15
	BNE   src1alone

store1:
	HALFA
	HALFB
	MOVD  $9, R15                       // rows 0-8: the even positions' and the count
	MOVD  R5, R9
	MOVD  $PAIR, R10

store1a:
	ORR   R10, R9, R13
	STZ_R13
	ADD   $128, R9
	ADD   $(2<<56), R10
	SUBS  $1, R15
	BNE   store1a
	MOVD  $8, R15                       // rows 16-23: the odd positions'
	ADD   $2048, R5, R9
	MOVD  $(32<<56|PAIR), R10

store1b:
	ORR   R10, R9, R13
	STZ_R13
	ADD   $128, R9
	ADD   $(2<<56), R10
	SUBS  $1, R15
	BNE   store1b
	ADD   $4096, R5
	ADD   $2, R0
	CMP   R1, R0
	BLT   block1
	CLR

	MOVD  z+80(FP), R2
	MOVD  dsts+0(FP), R1
	MOVD  (R1), R6
	MOVD  $0, R0
	MOVD  $0, R17

out1:
	MOVD  R2, R4                        // the even positions' rows, column 0
	ADD   $2048, R2, R5                 // the odd's
	ADD   $1024, R2, R3                 // the count
	PACK32
	ADD   $32, R4
	ADD   $32, R5
	ADD   $32, R3
	ADD   $32, R6
	PACK32
	ADD   $32, R6
	ADD   $1, R0
	MOVD  nb+16(FP), R1
	CMP   R1, R0
	BEQ   out1done
	ADD   $32, R4
	ADD   $32, R5
	ADD   $32, R3
	PACK32
	ADD   $32, R4
	ADD   $32, R5
	ADD   $32, R3
	ADD   $32, R6
	PACK32
	ADD   $32, R6
	ADD   $4096, R2
	ADD   $1, R0
	CMP   R1, R0
	BNE   out1

out1done:
	RET

// The SIGILL handler of withIllCaught, called as C calls (x2 the ucontext):
// the pc in its mcontext (at 48, then 272: XNU's ucontext64 and
// mcontext64) stepped over, and amxFaulted set.
TEXT amxIll<>(SB), NOSPLIT|NOFRAME, $0
	MOVD  48(R2), R3
	MOVD  272(R3), R4
	ADD   $4, R4
	MOVD  R4, 272(R3)
	MOVD  $·amxFaulted(SB), R5
	MOVD  $1, R6
	MOVW  R6, (R5)
	RET

// func amxIllAddr() uintptr
TEXT ·amxIllAddr(SB), NOSPLIT, $0-8
	MOVD  $amxIll<>(SB), R0
	MOVD  R0, ret+0(FP)
	RET

// func amxTry() bool
TEXT ·amxTry(SB), NOSPLIT, $0-1
	MOVD  $·amxFaulted(SB), R0
	MOVW  ZR, (R0)
	SET
	CLR
	MOVW  (R0), R1
	EOR   $1, R1
	MOVB  R1, ret+0(FP)
	RET

// func udfTry() bool
TEXT ·udfTry(SB), NOSPLIT, $0-1
	MOVD  $·amxFaulted(SB), R0
	MOVW  ZR, (R0)
	WORD  $0x00000000 // UDF #0
	MOVW  (R0), R1
	EOR   $1, R1
	MOVB  R1, ret+0(FP)
	RET

TEXT libc_sigaction_trampoline<>(SB), NOSPLIT, $0-0
	JMP   libc_sigaction(SB)

GLOBL ·libc_sigaction_trampoline_addr(SB), RODATA, $8
DATA  ·libc_sigaction_trampoline_addr(SB)/8, $libc_sigaction_trampoline<>(SB)
