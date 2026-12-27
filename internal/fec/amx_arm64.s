// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin && !ios && !purego

#include "textflag.h"

// AMX instructions as corsix/amx gives them: 0x00201000 | op<<5 | the
// register that holds the operand, here always R7.
#define LDX    WORD $0x00201007
#define LDY    WORD $0x00201027
#define STX    WORD $0x00201047
#define EXTRH  WORD $0x00201107
#define MATINT WORD $0x00201287
#define NOP3   WORD $0xd503201f; WORD $0xd503201f; WORD $0xd503201f
#define SET    NOP3; WORD $0x00201220
#define CLR    NOP3; WORD $0x00201221

// func amxCount(planes, ones *byte, srcs *[]byte, coefs *[3]*byte, k, n int, rows *[8]byte, ys *byte)
TEXT ·amxCount(SB), NOSPLIT, $0-64
	// The Y vector of each source: row t of what its coefficient for repair i
	// does, in the low byte of lane 8i+t. V16 to V18: how many ones each row
	// has over all sources.
	MOVD  coefs+24(FP), R5
	LDP   (R5), (R8, R9)
	MOVD  16(R5), R10
	MOVD  rows+48(FP), R11
	MOVD  k+32(FP), R2
	MOVD  ys+56(FP), R4
	MOVD  R4, R5
	MOVD  R2, R6
	VMOVI $0, V3.B16
	VMOVI $0, V16.B16
	VMOVI $0, V17.B16
	VMOVI $0, V18.B16
y:
	MOVBU.P 1(R8), R12
	MOVBU.P 1(R9), R13
	MOVBU.P 1(R10), R14
	FMOVD (R11)(R12<<3), F4
	FMOVD (R11)(R13<<3), F5
	FMOVD (R11)(R14<<3), F6
	VCNT  V4.B8, V0.B8
	VCNT  V5.B8, V1.B8
	VCNT  V6.B8, V2.B8
	VADD  V0.B8, V16.B8, V16.B8
	VADD  V1.B8, V17.B8, V17.B8
	VADD  V2.B8, V18.B8, V18.B8
	VUXTL V4.B8, V0.H8
	VUXTL V5.B8, V1.H8
	VUXTL V6.B8, V2.H8
	FSTPQ (F0, F1), (R5)
	FSTPQ (F2, F3), 32(R5)
	ADD   $64, R5
	SUBS  $1, R6
	BNE   y
	MOVD  ones+8(FP), R5
	VST1  [V16.B8, V17.B8, V18.B8], (R5)

	MOVD  planes+0(FP), R5
	MOVD  srcs+16(FP), R1
	MOVD  n+40(FP), R8                  // bytes to go
	MOVD  $0, R0                        // where in the sources
	MOVD  $(1<<56), R20                 // a register further, in a pointer
	MOVD  $(3<<56), R21
	MOVD  $(64<<10|64), R22             // and of X and Y each, in an operand
	MOVD  $(192<<10|192), R23
	MOVD  $(9<<47|64), R24              // rows 2j += popcount(~(x^y)), X0 and Y1
	MOVD  $(9<<47|1<<20|63), R25        // rows 2j+1, Y a byte earlier
	MOVD  $(64|2<<20), R19
	SET
block:
	MOVD  R1, R9
	MOVD  R4, R10
	MOVD  R2, R11
	MOVD  $0, R12                       // which of X0 to X3 and Y1 to Y4: in a pointer,
	MOVD  $0, R13                       // in an operand
source:
	MOVD.P 24(R9), R7
	ADD   R0, R7
	ORR   R12, R7
	LDX
	ORR   R12, R10, R7
	ADD   R20, R7
	LDY
	ADD   R13, R24, R7
	MATINT
	ADD   R13, R25, R7
	MATINT
	ADD   $64, R10
	ADD   R22, R13
	AND   R23, R13
	ADD   R20, R12
	AND   R21, R12
	SUBS  $1, R11
	BNE   source

	// Bits 1 to 8 of the rows, those of 2j and 2j+1 by turns, and the low byte
	// of the row that no source shares a bit with.
	MOVD  $(1<<26|13<<11|1<<58), R9
	MOVD  $3, R11
eight:
	MOVD  R9, R7
	EXTRH
	ADD   R19, R9, R7
	EXTRH
	ADD   R19<<1, R9, R7
	EXTRH
	ADD   R19, R7
	EXTRH
	ADD   R19<<2, R9, R12
	MOVD  R12, R7
	EXTRH
	ADD   R19, R12, R7
	EXTRH
	ADD   R19<<1, R12, R7
	EXTRH
	ADD   R19, R7
	EXTRH
	ORR   $(1<<62), R5, R7              // X0 and X1 to memory
	STX
	ADD   $128, R7
	ADD   R20<<1, R7
	STX
	ADD   $128, R7
	ADD   R20<<1, R7
	STX
	ADD   $128, R7
	ADD   R20<<1, R7
	STX
	ADD   $512, R5
	ADD   $(16<<20), R9
	SUBS  $1, R11
	BNE   eight
	MOVD  $(1<<26|13<<11|48<<20), R7
	EXTRH
	MOVD  R5, R7
	STX
	ADD   $128, R5
	SUBS  $64, R8
	BEQ   end
	ADD   $64, R0
	CMP   $64, R8
	BGE   block
	SUB   $64, R8, R9                   // the last block ends where the sources do
	ADD   R9, R0
	MOVD  $64, R8
	B     block
end:
	CLR
	RET

DATA bits<>+0(SB)/8, $0x8040201008040201
GLOBL bits<>(SB), RODATA|NOPTR, $8

// The next bit of 32 bytes, from off bytes on in a block's planes.
#define BIT(t, off) \
	FLDPQ off(R1), (F2, F3); \
	VSLI  $t, V2.B16, V0.B16; \
	VSLI  $t, V3.B16, V1.B16

// 32 bytes, from off on, of the block at R1 and of the destination at R3, what
// the last block's were being in was1 and was2.
#define PACK32(off, was1, was2) \
	FLDPQ off(R1), (F0, F1); \
	BIT(1, off+64); \
	BIT(2, off+128); \
	BIT(3, off+192); \
	BIT(4, off+256); \
	BIT(5, off+320); \
	BIT(6, off+384); \
	BIT(7, off+448); \
	FLDPQ off(R2), (F4, F5); \
	VCMTST V4.B16, V22.B16, V6.B16; \
	VCMTST V5.B16, V22.B16, V7.B16; \
	VCMTST V4.B16, V23.B16, V4.B16; \
	VCMTST V5.B16, V23.B16, V5.B16; \
	VAND  V20.B16, V4.B16, V4.B16; \
	VAND  V20.B16, V5.B16, V5.B16; \
	VEOR3 V4.B16, V6.B16, V0.B16, V0.B16; \
	VEOR3 V5.B16, V7.B16, V1.B16, V1.B16; \
	VEOR  V21.B16, V0.B16, V0.B16; \
	VEOR  V21.B16, V1.B16, V1.B16; \
	FLDPQ off(R3), (F2, F3); \
	VEOR3 V0.B16, was1.B16, V2.B16, V2.B16; \
	VEOR3 V1.B16, was2.B16, V3.B16, V3.B16; \
	VORR  V0.B16, V0.B16, was1.B16; \
	VORR  V1.B16, V1.B16, was2.B16; \
	FSTPQ (F2, F3), off(R0)

// func amxPack(dst, planes, zeros, ones *byte, n int)
TEXT ·amxPack(SB), 0, $80-40
	MOVD  dst+0(FP), R0
	MOVD  planes+8(FP), R1
	MOVD  zeros+16(FP), R2
	MOVD  ones+24(FP), R4
	MOVD  n+32(FP), R5
	MOVD  R0, R3
	ADD   R5, R0, R6                    // the last 64 bytes as they are, for the last block
	FLDPQ -64(R6), (F0, F1)
	FLDPQ -32(R6), (F2, F3)
	MOVD  $last-72(SP), R6
	FSTPQ (F0, F1), (R6)
	FSTPQ (F2, F3), 32(R6)
	FMOVD (R4), F16
	VMOVI $0, V17.B16                   // less the ones of each row, a block's more at each
	FMOVD bits<>(SB), F18
	VMOVI $1, V23.B16
	VMOVI $2, V22.B16
	VMOVI $0, V24.B16
	VMOVI $0, V25.B16
	VMOVI $0, V26.B16
	VMOVI $0, V27.B16
pack:
	VSUB  V16.B8, V17.B8, V17.B8
	VCMTST V17.B8, V23.B8, V4.B8
	VCMTST V17.B8, V22.B8, V5.B8
	VAND  V18.B8, V4.B8, V4.B8
	VAND  V18.B8, V5.B8, V5.B8
	VADDV V4.B8, V4
	VADDV V5.B8, V5
	VDUP  V4.B[0], V20.B16              // the bits whose rows' ones are odd,
	VDUP  V5.B[0], V21.B16              // and those that they turn over
	PACK32(0, V24, V25)
	PACK32(32, V26, V27)
	ADD   $1664, R1
	ADD   $1664, R2
	SUBS  $64, R5
	BEQ   packed
	ADD   $64, R0
	ADD   $64, R3
	CMP   $64, R5
	BGE   pack
	SUB   $64, R5
	ADD   R5, R0
	MOVD  R6, R3
	MOVD  $64, R5
	B     pack
packed:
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
