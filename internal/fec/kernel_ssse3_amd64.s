// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build amd64 && !purego

#include "textflag.h"

DATA last16<>+0(SB)/8, $0
DATA last16<>+8(SB)/8, $0
DATA last16<>+16(SB)/8, $-1
DATA last16<>+24(SB)/8, $-1
GLOBL last16<>(SB), RODATA|NOPTR, $32

#define ARGS \
	MOVQ       tab+0(FP), AX;            \
	MOVQ       dst+8(FP), DI;            \
	MOVQ       src+16(FP), SI;           \
	MOVQ       n+24(FP), CX;             \
	XORL       R8, R8;                   \
	MOVOU      (AX), X0;                 \
	MOVOU      16(AX), X1;               \
	MOVQ       $0x0f0f0f0f0f0f0f0f, DX;  \
	MOVQ       DX, X2;                   \
	PUNPCKLQDQ X2, X2

// X3 becomes its sixteen bytes' products, by the tables of nibbles in X0 and
// X1. X4 and X5 are lost.
#define PRODUCT16 \
	MOVO   X3, X4; \
	PSRLQ  $4, X4; \
	PAND   X2, X3; \
	PAND   X2, X4; \
	MOVO   X0, X5; \
	PSHUFB X3, X5; \
	MOVO   X1, X3; \
	PSHUFB X4, X3; \
	PXOR   X5, X3

// func mulAddSSSE3(tab *[32]byte, dst, src *byte, n int)
TEXT ·mulAddSSSE3(SB), NOSPLIT, $0-32
	ARGS

	// What is past the last whole 16 goes first, as in mulAddAVX2.
	MOVQ  CX, BX
	ANDQ  $15, BX
	JZ    loop
	MOVOU -16(SI)(CX*1), X3
	PRODUCT16
	LEAQ  last16<>(SB), DX
	MOVOU (DX)(BX*1), X4
	PAND  X4, X3
	MOVOU -16(DI)(CX*1), X4
	PXOR  X4, X3
	MOVOU X3, -16(DI)(CX*1)
	SUBQ  BX, CX

loop:
	MOVOU (SI)(R8*1), X3
	PRODUCT16
	MOVOU (DI)(R8*1), X4
	PXOR  X4, X3
	MOVOU X3, (DI)(R8*1)
	ADDQ  $16, R8
	CMPQ  R8, CX
	JB    loop
	RET

// func mulSSSE3(tab *[32]byte, dst, src *byte, n int)
TEXT ·mulSSSE3(SB), NOSPLIT, $0-32
	ARGS

loop:
	MOVOU (SI)(R8*1), X3
	PRODUCT16
	MOVOU X3, (DI)(R8*1)
	ADDQ  $16, R8
	CMPQ  R8, CX
	JB    loop
	RET
