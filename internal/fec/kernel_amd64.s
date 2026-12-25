// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build amd64 && !purego

#include "textflag.h"

// func cpuid7() (ebx, ecx, edx uint32)
TEXT ·cpuid7(SB), NOSPLIT, $0-12
	MOVL $7, AX
	MOVL $0, CX
	CPUID
	MOVL BX, ebx+0(FP)
	MOVL CX, ecx+4(FP)
	MOVL DX, edx+8(FP)
	RET

// Zeros, then ones: the 32 bytes from r on keep the last r of 32.
DATA last<>+0(SB)/8, $0
DATA last<>+8(SB)/8, $0
DATA last<>+16(SB)/8, $0
DATA last<>+24(SB)/8, $0
DATA last<>+32(SB)/8, $-1
DATA last<>+40(SB)/8, $-1
DATA last<>+48(SB)/8, $-1
DATA last<>+56(SB)/8, $-1
GLOBL last<>(SB), RODATA|NOPTR, $64

// The AVX2 kernels: a byte's product is the low half's plus the high half's,
// each found by a shuffle of its table of sixteen. n is at least 32, and for
// mul a multiple of it.

// x times the coefficient, by way of high.
#define PRODUCT(x, high) \
	VPSRLQ  $4, x, high; \
	VPAND   Y2, x, x; \
	VPAND   Y2, high, high; \
	VPSHUFB x, Y0, x; \
	VPSHUFB high, Y1, high; \
	VPXOR   x, high, x

// func mulAddAVX2(tab *[32]byte, dst, src *byte, n int)
TEXT ·mulAddAVX2(SB), NOSPLIT, $0-32
	MOVQ tab+0(FP), AX
	MOVQ dst+8(FP), DI
	MOVQ src+16(FP), SI
	MOVQ n+24(FP), CX
	VBROADCASTI128 (AX), Y0
	VBROADCASTI128 16(AX), Y1
	MOVQ $0x0f0f0f0f0f0f0f0f, DX
	VMOVQ DX, X2
	VPBROADCASTQ X2, Y2

	// What is past the last whole 32, as the last 32 with the others masked
	// out. First: after the loop it would read back what was just written.
	MOVQ CX, BX
	ANDQ $31, BX
	JZ   addwhole
	VMOVDQU -32(SI)(CX*1), Y3
	PRODUCT(Y3, Y4)
	LEAQ    last<>(SB), DX
	VPAND   (DX)(BX*1), Y3, Y3
	VPXOR   -32(DI)(CX*1), Y3, Y3
	VMOVDQU Y3, -32(DI)(CX*1)
	SUBQ    BX, CX

addwhole:
	TESTQ $32, CX
	JZ    addloop
	VMOVDQU (SI), Y3
	PRODUCT(Y3, Y4)
	VPXOR   (DI), Y3, Y3
	VMOVDQU Y3, (DI)
	ADDQ    $32, SI
	ADDQ    $32, DI
	SUBQ    $32, CX
	JZ      adddone

addloop:
	VMOVDQU (SI), Y3
	VMOVDQU 32(SI), Y5
	PRODUCT(Y3, Y4)
	PRODUCT(Y5, Y6)
	VPXOR   (DI), Y3, Y3
	VPXOR   32(DI), Y5, Y5
	VMOVDQU Y3, (DI)
	VMOVDQU Y5, 32(DI)
	ADDQ    $64, SI
	ADDQ    $64, DI
	SUBQ    $64, CX
	JNZ     addloop

adddone:
	VZEROUPPER
	RET

// func mulAVX2(tab *[32]byte, dst, src *byte, n int)
TEXT ·mulAVX2(SB), NOSPLIT, $0-32
	MOVQ tab+0(FP), AX
	MOVQ dst+8(FP), DI
	MOVQ src+16(FP), SI
	MOVQ n+24(FP), CX
	VBROADCASTI128 (AX), Y0
	VBROADCASTI128 16(AX), Y1
	MOVQ $0x0f0f0f0f0f0f0f0f, DX
	VMOVQ DX, X2
	VPBROADCASTQ X2, Y2

mulloop:
	VMOVDQU (SI), Y3
	VPSRLQ  $4, Y3, Y4
	VPAND   Y2, Y3, Y3
	VPAND   Y2, Y4, Y4
	VPSHUFB Y3, Y0, Y3
	VPSHUFB Y4, Y1, Y4
	VPXOR   Y3, Y4, Y3
	VMOVDQU Y3, (DI)
	ADDQ    $32, SI
	ADDQ    $32, DI
	SUBQ    $32, CX
	JNZ     mulloop
	VZEROUPPER
	RET

// The GFNI kernels: the product is one instruction, the coefficient its matrix.

// func mulAddGFNI(m uint64, dst, src *byte, n int)
TEXT ·mulAddGFNI(SB), NOSPLIT, $0-32
	VPBROADCASTQ m+0(FP), Y0
	MOVQ dst+8(FP), DI
	MOVQ src+16(FP), SI
	MOVQ n+24(FP), CX
	MOVQ CX, BX
	ANDQ $31, BX
	JZ   gaddwhole
	VMOVDQU        -32(SI)(CX*1), Y1
	VGF2P8AFFINEQB $0, Y0, Y1, Y1
	LEAQ           last<>(SB), DX
	VPAND          (DX)(BX*1), Y1, Y1
	VPXOR          -32(DI)(CX*1), Y1, Y1
	VMOVDQU        Y1, -32(DI)(CX*1)
	SUBQ           BX, CX

gaddwhole:
	TESTQ $32, CX
	JZ    gaddloop
	VMOVDQU        (SI), Y1
	VGF2P8AFFINEQB $0, Y0, Y1, Y1
	VPXOR          (DI), Y1, Y1
	VMOVDQU        Y1, (DI)
	ADDQ           $32, SI
	ADDQ           $32, DI
	SUBQ           $32, CX
	JZ             gadddone

gaddloop:
	VMOVDQU        (SI), Y1
	VMOVDQU        32(SI), Y2
	VGF2P8AFFINEQB $0, Y0, Y1, Y1
	VGF2P8AFFINEQB $0, Y0, Y2, Y2
	VPXOR          (DI), Y1, Y1
	VPXOR          32(DI), Y2, Y2
	VMOVDQU        Y1, (DI)
	VMOVDQU        Y2, 32(DI)
	ADDQ           $64, SI
	ADDQ           $64, DI
	SUBQ           $64, CX
	JNZ            gaddloop

gadddone:
	VZEROUPPER
	RET

// func mulGFNI(m uint64, dst, src *byte, n int)
TEXT ·mulGFNI(SB), NOSPLIT, $0-32
	VPBROADCASTQ m+0(FP), Y0
	MOVQ dst+8(FP), DI
	MOVQ src+16(FP), SI
	MOVQ n+24(FP), CX

gmulloop:
	VMOVDQU        (SI), Y1
	VGF2P8AFFINEQB $0, Y0, Y1, Y1
	VMOVDQU        Y1, (DI)
	ADDQ           $32, SI
	ADDQ           $32, DI
	SUBQ           $32, CX
	JNZ            gmulloop
	VZEROUPPER
	RET

// The same at 512 bits, for a run of any length: what is left after the last
// 64 bytes goes through once more under a mask of as many bytes, which reads
// and writes nothing outside the run. n is not zero.

// func mulAddGFNI512(m uint64, dst, src *byte, n int)
TEXT ·mulAddGFNI512(SB), NOSPLIT, $0-32
	VPBROADCASTQ m+0(FP), Z0
	MOVQ dst+8(FP), DI
	MOVQ src+16(FP), SI
	MOVQ n+24(FP), CX
	CMPQ CX, $64
	JB   waddtail

waddloop:
	VMOVDQU64      (SI), Z1
	VGF2P8AFFINEQB $0, Z0, Z1, Z1
	VPXORQ         (DI), Z1, Z1
	VMOVDQU64      Z1, (DI)
	ADDQ           $64, SI
	ADDQ           $64, DI
	SUBQ           $64, CX
	CMPQ           CX, $64
	JAE            waddloop

waddtail:
	TESTQ CX, CX
	JZ    wadddone
	MOVQ  $-1, AX
	BZHIQ CX, AX, AX
	KMOVQ AX, K1
	VMOVDQU8.Z     (SI), K1, Z1
	VGF2P8AFFINEQB $0, Z0, Z1, Z1
	VMOVDQU8.Z     (DI), K1, Z2
	VPXORQ         Z2, Z1, Z1
	VMOVDQU8       Z1, K1, (DI)

wadddone:
	VZEROUPPER
	RET

// func mulGFNI512(m uint64, dst, src *byte, n int)
TEXT ·mulGFNI512(SB), NOSPLIT, $0-32
	VPBROADCASTQ m+0(FP), Z0
	MOVQ dst+8(FP), DI
	MOVQ src+16(FP), SI
	MOVQ n+24(FP), CX
	CMPQ CX, $64
	JB   wmultail

wmulloop:
	VMOVDQU64      (SI), Z1
	VGF2P8AFFINEQB $0, Z0, Z1, Z1
	VMOVDQU64      Z1, (DI)
	ADDQ           $64, SI
	ADDQ           $64, DI
	SUBQ           $64, CX
	CMPQ           CX, $64
	JAE            wmulloop

wmultail:
	TESTQ CX, CX
	JZ    wmuldone
	MOVQ  $-1, AX
	BZHIQ CX, AX, AX
	KMOVQ AX, K1
	VMOVDQU8.Z     (SI), K1, Z1
	VGF2P8AFFINEQB $0, Z0, Z1, Z1
	VMOVDQU8       Z1, K1, (DI)

wmuldone:
	VZEROUPPER
	RET

// func coeffs512(dst *byte, n int, x uint64)
// fillCoeffsMixed eight words at a time: n bytes, not none, of splitmix64's
// words after x, and 1 for each that is 0.
TEXT ·coeffs512(SB), NOSPLIT, $0-24
	MOVQ dst+0(FP), DI
	MOVQ n+8(FP), CX
	MOVQ $0x9e3779b97f4a7c15, AX
	VPBROADCASTQ AX, Z0
	VPMULLQ steps<>(SB), Z0, Z1
	VPADDQ.BCST x+16(FP), Z1, Z1
	VPSLLQ $3, Z0, Z0
	MOVQ $0xbf58476d1ce4e5b9, AX
	VPBROADCASTQ AX, Z2
	MOVQ $0x94d049bb133111eb, AX
	VPBROADCASTQ AX, Z3
	MOVL $1, AX
	VPBROADCASTB AX, Z4
	MOVQ $-1, R8
	KMOVQ R8, K1

loop:
	CMPQ CX, $64
	JAE  whole
	BZHIQ CX, R8, R8
	KMOVQ R8, K1

whole:
	VPSRLQ $30, Z1, Z5
	VPXORQ Z1, Z5, Z5
	VPMULLQ Z2, Z5, Z5
	VPSRLQ $27, Z5, Z6
	VPXORQ Z6, Z5, Z5
	VPMULLQ Z3, Z5, Z5
	VPSRLQ $31, Z5, Z6
	VPXORQ Z6, Z5, Z5
	VPMAXUB Z4, Z5, Z5
	VMOVDQU8 Z5, K1, (DI)
	VPADDQ Z0, Z1, Z1
	ADDQ $64, DI
	SUBQ $64, CX
	JA   loop
	VZEROUPPER
	RET

DATA steps<>+0(SB)/8, $1
DATA steps<>+8(SB)/8, $2
DATA steps<>+16(SB)/8, $3
DATA steps<>+24(SB)/8, $4
DATA steps<>+32(SB)/8, $5
DATA steps<>+40(SB)/8, $6
DATA steps<>+48(SB)/8, $7
DATA steps<>+56(SB)/8, $8
GLOBL steps<>(SB), RODATA|NOPTR, $64
