// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build amd64 && !purego

#include "textflag.h"

// func read(p *byte, n int)
TEXT ·read(SB), NOSPLIT, $0-16
	MOVQ p+0(FP), AX
	MOVQ n+8(FP), CX
	ADDQ AX, CX
line:
	CMPQ AX, CX
	JAE  done
	PREFETCHT0 (AX)
	ADDQ $64, AX
	JMP  line
done:
	RET

// func write(p *byte, n int)
// PREFETCHW, which the assembler has no name for, and which a processor
// without it takes for nothing.
TEXT ·write(SB), NOSPLIT, $0-16
	MOVQ p+0(FP), AX
	MOVQ n+8(FP), CX
	ADDQ AX, CX
line:
	CMPQ AX, CX
	JAE  done
	BYTE $0x0F; BYTE $0x0D; BYTE $0x08 // PREFETCHW (AX)
	ADDQ $64, AX
	JMP  line
done:
	RET
