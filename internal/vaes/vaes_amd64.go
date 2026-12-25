// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build amd64 && !purego

package vaes

import "golang.org/x/sys/cpu"

//go:generate go run gen.go

// The processor's own report (leaf 7 of CPUID): x/sys/cpu has the wide AES
// and multiply only together with AVX-512.
func cpuid7() (ecx uint32)

//go:noescape
func expand(t *table, key *[KeySize]byte)

//go:noescape
func xor512(t *table, dst, src *byte, n int, nonce *[nonceSize]byte)

//go:noescape
func xor256(t *table, dst, src *byte, n int, nonce *[nonceSize]byte, last *[32]byte)

//go:noescape
func seal512(t *table, dst, src *byte, n int, nonce *[nonceSize]byte, aad *[16]byte, na int, tag *[tagSize]byte)

//go:noescape
func open512(t *table, dst, src *byte, n int, nonce *[nonceSize]byte, aad *[16]byte, na int, tag *[tagSize]byte)

//go:noescape
func seal256(t *table, dst, src *byte, n int, nonce *[nonceSize]byte, aad *[16]byte, na int, tag *[tagSize]byte, last *[32]byte, rest int)

//go:noescape
func open256(t *table, dst, src *byte, n int, nonce *[nonceSize]byte, aad *[16]byte, na int, tag *[tagSize]byte, last *[32]byte, rest int)

// width is of the registers in use: 512, 256, or 0 where the processor has
// neither form. (x/sys/cpu reports AVX2 only where the system keeps the wide
// registers across switches of thread.)
var width = func() int {
	x := &cpu.X86
	const both = 1<<9 | 1<<10 // VAES, VPCLMULQDQ
	switch {
	case !x.HasAVX2 || !x.HasAES || cpuid7()&both != both:
		return 0
	case x.HasAVX512F && x.HasAVX512BW && x.HasAVX512VL && x.HasBMI2:
		return 512
	}
	return 256
}()
