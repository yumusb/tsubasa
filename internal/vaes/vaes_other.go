// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !amd64 || purego

package vaes

var width = 0

func expand(*table, *[KeySize]byte) { panic("vaes") }

func xor512(*table, *byte, *byte, int, *[nonceSize]byte) { panic("vaes") }

func xor256(*table, *byte, *byte, int, *[nonceSize]byte, *[32]byte) { panic("vaes") }

func seal512(*table, *byte, *byte, int, *[nonceSize]byte, *[16]byte, int, *[tagSize]byte) {
	panic("vaes")
}

func open512(*table, *byte, *byte, int, *[nonceSize]byte, *[16]byte, int, *[tagSize]byte) {
	panic("vaes")
}

func seal256(*table, *byte, *byte, int, *[nonceSize]byte, *[16]byte, int, *[tagSize]byte, *[32]byte, int) {
	panic("vaes")
}

func open256(*table, *byte, *byte, int, *[nonceSize]byte, *[16]byte, int, *[tagSize]byte, *[32]byte, int) {
	panic("vaes")
}
