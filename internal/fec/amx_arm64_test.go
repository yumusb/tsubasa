// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin && !ios && !purego

package fec

import "testing"

// What finds AMX steps over an instruction the processor does not have and
// says so, and the program goes on.
func TestAnUndefinedInstructionIsSteppedOver(t *testing.T) {
	if withIllCaught(udfTry) {
		t.Fatal("an undefined instruction ran")
	}
	if withIllCaught(amxTry) != (kernels[0].usable) {
		t.Fatal("AMX found once and not again")
	}
}
