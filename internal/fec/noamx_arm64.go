// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build (!darwin || ios) && !purego

package fec

func amxKernels() []kernel { return nil }

// sumRuns is not called: no kernel here has sum.
func sumRuns(dsts, srcs, coeffs [][]byte, l int) { panic("fec: no kernel adds many sources") }
