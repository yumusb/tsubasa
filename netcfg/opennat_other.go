// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package netcfg

// OpenNAT is Linux's.
func OpenNAT(string) (undo func()) { return func() {} }
