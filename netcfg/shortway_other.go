// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package netcfg

// ShortWay is Linux's.
func ShortWay(string) (undo func()) { return func() {} }
