// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package netcfg

// ClearTun is Linux's, where an adapter outlives the program that made it (tun.Of).
func ClearTun(string) {}
