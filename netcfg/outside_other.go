// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !windows && !linux

package netcfg

// InterfaceOutside is Windows's and Linux's: elsewhere the routes that keep a server
// off the tunnel are what a new socket goes by, and nothing is bound.
func InterfaceOutside(tunName, address string) int { return 0 }
