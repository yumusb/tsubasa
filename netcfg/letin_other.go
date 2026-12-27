// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !windows

package netcfg

import "net/netip"

// LetIn is for Windows: elsewhere a firewall that keeps an adapter shut is one that
// somebody set up, and theirs to open.
func LetIn(netip.Addr, []netip.Prefix) error { return nil }
