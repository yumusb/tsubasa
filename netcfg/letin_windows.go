// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netcfg

import "net/netip"

// LetIn has the firewall let in what comes from the addresses from to the adapter's
// own: by a network it does not know Windows lets in nothing no rule is for. None
// takes it back. The rule outlives a run that was killed; it is for those addresses
// alone, and the next run of a network replaces it.
func LetIn(own netip.Addr, from []netip.Prefix) error {
	_ = netshRun(windowsLetInArgs(own, nil)...) // there may be none
	if len(from) == 0 {
		return nil
	}
	return netshRun(windowsLetInArgs(own, from)...)
}
