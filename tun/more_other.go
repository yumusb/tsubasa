// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package tun

// More is Linux's: a packet that is there is read as one that has to be waited for.
func (d *Device) More([]byte) (n int, ok bool) { return 0, false }
