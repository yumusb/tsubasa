// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd || darwin

package netcfg

import "golang.org/x/sys/unix"

// journalDir is where the journals of routes are, and when this system booted; "" when that
// cannot be read (then nothing is journaled). /var/run is cleared at boot, as the routes are.
func journalDir() (dir string, boot int64) {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil || tv.Sec == 0 {
		return "", 0
	}
	return "/var/run/tsubasa", tv.Sec
}
