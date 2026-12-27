// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package netcfg

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// journalDir is where the journals of routes are, and when this system booted; "" when that
// cannot be read (then nothing is journaled). /run is cleared at boot, as the routes are.
func journalDir() (dir string, boot int64) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return "", 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "btime "); ok {
			if boot, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64); err == nil {
				return "/run/tsubasa", boot
			}
		}
	}
	return "", 0
}
