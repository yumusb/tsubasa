// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin

package procmatch

import (
	"fmt"
	"os/exec"
)

// Listening is what takes in TCP connections on this machine, and whose each is.
func Listening() ([]Flow, error) {
	out, err := exec.Command("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn").Output()
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("lsof: %w", err)
	}
	return parseLsof(string(out)), nil
}
