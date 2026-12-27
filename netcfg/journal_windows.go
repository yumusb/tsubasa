// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netcfg

import (
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// journalDir is where the journals of routes are, and when this system booted: under
// %ProgramData%, which an elevated process can write and an ordinary user cannot.
func journalDir() (dir string, boot int64) {
	if dir = os.Getenv("ProgramData"); dir == "" {
		return "", 0
	}
	return filepath.Join(dir, "tsubasa"), time.Now().Add(-windows.DurationSinceBoot()).Unix()
}
