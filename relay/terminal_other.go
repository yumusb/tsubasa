// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !windows

package relay

import (
	"fmt"
	"os"
	"syscall"
)

// journal says whether f goes to systemd's journal (JOURNAL_STREAM).
func journal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil {
		return false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && os.Getenv("JOURNAL_STREAM") == fmt.Sprintf("%d:%d", s.Dev, s.Ino)
}

// terminal says whether f is a terminal that shows colours.
func terminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb"
}
