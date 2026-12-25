// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"os"

	"golang.org/x/sys/windows"
)

func journal(*os.File) bool { return false }

// terminal says whether f is a console that shows colours, having told it to.
func terminal(f *os.File) bool {
	h := windows.Handle(f.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return false
	}
	return mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 ||
		windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
}
