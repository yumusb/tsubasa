// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import "golang.org/x/sys/windows"

// GoFirst has the process go before other programs that want the processor too: a packet
// takes little of it, and waited for it behind whatever computes. A priority that somebody
// has given the process stays.
func GoFirst() {
	p := windows.CurrentProcess()
	if class, _ := windows.GetPriorityClass(p); class == windows.NORMAL_PRIORITY_CLASS {
		_ = windows.SetPriorityClass(p, windows.ABOVE_NORMAL_PRIORITY_CLASS)
	}
}
