// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package ferry

import (
	"net"

	"golang.org/x/sys/unix"
)

// forceRoom is MakeRoom past the system's limit (net.core.rmem_max), which root may.
func forceRoom(u *net.UDPConn) (ok bool) {
	if rc, err := u.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) {
			ok = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, Room) == nil
		})
	}
	return ok
}
