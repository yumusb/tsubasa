// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build unix

package ferry

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// waitSocket asks the system whether there is something to read, in place of the read that
// would have found nothing: no more calls than a Read that waits makes. A read that leaves
// what it finds (MSG_PEEK) would not do. It leaves the bytes and takes the error: where the
// far end had reset the connection, the Read after it found an end.
func waitSocket(c syscall.Conn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	asked := false
	_ = raw.Read(func(fd uintptr) bool {
		if asked {
			return true // told
		}
		asked = true
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
		return n != 0 || err != nil
	})
	return true // closed, or past its deadline: the Read says so
}
