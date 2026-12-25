// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !unix

package ferry

import "syscall"

// waitSocket: on Windows a socket can be waited for only by a read of its own, one more
// for each time that something comes.
func waitSocket(syscall.Conn) bool { return false }
