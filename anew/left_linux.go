// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package anew

import (
	"os"

	"golang.org/x/sys/unix"
)

const goes = true

func inMemory() (*os.File, error) {
	fd, err := unix.MemfdCreate("tsubasa", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, os.NewSyscallError("memfd_create", err)
	}
	return os.NewFile(uintptr(fd), "what the next run goes on with"), nil
}

func again(fd int) (int, error) { return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0) }
func shut(fd int)               { _ = unix.Close(fd) }

func pass(fd int, on bool) {
	flags := unix.FD_CLOEXEC
	if on {
		flags = 0
	}
	_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, flags)
}
