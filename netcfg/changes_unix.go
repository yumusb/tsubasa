// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux || darwin || freebsd

package netcfg

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// hearSocket is hearChanges on fd, a non-blocking socket on which the kernel
// says what changes, a message of it at a time; counts says of which.
func hearSocket(fd int, counts func(msg []byte) bool, changed func()) func(context.Context) {
	f := os.NewFile(uintptr(fd), "network changes")
	return func(ctx context.Context) {
		defer f.Close()
		defer context.AfterFunc(ctx, func() { _ = f.Close() })()
		for buf := make([]byte, 64<<10); ; {
			n, err := f.Read(buf)
			switch {
			case errors.Is(err, unix.ENOBUFS): // more than the socket holds: some of it was a change
				changed()
			case err != nil:
				return
			case counts(buf[:n]):
				changed()
			}
		}
	}
}
