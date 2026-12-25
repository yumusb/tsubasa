// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package conf

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

// watch calls stir when something in dir, where the file is, has changed.
func watch(ctx context.Context, dir, _ string, stir func()) error {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "inotify")
	if _, err := unix.InotifyAddWatch(fd, dir, unix.IN_CLOSE_WRITE|unix.IN_MOVE|unix.IN_CREATE|unix.IN_DELETE); err != nil {
		f.Close()
		return err
	}
	context.AfterFunc(ctx, func() { f.Close() })
	go func() {
		for buf := make([]byte, 4096); ; stir() {
			if _, err := f.Read(buf); err != nil {
				return
			}
		}
	}()
	return nil
}
