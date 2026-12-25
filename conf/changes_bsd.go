// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin || freebsd

package conf

import (
	"context"

	"golang.org/x/sys/unix"
)

// watch calls stir when dir's entries change, which is how a file is
// replaced, or the file itself is written to.
func watch(ctx context.Context, dir, file string, stir func()) error {
	kq, err := unix.Kqueue()
	if err != nil {
		return err
	}
	const over = 1 // the event that ends it
	tell := func(id int, filter, flags, notes int) error {
		var e [1]unix.Kevent_t
		unix.SetKevent(&e[0], id, filter, flags)
		e[0].Fflags = uint32(notes)
		_, err := unix.Kevent(kq, e[:], nil, nil)
		return err
	}
	on := func(path string) (fd int, err error) {
		if fd, err = unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0); err != nil {
			return -1, err
		}
		if err = tell(fd, unix.EVFILT_VNODE, unix.EV_ADD|unix.EV_CLEAR, unix.NOTE_WRITE|unix.NOTE_EXTEND|unix.NOTE_ATTRIB|unix.NOTE_DELETE|unix.NOTE_RENAME); err != nil {
			unix.Close(fd)
			return -1, err
		}
		return fd, nil
	}
	d, err := on(dir)
	if err == nil {
		err = tell(over, unix.EVFILT_USER, unix.EV_ADD, 0)
	}
	if err != nil {
		unix.Close(kq)
		return err
	}
	f, _ := on(file) // none yet: the directory says when there is
	context.AfterFunc(ctx, func() { _ = tell(over, unix.EVFILT_USER, unix.EV_ENABLE, unix.NOTE_TRIGGER) })
	go func() {
		defer unix.Close(kq)
		defer unix.Close(d)
		defer func() { unix.Close(f) }()
		for {
			var e [1]unix.Kevent_t
			n, err := unix.Kevent(kq, nil, e[:], nil)
			if err == unix.EINTR {
				continue
			}
			if err != nil || n != 1 || e[0].Filter == unix.EVFILT_USER {
				return
			}
			stir()
			if int(e[0].Ident) == d { // another file may have the name now
				unix.Close(f)
				f, _ = on(file)
			}
		}
	}()
	return nil
}
