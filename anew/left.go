// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package anew

import (
	"encoding/gob"
	"errors"
	"log"
	"net"
	"os"
	"slices"
	"strconv"
)

// What a run leaves the next: sockets and other open files, which the system keeps open
// for the process whatever program it runs, and whatever is to be known of them. That is
// written to a file that is in memory alone and has no name (inMemory).

// leaves tells a run which of its open files that is.
const leaves = "TSUBASA_LEFT"

// left is that file. It begins with the numbers of the others: the sockets, and the rest.
type left struct {
	file *os.File
	from *gob.Decoder
	open [2][]int
}

// Goes says whether a run can leave the next anything, on this system.
const Goes = goes

// Leave has the next run go on with socks and files, and with what write writes. It is
// called once everything stands still, and closes nothing: what is left stays open until
// Over.
func (r *Run) Leave(socks []net.Conn, files []*os.File, write func(*gob.Encoder) error) error {
	l := &left{}
	leave := func(which int, f *os.File) error {
		r.keep = append(r.keep, f)
		raw, err := f.SyscallConn()
		if err != nil {
			return err
		}
		return raw.Control(func(fd uintptr) { l.open[which] = append(l.open[which], int(fd)) })
	}
	for _, c := range socks {
		f, err := c.(interface{ File() (*os.File, error) }).File()
		if err != nil {
			return err
		}
		if err := leave(0, f); err != nil {
			return err
		}
	}
	for _, f := range files {
		if err := leave(1, f); err != nil {
			return err
		}
	}
	var err error
	if l.file, err = inMemory(); err != nil {
		return err
	}
	to := gob.NewEncoder(l.file)
	if err := to.Encode(l.open); err != nil {
		return err
	}
	if err := write(to); err != nil {
		return err
	}
	r.left = l
	return nil
}

// finds is of what the run before has left.
func (r *Run) finds() {
	n, err := strconv.Atoi(os.Getenv(leaves))
	_ = os.Unsetenv(leaves)
	if err != nil {
		return
	}
	l := &left{file: os.NewFile(uintptr(n), "what the run before left")}
	if _, err := l.file.Seek(0, 0); err != nil {
		return
	}
	l.from = gob.NewDecoder(l.file)
	if err := l.from.Decode(&l.open); err != nil {
		log.Printf("%s: what the run before left cannot be read: %v", r.program, err)
		return
	}
	l.passes(false)
	r.left = l
}

// Left is what the run before left, as read reads it, and its sockets and other files. If
// there is nothing, nothing is read, and ok is false. Until this run says that it has it
// (Has) it is there for the next as well: one that does not begin with its settings goes
// back to those before.
func (r *Run) Left(read func(*gob.Decoder) error) (socks []net.Conn, files []*os.File, ok bool) {
	l := r.left
	if l == nil {
		return nil, nil, false
	}
	err := read(l.from)
	own := func(fd int) *os.File { // by a number of its own
		n, e := again(fd)
		if e != nil {
			err = errors.Join(err, e)
			return nil
		}
		return os.NewFile(uintptr(n), "of the run before")
	}
	for _, fd := range l.open[0] {
		if f := own(fd); f != nil {
			c, e := net.FileConn(f)
			_ = f.Close()
			if e != nil {
				err = errors.Join(err, e)
				continue
			}
			socks = append(socks, c)
		}
	}
	for _, fd := range l.open[1] {
		if f := own(fd); f != nil {
			files = append(files, f)
		}
	}
	if err != nil {
		log.Printf("%s: the run before left what cannot be gone on with: %v", r.program, err)
		for _, c := range socks {
			_ = c.Close()
		}
		for _, f := range files {
			_ = f.Close()
		}
		r.Has()
		return nil, nil, false
	}
	return socks, files, true
}

// Has says that this run has what the one before left, and that nobody else is to.
func (r *Run) Has() {
	if l := r.left; l != nil {
		r.left = nil
		for _, fd := range slices.Concat(l.open[:]...) {
			shut(fd)
		}
		_ = l.file.Close()
	}
}

// passes has the next program have those files as well, or whatever else this one starts
// not have them.
func (l *left) passes(on bool) {
	for _, fd := range append(slices.Concat(l.open[:]...), int(l.file.Fd())) {
		pass(fd, on)
	}
}
