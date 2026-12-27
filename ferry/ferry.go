// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package ferry carries bytes from one connection to another, and holds no memory
// while none come.
//
// io.Copy takes 32 kB before its first read and keeps them for as long as the
// connection lives. Most of the connections of a phone, a desk or a server are open
// and quiet, and the two of those that each had were more than all the rest of it:
// with two hundred open they were 13 of the 25 MB a client had in use, on a phone
// that ends the client at 50.
package ferry

import (
	"io"
	"net"
	"sync"
)

// Waiter is a source that can be waited for with nothing in hand.
type Waiter interface {
	// WaitRead returns true once a Read would not wait: something has come, or
	// nothing more will. It returns false, at once, where that cannot be told.
	WaitRead() bool
}

// Wait is WaitRead of a Waiter, and the same of a socket where the system lets it
// be asked.
func Wait(src any) bool {
	switch s := src.(type) {
	case Waiter:
		return s.WaitRead()
	case *net.TCPConn:
		return waitSocket(s)
	case *net.UDPConn:
		return waitSocket(s)
	}
	return false
}

type (
	room     [32 << 10]byte
	datagram [1<<16 - 1]byte
)

var (
	rooms     = sync.Pool{New: func() any { return new(room) }}
	datagrams = sync.Pool{New: func() any { return new(datagram) }}
)

// Join carries both ways between two connections until neither has more to give, and closes
// them. That one has ended is passed on as an end, and that it broke off as that, behind all
// that it gave.
func Join(a, b io.ReadWriteCloser) { JoinUntil(a, b, never) }

func never(error) bool { return false }

// JoinUntil is Join of two that may be told to stand still: stands knows the error of a Read or
// a Write that was. Unless either has broken they are left as they are then, for somebody to
// join again, and it returns true. What the one gave and the other did not take is given back
// to it (Unread).
func JoinUntil(a, b io.ReadWriteCloser, stands func(error) bool) bool {
	var mu sync.Mutex
	x, y := &side{c: a, mu: &mu, stands: stands}, &side{c: b, mu: &mu, stands: stands}
	var ways sync.WaitGroup
	ways.Go(func() { x.give(y) })
	ways.Go(func() { y.give(x) })
	ways.Wait()
	if x.stood || y.stood {
		if !x.broke && !y.broke {
			return true
		}
		Cut(a)
		Cut(b)
	}
	_ = a.Close()
	_ = b.Close()
	return false
}

// side is one of two connections that are joined.
type side struct {
	c      io.ReadWriteCloser
	stands func(error) bool
	mu     *sync.Mutex // the two's; it guards what follows

	ended bool // it has given all, and the other was told so
	stood bool // it was told to stand still
	broke bool // it has broken, and
	lost  bool // takes no more
	shut  bool // it was closed whole when the other ended, for want of a half-close
}

// give carries what s gives to the other.
func (s *side) give(to *side) {
	err := carry(to.c, s.c, s.stands, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		to.broke, to.lost = true, true
		if to.ended { // else what it gave before is on its way yet, and s is cut behind that
			go Cut(s.c)
		}
	})
	s.mu.Lock()
	if s.stood = s.stands(err); s.stood {
		s.mu.Unlock()
		return
	}
	s.ended = s.shut || err == io.EOF && !s.lost // an end behind a Write that failed is none
	if s.broke = !s.ended; s.ended {
		if half, ok := to.c.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		} else {
			to.shut = true
			_ = to.c.Close()
		}
	}
	s.mu.Unlock()
	if !s.ended {
		_ = s.c.Close()
		Cut(to.c)
	}
}

// carry gives dst what comes of src, and returns why no more does. It takes a buffer once there
// is something to put in it, where src can be waited for. When a Write fails lost is called, and
// what comes after goes nowhere: left where it is, it could be what src waits to be rid of before
// it takes what dst gave.
func carry(dst io.Writer, src io.Reader, stands func(error) bool, lost func()) error {
	for drained := true; ; {
		if drained {
			Wait(src)
		}
		b := rooms.Get().(*room)
		n, err := src.Read(b[:])
		if n > 0 && dst != nil {
			if m, werr := dst.Write(b[:n]); stands(werr) {
				if back, ok := src.(interface{ Unread(p []byte) }); ok {
					back.Unread(b[m:n])
				}
				err = werr
			} else if werr != nil {
				dst = nil
				lost()
			}
		}
		rooms.Put(b)
		if err != nil {
			return err
		}
		drained = n < len(b) // else there is more, and nothing to wait for
	}
}

// Cut breaks a connection off, so that whoever is at its other end sees that it was, and
// does not take what came for all there was.
func Cut(c io.Closer) {
	switch c := c.(type) {
	case interface{ Cut() }:
		c.Cut()
	case *net.TCPConn:
		_ = c.SetLinger(0)
	}
	_ = c.Close()
}

// Datagram waits for the next datagram of src and hands it to use, whose it is until
// use returns.
func Datagram(src io.Reader, use func(p []byte)) error {
	Wait(src)
	b := datagrams.Get().(*datagram)
	defer datagrams.Put(b)
	n, err := src.Read(b[:])
	if n > 0 || err == nil { // one of no bytes is still one
		use(b[:n])
	}
	return err
}

// Datagrams is Datagram of as many as are there at once.
func Datagrams(src io.Reader, use func(ps [][]byte)) error {
	if u, ok := src.(*net.UDPConn); ok {
		return takeRun(u, use)
	}
	return Datagram(src, func(p []byte) { use([][]byte{p}) })
}
