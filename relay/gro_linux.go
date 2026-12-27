// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package relay

import (
	"errors"

	"golang.org/x/sys/unix"

	"github.com/AFK-in-RL/tsubasa/ferry"
)

// groConn reads a socket whose datagrams the kernel hands over several at a
// time (UDP generic receive offload, Linux 5.0): those of one size that came
// together go up its stack as one, and are one read here, given out one by
// one. A system call for each was the most of what a download cost the client.
// One goroutine reads it at a time.
type groConn struct {
	sock
	buf  []byte
	left []byte // of the last read, not yet given out
	size int    // each datagram's, but for a shorter last
	oob  [64]byte
}

// coalesced is c, reading datagrams together where the kernel can.
func coalesced(c sock) wireConn {
	rc, err := c.SyscallConn()
	if err != nil {
		return c
	}
	var refused error
	if err := rc.Control(func(fd uintptr) { refused = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1) }); err != nil || refused != nil {
		return c
	}
	return &groConn{sock: c, buf: make([]byte, 1<<16)}
}

func (g *groConn) Read(p []byte) (int, error) {
	if len(g.left) == 0 {
		n, oobn, _, _, err := g.ReadMsgUDPAddrPort(g.buf, g.oob[:])
		for errors.Is(err, errTooLong) {
			n, oobn, _, _, err = g.ReadMsgUDPAddrPort(g.buf, g.oob[:])
		}
		if err != nil {
			return 0, err
		}
		g.left, g.size = g.buf[:n], n
		if size := ferry.SegmentSize(g.oob[:oobn]); size > 0 {
			g.size = size
		}
	}
	d := g.left[:min(g.size, len(g.left))]
	g.left = g.left[len(d):]
	return copy(p, d), nil
}
