// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin || freebsd

package relay

import (
	"net"

	"golang.org/x/sys/unix"
)

const marksItself = false

// uncut has c's datagrams go whole over IPv4, or over IPv6, or not at all: and marked so, as a browser's are, which the system
// does by itself for none.
func uncut(c *net.UDPConn, six bool) {
	level, opt := unix.IPPROTO_IP, unix.IP_DONTFRAG
	if six {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG
	}
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), level, opt, 1) })
	}
}
