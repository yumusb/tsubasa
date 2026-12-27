// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"

	"golang.org/x/sys/windows"
)

func systemMTU(c *net.UDPConn) (mtu int) {
	level, opt := windows.IPPROTO_IP, 73 // IP_MTU
	if overIPv6(placeAt(c.RemoteAddr().(*net.UDPAddr))) {
		level, opt = windows.IPPROTO_IPV6, 72 // IPV6_MTU
	}
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { mtu, _ = windows.GetsockoptInt(windows.Handle(fd), level, opt) })
	}
	return mtu
}

const errTooLong = windows.WSAEMSGSIZE
const marksItself = false

// uncut has c's datagrams go whole over IPv4, or over IPv6, or not at all: and marked so, as a browser's are, which the system
// does by itself for none.
func uncut(c *net.UDPConn, six bool) {
	level, opt := windows.IPPROTO_IP, windows.IP_MTU_DISCOVER
	if six {
		level, opt = windows.IPPROTO_IPV6, windows.IPV6_MTU_DISCOVER
	}
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { _ = windows.SetsockoptInt(windows.Handle(fd), level, opt, windows.IP_PMTUDISC_PROBE) })
	}
}
