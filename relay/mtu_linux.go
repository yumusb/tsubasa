// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"

	"golang.org/x/sys/unix"
)

func systemMTU(c *net.UDPConn) (mtu int) {
	level, opt := unix.IPPROTO_IP, unix.IP_MTU
	if overIPv6(placeAt(c.RemoteAddr().(*net.UDPAddr))) {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_MTU
	}
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { mtu, _ = unix.GetsockoptInt(int(fd), level, opt) })
	}
	return mtu
}

const errTooLong = unix.EMSGSIZE

// marksItself: the system marks packets not to be cut on the way, but for those that are longer than it has heard that the way
// takes. Those it cuts, and refuses to segment runs of them: so a server hears of it (batchWriter.takeLong), whoever its client.
const marksItself = true

// uncut has c's datagrams go whole over IPv4, or over IPv6, or not at all, whatever the system has heard of the way: what is too
// long shows in what arrives.
func uncut(c *net.UDPConn, six bool) {
	level, opt, whole := unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE
	if six {
		level, opt, whole = unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE
	}
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), level, opt, whole) })
	}
}
