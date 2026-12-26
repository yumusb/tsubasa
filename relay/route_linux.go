// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"

	"golang.org/x/sys/unix"
)

// routePayload asks the kernel for its cached path MTU. Connecting a UDP
// socket selects a route without transmitting a probe or changing the listener.
func routePayload(peer *net.UDPAddr) int {
	c, err := net.DialUDP("udp", nil, peer)
	if err != nil {
		return 0
	}
	defer c.Close()
	raw, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	level, opt, headers := unix.IPPROTO_IP, unix.IP_MTU, 28
	if peer.IP.To4() == nil {
		level, opt, headers = unix.IPPROTO_IPV6, unix.IPV6_MTU, 48
	}
	var mtu int
	var sockErr error
	err = raw.Control(func(fd uintptr) { mtu, sockErr = unix.GetsockoptInt(int(fd), level, opt) })
	if err != nil || sockErr != nil || mtu-headers < 576 {
		return 0
	}
	return mtu - headers
}
