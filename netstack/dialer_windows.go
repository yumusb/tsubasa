// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netstack

import (
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/windows"
)

// Winsock option numbers (ws2ipdef.h). x/sys/windows doesn't export these.
const (
	ipUnicastIf   = 31 // IP_UNICAST_IF   (IPPROTO_IP)
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF (IPPROTO_IPV6)
)

// BindControl is the net.Dialer.Control that binds a socket to the interface
// with index ifaceIndex (IP_UNICAST_IF), whatever the routing table says of
// its destination. A socket of the address family the option is not for takes
// the other option alone.
func BindControl(ifaceIndex int, _ string) func(network, address string, c syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		var soErr error
		if err := c.Control(func(fd uintptr) {
			h := windows.Handle(fd)
			// IPv4 IP_UNICAST_IF takes the index in NETWORK byte order;
			// encode it as such and reinterpret as the host int we pass in.
			var be [4]byte
			binary.BigEndian.PutUint32(be[:], uint32(ifaceIndex))
			err4 := windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf,
				int(binary.LittleEndian.Uint32(be[:])))
			// IPv6 IPV6_UNICAST_IF takes the index in HOST byte order.
			err6 := windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, ifaceIndex)
			// An IPv4 socket refuses the IPv6 option and the other way round:
			// the socket is bound if either took.
			if err4 != nil && err6 != nil {
				soErr = err4
				if len(network) > 0 && network[len(network)-1] == '6' {
					soErr = err6
				}
			}
		}); err != nil {
			return err
		}
		return soErr
	}
}
