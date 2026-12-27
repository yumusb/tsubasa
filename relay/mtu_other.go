// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows

package relay

import (
	"net"
	"net/netip"
	"syscall"
)

const errTooLong = syscall.EMSGSIZE

// systemMTU is that of the link which has the address that c's packets go out from.
func systemMTU(c *net.UDPConn) int {
	from := placeAt(c.LocalAddr().(*net.UDPAddr)).Addr().WithZone("")
	links, _ := net.Interfaces()
	for _, l := range links {
		addrs, _ := l.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == from {
				return l.MTU
			}
		}
	}
	return 0
}
