// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"net"
	"net/netip"
	"os"
)

// InterfaceOutside is the index of the interface that address (an IP, or IP:port)
// leaves this host by when the routes of the adapter tunName are left out of the
// table, or 0 when that cannot be told. See wayOutside.
func InterfaceOutside(tunName, address string) int {
	if host, _, err := net.SplitHostPort(address); err == nil {
		address = host
	}
	dst, err := netip.ParseAddr(address)
	if err != nil {
		return 0
	}
	known := map[string]uint32{}
	index := func(name string) uint32 {
		i, ok := known[name]
		if !ok {
			if ifc, err := net.InterfaceByName(name); err == nil {
				i = uint32(ifc.Index)
			}
			known[name] = i
		}
		return i
	}
	var four, six []byte
	if dst.Unmap().Is4() {
		four, _ = os.ReadFile("/proc/net/route")
	} else {
		six, _ = os.ReadFile("/proc/net/ipv6_route")
	}
	idx, _ := wayOutside(linuxRoutes(string(four), string(six), index), dst.WithZone(""), index(tunName))
	return int(idx)
}
