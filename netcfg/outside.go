// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"encoding/hex"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// routeRow is a row of a routing table, as far as choosing a destination's
// way out needs it.
type routeRow struct {
	prefix netip.Prefix
	iface  uint32
	metric uint64 // the route's and its interface's together
	up     bool   // the interface is connected
}

// wayOutside is the interface the system would send dst by if the interface
// skip (the tunnel's adapter) were not there: the longest prefix that holds
// dst, then the lowest metric, among the routes of connected interfaces. A
// client whose adapter takes the host's traffic sends its own wire this way,
// bound to the interface, so that the wire never rides in the tunnel -- nor
// in a route on an interface that is no longer connected, which a system can
// keep in its table.
func wayOutside(rows []routeRow, dst netip.Addr, skip uint32) (iface uint32, ok bool) {
	dst = dst.Unmap()
	var best routeRow
	for _, r := range rows {
		if r.iface == skip || !r.up || !r.prefix.IsValid() || r.prefix.Addr().Is4() != dst.Is4() || !r.prefix.Contains(dst) {
			continue
		}
		if !ok || r.prefix.Bits() > best.prefix.Bits() || (r.prefix.Bits() == best.prefix.Bits() && r.metric < best.metric) {
			best, ok = r, true
		}
	}
	return best.iface, ok
}

// linuxRoutes reads the rows of Linux's tables as it gives them in /proc/net: four is
// "route", six "ipv6_route". index is an interface's by its name.
func linuxRoutes(four, six string, index func(string) uint32) (rows []routeRow) {
	add := func(dst, name, metric, flags string, bits, base int) {
		b, err := hex.DecodeString(dst)
		if len(b) == 4 {
			slices.Reverse(b) // as the machine has it
		}
		a, ok := netip.AddrFromSlice(b)
		m, err2 := strconv.ParseUint(metric, base, 64)
		f, err3 := strconv.ParseUint(flags, 16, 32)
		const up, reject = 1, 0x200
		if err == nil && err2 == nil && err3 == nil && ok && f&(up|reject) == up {
			rows = append(rows, routeRow{netip.PrefixFrom(a, bits), index(name), m, true})
		}
	}
	for line := range strings.Lines(four) {
		// name, destination, gateway, flags, refcnt, use, metric, mask
		if f := strings.Fields(line); len(f) >= 8 {
			if mask, err := strconv.ParseUint(f[7], 16, 32); err == nil {
				add(f[1], f[0], f[6], f[3], bits.OnesCount32(uint32(mask)), 10)
			}
		}
	}
	for line := range strings.Lines(six) {
		// destination, its length, source, its length, next hop, metric, refcnt, use, flags, name
		if f := strings.Fields(line); len(f) == 10 && f[3] == "00" {
			if n, err := strconv.ParseUint(f[1], 16, 8); err == nil {
				add(f[0], f[9], f[5], f[8], int(n), 16)
			}
		}
	}
	return rows
}
