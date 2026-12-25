// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

const maxMTU = 65535

func validateMTU(mtu int) error {
	if mtu <= 0 || mtu > maxMTU {
		return fmt.Errorf("netcfg: mtu %d out of range 1..%d", mtu, maxMTU)
	}
	return nil
}

func validateInterfaceName(name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("netcfg: interface name is empty")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return fmt.Errorf("netcfg: interface name %q contains control character", name)
		}
	}
	return nil
}

func normalizeIPv4CIDRs(cidrs []string) ([]string, error) {
	out := make([]string, 0, len(cidrs))
	seen := make(map[string]bool, len(cidrs))
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(raw)
		if err != nil || !pfx.Addr().Is4() {
			return nil, fmt.Errorf("netcfg: invalid IPv4 CIDR %q", raw)
		}
		normalized := pfx.Masked().String()
		if !seen[normalized] {
			seen[normalized] = true
			out = append(out, normalized)
		}
	}
	return out, nil
}

// splitCIDRs is cidrs normalised and told apart by family, each once.
func splitCIDRs(cidrs []string) (v4, v6 []string, err error) {
	seen := make(map[string]bool, len(cidrs))
	for _, raw := range cidrs {
		if raw = strings.TrimSpace(raw); raw == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("netcfg: invalid CIDR %q", raw)
		}
		c := pfx.Masked().String()
		if seen[c] {
			continue
		}
		seen[c] = true
		if pfx.Addr().Is4() {
			v4 = append(v4, c)
		} else {
			v6 = append(v6, c)
		}
	}
	return v4, v6, nil
}

// tunAddrs are a TUN's addresses as tun-addr gives them: one, or an IPv4 and
// an IPv6 one with a comma between.
func tunAddrs(addr string) (v4, v6 netip.Prefix, err error) {
	for _, raw := range strings.Split(addr, ",") {
		if raw = strings.TrimSpace(raw); raw == "" {
			continue
		}
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return v4, v6, fmt.Errorf("netcfg: tun-addr %q: %w", raw, err)
		}
		slot := &v6
		if p.Addr().Is4() {
			slot = &v4
		}
		if slot.IsValid() {
			return v4, v6, fmt.Errorf("netcfg: tun-addr %q names two addresses of one family", addr)
		}
		*slot = p
	}
	if !v4.IsValid() && !v6.IsValid() {
		return v4, v6, fmt.Errorf("netcfg: tun-addr is empty")
	}
	return v4, v6, nil
}

// TunAddrs is tun-addr taken apart: the IPv4 address and the IPv6 one, each
// valid where it is given.
func TunAddrs(addr string) (v4, v6 netip.Prefix, err error) { return tunAddrs(addr) }

// TunSubnets are the networks of a TUN's addresses, as SetupGateway takes
// them: with a comma between where there are two.
func TunSubnets(addr string) (string, error) {
	v4, v6, err := tunAddrs(addr)
	if err != nil {
		return "", err
	}
	var out []string
	for _, p := range []netip.Prefix{v4, v6} {
		if p.IsValid() {
			out = append(out, p.Masked().String())
		}
	}
	return strings.Join(out, ","), nil
}

// tunAddrs4 is tunAddrs where a TUN is set up from its IPv4 address and may
// have an IPv6 one beside it: the IPv4 one as it is written, and the other.
func tunAddrs4(addr string) (string, netip.Prefix, error) {
	v4, v6, err := tunAddrs(addr)
	if err != nil {
		return "", v6, err
	}
	if !v4.IsValid() {
		return "", v6, fmt.Errorf("netcfg: tun-addr %q: an IPv4 address is needed on this system", addr)
	}
	return v4.String(), v6, nil
}

// serverPrefixes are the servers as host routes, each once: IPv4 /32s and
// IPv6 /128s (an IPv4-mapped IPv6 address is its IPv4 one).
func serverPrefixes(servers []*net.UDPAddr) (v4, v6 []string, err error) {
	seen := make(map[string]bool, len(servers))
	for _, s := range servers {
		if s == nil {
			continue
		}
		a, ok := netip.AddrFromSlice(s.IP)
		if !ok || a.Unmap().IsUnspecified() {
			return nil, nil, fmt.Errorf("netcfg: server address %q is not an address", s.IP)
		}
		a = a.Unmap()
		p := netip.PrefixFrom(a, a.BitLen()).String()
		if seen[p] || a.IsLoopback() { // on this machine: no gateway leads there
			continue
		}
		seen[p] = true
		if a.Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6, nil
}

// splitRouteSpecs is a split tunnel: the servers and the direct set out the
// physical gateways, the rest of IPv4 into tun as the two halves 0.0.0.0/1 and
// 128.0.0.0/1 (more specific than the real default route, which stays as a
// fallback). IPv6 servers are pinned too, out the IPv6 gateway: the host's
// IPv6 may be routed into the tunnel (SinkIPv6), and the tunnel's own
// packets to such a server with it.
func splitRouteSpecs(direct, servers4, servers6 []string, tun, wan4, gw4, wan6, gw6 string) []routeSpec {
	var routes []routeSpec
	for _, pfx := range servers4 { // server IPs direct (no wire loop)
		routes = append(routes, routeSpec{pfx, wan4, gw4})
	}
	for _, pfx := range servers6 {
		routes = append(routes, routeSpec{pfx, wan6, gw6})
	}
	for _, c := range direct { // the direct set (China etc.) via the old gateway
		routes = append(routes, routeSpec{c, wan4, gw4})
	}
	for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1"} { // default via tunnel
		routes = append(routes, routeSpec{half, tun, ""})
	}
	return routes
}

func parseLinuxDefaultRoute(out string) (gw, iface string, err error) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		var candidateGW, candidateIface string
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "via":
				candidateGW = fields[i+1]
			case "dev":
				candidateIface = fields[i+1]
			}
		}
		if candidateIface != "" {
			return candidateGW, candidateIface, nil
		}
	}
	return "", "", fmt.Errorf("no default route")
}

func parseWindowsDefaultRoute(out string) (gw string, idx int, err error) {
	bestMetric := math.MaxInt
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		// netsh columns: Publish Type Metric Prefix Idx Gateway/InterfaceName.
		if len(fields) < 6 || fields[3] != "0.0.0.0/0" {
			continue
		}
		metric, metricErr := strconv.Atoi(fields[2])
		candidateIdx, idxErr := strconv.Atoi(fields[4])
		if metricErr != nil || idxErr != nil || candidateIdx <= 0 || metric >= bestMetric {
			continue
		}
		candidateGW := fields[5]
		if ip := net.ParseIP(candidateGW); ip == nil || ip.To4() == nil {
			continue
		}
		bestMetric, gw, idx = metric, candidateGW, candidateIdx
	}
	if idx == 0 {
		return "", 0, fmt.Errorf("no default route")
	}
	return gw, idx, nil
}
