// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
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

// parseLinuxDefaultRoute is the first default route that ip(8) lists. One whose interface has lost its
// line comes after all others: the system leaves it there for seconds after a cable has been pulled.
func parseLinuxDefaultRoute(out string) (gw, iface string, err error) {
	dead := false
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
		if down := slices.Contains(fields, "linkdown"); candidateIface != "" && (iface == "" || dead && !down) {
			gw, iface, dead = candidateGW, candidateIface, down
		}
	}
	if iface == "" {
		return "", "", fmt.Errorf("no default route")
	}
	return gw, iface, nil
}
