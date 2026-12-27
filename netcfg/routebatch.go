// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"encoding/json"
	"net/netip"
)

// routeSpec identifies an exact route, including its next hop. Never remove a
// pre-existing route merely because it also appears in our desired route list.
type routeSpec struct{ prefix, iface, gateway string }

// pinsFor are those of servers (host routes) that one of cidrs covers.
func pinsFor(cidrs, servers []string) ([]string, error) {
	var out []string
	for _, server := range servers {
		ip := netip.MustParsePrefix(server).Addr()
		for _, cidr := range cidrs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				return nil, err
			}
			if p.Contains(ip) {
				out = append(out, server)
				break
			}
		}
	}
	return out, nil
}

// tunnelRouteSpecs are the routes of pins outside, by gateway on wan, and of the other cidrs into tun.
func tunnelRouteSpecs(cidrs, pins []string, tun, wan, gateway string) []routeSpec {
	var out []routeSpec
	pinned := make(map[string]bool)
	for _, p := range pins {
		out = append(out, routeSpec{p, wan, gateway})
		pinned[p] = true
	}
	for _, p := range cidrs {
		if pinned[p] {
			continue
		}
		if p == "0.0.0.0/0" {
			out = append(out, routeSpec{"0.0.0.0/1", tun, ""}, routeSpec{"128.0.0.0/1", tun, ""})
		} else if p == "::/0" {
			out = append(out, routeSpec{"::/1", tun, ""}, routeSpec{"8000::/1", tun, ""})
		} else {
			out = append(out, routeSpec{p, tun, ""})
		}
	}
	return out
}

// parseLinuxRoutes reads `ip -j route show` for one family: IPv6 with v6.
func parseLinuxRoutes(out []byte, v6 bool) (map[routeSpec]bool, error) {
	var rows []struct {
		Dst     string `json:"dst"`
		Dev     string `json:"dev"`
		Gateway string `json:"gateway"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, err
	}
	routes := make(map[routeSpec]bool)
	for _, row := range rows {
		prefix := row.Dst
		if prefix == "default" {
			prefix = "0.0.0.0/0"
			if v6 {
				prefix = "::/0"
			}
		}
		if ip, err := netip.ParseAddr(prefix); err == nil {
			prefix = netip.PrefixFrom(ip, ip.BitLen()).String()
		}
		p, err := netip.ParsePrefix(prefix)
		if err != nil || p.Addr().Is4() == v6 {
			continue
		}
		routes[routeSpec{p.Masked().String(), row.Dev, row.Gateway}] = true
	}
	return routes, nil
}
