// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
)

// routeSpec identifies an exact route, including its next hop. Never remove a
// pre-existing route merely because it also appears in our desired route list.
type routeSpec struct{ prefix, iface, gateway string }

type routeSnapshot func() (map[routeSpec]bool, error)
type routeWriter func([]routeSpec, bool) error // bool means delete

// routesOfBothFamilies sends cidrs into tun, each family by itself: its
// networks, and the servers of that family they cover kept on the way out4
// or out6 gives. keep, when set, has the last word on which servers need a
// route of their own.
func routesOfBothFamilies(cidrs []string, servers []*net.UDPAddr, tun string, out4, out6 func() (gw, iface string, err error), keep func([]string) []string) ([]routeSpec, error) {
	cidrs4, cidrs6, err := splitCIDRs(cidrs)
	if err != nil {
		return nil, err
	}
	servers4, servers6, err := serverPrefixes(servers)
	if err != nil {
		return nil, err
	}
	var routes []routeSpec
	for _, f := range []struct {
		cidrs, servers []string
		out            func() (gw, iface string, err error)
	}{{cidrs4, servers4, out4}, {cidrs6, servers6, out6}} {
		pins, err := pinsFor(f.cidrs, f.servers)
		if err != nil {
			return nil, err
		}
		if keep != nil {
			pins = keep(pins)
		}
		var gw, wan string
		if len(pins) > 0 {
			if gw, wan, err = f.out(); err != nil {
				return nil, fmt.Errorf("tunnel routes need a default route to pin server IPs: %w", err)
			}
		}
		routes = append(routes, tunnelRouteSpecs(f.cidrs, pins, tun, wan, gw)...)
	}
	return routes, nil
}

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
		} // the tunnel endpoint itself must stay direct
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

// installRoutes keeps batch startup fast while making rollback ownership-aware.
// Verify the resulting table: command interpreters can report success even
// when a command inside the batch failed.
func installRoutes(wanted []routeSpec, snapshot routeSnapshot, write routeWriter) (func(), error) {
	before, err := snapshot()
	if err != nil {
		return nil, fmt.Errorf("read routes before install: %w", err)
	}
	seen := make(map[routeSpec]bool)
	var candidates []routeSpec
	for _, r := range wanted {
		if !before[r] && !seen[r] {
			candidates = append(candidates, r)
			seen[r] = true
		}
	}
	if len(candidates) == 0 {
		return func() {}, nil
	}
	writeErr := write(candidates, false)
	after, readErr := snapshot()
	var added []routeSpec
	var missing int
	for _, r := range candidates {
		if readErr != nil || after[r] {
			added = append(added, r)
		} else {
			missing++
		}
	}
	// Remove tunnel defaults before host exceptions. Once-only cleanup cannot
	// accidentally delete a route another process installs after our rollback.
	for i, j := 0, len(added)-1; i < j; i, j = i+1, j-1 {
		added[i], added[j] = added[j], added[i]
	}
	var once sync.Once
	var cleanupErr error
	cleanup := func() {
		once.Do(func() {
			if len(added) > 0 {
				cleanupErr = write(added, true)
			}
			if cleanupErr != nil {
				log.Printf("netcfg: route rollback failed: %v", cleanupErr)
			}
		})
	}
	if writeErr != nil || readErr != nil || missing > 0 {
		cleanup()
		var missingErr error
		if missing > 0 {
			missingErr = fmt.Errorf("%d requested routes missing after install", missing)
		}
		return nil, errors.Join(writeErr, readErr, missingErr, cleanupErr)
	}
	return cleanup, nil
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
