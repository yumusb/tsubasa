// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd || darwin

// Package netcfg on FreeBSD and macOS: routes through the routing socket
// (rib_bsd.go), with the same journal of routes as on Linux, by which a run
// removes what a killed one left -- what tsubasa-tun and yamabiko's adapter
// mode need. The TUN address, DNS and the gateway's NAT are each system's
// own (netcfg_freebsd.go, netcfg_darwin.go). yamabiko's gateway for a LAN
// is Linux's alone.
package netcfg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %v (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// DefaultRoute returns the default gateway and the interface it is on.
func DefaultRoute() (gw, iface string, err error) { return ribDefault(unix.AF_INET) }

func ribSnapshot() (map[routeSpec]bool, error) { return ribRoutes(unix.AF_UNSPEC) }

// offHost is the prefixes that are not addresses of this machine. A server
// at one of its own addresses is reached without leaving it, whatever the
// routes say, and a route to such an address cannot be added: it is there.
func offHost(prefixes []string) []string {
	own := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					own[netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()).String()] = true
				}
			}
		}
	}
	var out []string
	for _, p := range prefixes {
		if !own[p] {
			out = append(out, p)
		}
	}
	return out
}

// tableOf is the system's, by the routing socket.
func tableOf(tunName string) (*routeTable, error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	return &routeTable{tun: tunName, snapshot: ribSnapshot, write: writeRIBRoutes, add: ribAdd, del: ribDel, reach: offHost,
		out: func(v6 bool) (gw, iface string, err error) {
			if v6 {
				return ribDefault(unix.AF_INET6)
			}
			return ribDefault(unix.AF_INET)
		}}, nil
}

func ribAdd(r routeSpec) (existed bool, err error) {
	if err = ribWrite(r, false); errors.Is(err, unix.EEXIST) {
		return true, nil
	}
	return false, err
}

func ribDel(r routeSpec) error {
	if err := ribWrite(r, true); !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

// SinkIPv6 routes the host's global IPv6 into tunName, where a client that
// refuses IPv6 answers it, and returns a func that takes the route out.
func SinkIPv6(tunName string) (func(), error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	r := routeSpec{prefix: "2000::/3", iface: tunName}
	if err := ribWrite(r, false); err != nil {
		return nil, err
	}
	return func() { _ = ribWrite(r, true) }, nil
}

// SetupLANGateway is Linux's alone for now.
func SetupLANGateway([]string, string, netip.Addr) (func(), error) {
	return nil, errors.New("netcfg: the LAN gateway (gateway.enabled) runs on Linux only")
}
