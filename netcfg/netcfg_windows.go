// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

// Package netcfg — Windows implementation. Addresses the Wintun adapter with
// netsh and installs routes through the IP Helper API (winroute_windows.go), so
// that the whole China set goes in, and comes out, in well under a second.
// Every change is in the active store and is removed on the revert func.
// Gateway/NAT (server mode) is Linux-only.
package netcfg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

func netshRun(args ...string) error {
	if out, err := exec.Command("netsh", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("netsh %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// winIfIndex returns the interface index for the adapter named name, by parsing
// `netsh interface ipv4 show interfaces` (Idx is the first column; Name is last).
func winIfIndex(name string) (int, error) {
	if err := validateInterfaceName(name); err != nil {
		return 0, err
	}
	out, e := exec.Command("netsh", "interface", "ipv4", "show", "interfaces").Output()
	if e != nil {
		return 0, e
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 5 {
			if idx, e2 := strconv.Atoi(f[0]); e2 == nil && strings.Join(f[4:], " ") == name {
				return idx, nil
			}
		}
	}
	return 0, fmt.Errorf("interface %q not found", name)
}

// SetupTun assigns the address + MTU to the (already-created) Wintun adapter.
// The interface can take a moment to become addressable after creation, so the
// address set is retried briefly.
func SetupTun(name, addr string, mtu int) error {
	if err := validateInterfaceName(name); err != nil {
		return err
	}
	if err := validateMTU(mtu); err != nil {
		return err
	}
	addr, v6, err := tunAddrs4(addr)
	if err != nil {
		return err
	}
	addr = strings.TrimSpace(addr)
	ip, ipnet, err := net.ParseCIDR(addr)
	if err != nil {
		return fmt.Errorf("netcfg: tun-addr %q: %w", addr, err)
	}
	if ip.To4() == nil {
		return fmt.Errorf("netcfg: tun-addr %q is not IPv4", addr)
	}
	mask := net.IP(ipnet.Mask).String()
	var setErr error
	for i := 0; i < 10; i++ {
		if setErr = netshRun("interface", "ipv4", "set", "address", "name="+name, "static", ip.String(), mask); setErr == nil {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if setErr != nil {
		return setErr
	}
	if err := netshRun("interface", "ipv4", "set", "subinterface", name, "mtu="+strconv.Itoa(mtu), "store=active"); err != nil {
		return err
	}
	if v6.IsValid() {
		for _, args := range windowsTun6Commands(name, v6, mtu) {
			if err := netshRun(args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// SinkIPv6 routes the host's global IPv6 into the TUN adapter, where a client
// started with BlockIPv6 refuses it, and returns a func that takes the route out.
// The route is in the active store and bound to the adapter, so it also goes if
// the process dies and the adapter with it.
func SinkIPv6(tunName string) (func(), error) {
	idx, err := winIfIndex(tunName)
	if err != nil {
		return nil, err
	}
	if err := netshRun(windowsIPv6SinkArgs(idx, true)...); err != nil {
		return nil, err
	}
	return func() { _ = netshRun(windowsIPv6SinkArgs(idx, false)...) }, nil
}

// SetupDNS gives the TUN adapter servers as its resolvers and the lowest
// interface metric, so Windows asks them first. The settings belong to the
// adapter and go with it; the returned func has nothing to undo.
func SetupDNS(tunName string, servers []netip.Addr) (func(), error) {
	if len(servers) == 0 {
		return func() {}, nil
	}
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	if err := validateDNSServers(servers); err != nil {
		return nil, err
	}
	for _, args := range windowsDNSCommands(tunName, servers) {
		if err := netshRun(args...); err != nil {
			return nil, err
		}
	}
	return func() {}, nil
}

// SetupGateway is Linux-only; the landing/gateway server runs on Linux.
func SetupGateway(string, TunDevice) (func(), error) {
	return nil, fmt.Errorf("netcfg: -gateway is not supported on Windows; run the gateway server on Linux")
}

// DefaultRoute is the gateway of the IPv4 default route, and its interface by the index.
func DefaultRoute() (gw, iface string, err error) {
	gw, idx, err := winDefaultGatewayOf(0, windows.AF_INET)
	return gw, strconv.Itoa(idx), err
}

// tableOf is the system's, by the IP Helper API; its interfaces are called by their indexes.
func tableOf(tunName string) (*routeTable, error) {
	idx, err := winIfIndex(tunName)
	if err != nil {
		return nil, err
	}
	return &routeTable{tun: strconv.Itoa(idx), several: true, snapshot: winRouteSnapshot, write: winWriteRoutes, add: winAddRoute, del: winDelRoute,
		out: func(v6 bool) (gw, iface string, err error) {
			family := uint16(windows.AF_INET)
			if v6 {
				family = windows.AF_INET6
			}
			gw, wan, err := winDefaultGatewayOf(uint32(idx), family)
			return gw, strconv.Itoa(wan), err
		}}, nil
}

// SetupLANGateway is Linux's alone for now.
func SetupLANGateway([]string, string, netip.Addr) (func(), error) {
	return nil, errors.New("netcfg: the LAN gateway (gateway.enabled) runs on Linux only")
}
