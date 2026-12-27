// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin

package netcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// macOS's own: the adapter's address (ifconfig) and DNS (networksetup). A
// Mac is a client here: there is no gateway mode.

// ribSkip says a route of the table is not one to read: a default route
// scoped to an interface, of which every interface with a gateway has one,
// is not the system's default.
func ribSkip(flags int) bool { return flags&unix.RTF_IFSCOPE != 0 }

// SetupTun gives the interface its address and MTU and brings it up. A utun
// is point-to-point: its own address stands for the peer's, and the
// address's subnet is given a route to it, as a broadcast interface has.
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
	p, err := netip.ParsePrefix(addr)
	if err != nil {
		return fmt.Errorf("netcfg: tun-addr %q: %w", addr, err)
	}
	if !p.Addr().Is4() {
		return fmt.Errorf("netcfg: tun-addr %q is not IPv4", addr)
	}
	own := p.Addr().String()
	mask := net.IP(net.CIDRMask(p.Bits(), 32)).String()
	if _, err := run("ifconfig", name, "inet", own, own, "netmask", mask, "mtu", fmt.Sprint(mtu), "up"); err != nil {
		return err
	}
	// A link-local address, without which the interface has no IPv6 and a
	// route for IPv6 cannot name it ("network is unreachable"): SinkIPv6
	// makes one. Where the system has IPv6 off, there is nothing to sink.
	_, _ = run("ifconfig", name, "inet6", "fe80::1%"+name, "prefixlen", "64")
	if v6.IsValid() {
		if _, err := run("ifconfig", bsdTun6Args(name, v6)...); err != nil {
			return err
		}
	}
	for _, net := range []netip.Prefix{p, v6} {
		if !net.IsValid() || net.Bits() == net.Addr().BitLen() {
			continue
		}
		if err := ribWrite(routeSpec{prefix: net.Masked().String(), iface: name}, false); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
	}
	return nil
}

// SetupGateway is not macOS's.
func SetupGateway(string, TunDevice) (func(), error) {
	return nil, errors.New("netcfg: -gateway runs on Linux and FreeBSD")
}

// dnsJournal holds what each network service had for resolvers before
// SetupDNS set its own, until they are put back. It outlives a restart, as
// what networksetup sets does.
const dnsJournal = "/var/db/tsubasa/dns.json"

// SetupDNS makes servers the resolvers of every network service that is on,
// with networksetup(8), and returns a func that gives each service back what
// it had. A run that is killed leaves its resolvers set, and the journal of
// what was there before: the next run puts that back when it stops.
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
	had := map[string][]string{}
	if b, err := os.ReadFile(dnsJournal); err != nil || json.Unmarshal(b, &had) != nil || len(had) == 0 {
		list, err := run("networksetup", "-listallnetworkservices")
		if err != nil {
			return nil, err
		}
		for _, s := range macServices(list) {
			if out, err := run("networksetup", "-getdnsservers", s); err == nil {
				had[s] = macDNSServers(out)
			}
		}
		if len(had) == 0 {
			return nil, errors.New("netcfg: networksetup lists no network service to give resolvers to")
		}
		b, _ := json.Marshal(had)
		if err := os.MkdirAll(filepath.Dir(dnsJournal), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dnsJournal, b, 0o600); err != nil {
			return nil, err
		}
	}
	set := func(service string, to []string) error {
		if len(to) == 0 {
			to = []string{"Empty"} // none of its own: its network's
		}
		_, err := run("networksetup", append([]string{"-setdnsservers", service}, to...)...)
		return err
	}
	revert := func() {
		for s, old := range had {
			_ = set(s, old)
		}
		_ = os.Remove(dnsJournal)
	}
	ours := make([]string, len(servers))
	for i, s := range servers {
		ours[i] = s.String()
	}
	for s := range had {
		if err := set(s, ours); err != nil {
			revert()
			return nil, err
		}
	}
	return revert, nil
}
