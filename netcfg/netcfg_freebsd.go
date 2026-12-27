// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd

package netcfg

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

// FreeBSD's own: the TUN address (ifconfig), the gateway's NAT (pf) and DNS
// (resolvconf).

// ribSkip says a route of the table is not one to read: none here.
func ribSkip(flags int) bool { return false }

// SetupTun gives the interface its address and MTU and brings it up. The
// device is in broadcast mode (tun.Open), so the address's subnet is routed
// to it, as on Linux.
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
	if _, err = run("ifconfig", name, "inet", p.String(), "mtu", fmt.Sprint(mtu), "up"); err != nil || !v6.IsValid() {
		return err
	}
	_, err = run("ifconfig", bsdTun6Args(name, v6)...)
	return err
}

// SetupGateway turns on forwarding and NATs tunSubnet -- an IPv4 network, an
// IPv6 one, or one of each with a comma between -- out the WAN interface
// with pf, and returns a func that undoes both. pf is shared with
// whatever else the host filters with, so:
//
//   - pf off with no rules: tsubasa loads its one NAT rule, turns pf on, and
//     on exit flushes it and turns it off again (loading the module first if
//     need be, and unloading it after);
//   - pf in use, with `nat-anchor "tsubasa"` in its ruleset: the rule goes in
//     that anchor, which is emptied on exit;
//   - pf in use without it: it fails, saying what to add, rather than touch
//     the host's rules.
func SetupGateway(tunSubnet string, _ TunDevice) (func(), error) {
	v4, v6, err := splitCIDRs(strings.Split(tunSubnet, ","))
	if err != nil {
		return nil, err
	}
	if len(v4) > 1 || len(v6) > 1 || len(v4)+len(v6) == 0 {
		return nil, fmt.Errorf("netcfg: gateway subnet %q: one IPv4 network, one IPv6 network, or one of each", tunSubnet)
	}
	var undo []func()
	revert := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
	fail := func(err error) (func(), error) { revert(); return nil, err }
	// set turns a sysctl on and has revert put back what it was.
	set := func(name string) error {
		prev, err := run("sysctl", "-n", name)
		if err != nil {
			return err
		}
		if _, err := run("sysctl", name+"=1"); err != nil {
			return err
		}
		undo = append(undo, func() { _, _ = run("sysctl", name+"="+strings.TrimSpace(prev)) })
		return nil
	}
	var ruleset, what string
	if len(v4) == 1 {
		if _, wan, err := DefaultRoute(); err != nil {
			// As with IPv6 below: a gateway for the other family alone.
			log.Printf("netcfg: this host has no IPv4 default route: %s reaches the server and nothing beyond it", v4[0])
		} else {
			if err := set("net.inet.ip.forwarding"); err != nil {
				return fail(err)
			}
			ruleset, what = pfGatewayRules(v4[0], wan), v4[0]+" out "+wan
		}
	}
	if len(v6) == 1 {
		// Out of the interface of the IPv6 default route, as an address of
		// that interface that is not link-local: named, because the
		// interface in parentheses would stand for its link-local one too.
		_, wan, rerr := ribDefault(unix.AF_INET6)
		src := ""
		if ifc, ierr := net.InterfaceByName(wan); rerr == nil && ierr == nil {
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4() == nil && n.IP.IsGlobalUnicast() {
					src = n.IP.String()
					break
				}
			}
		}
		if src == "" {
			log.Printf("netcfg: this host has no IPv6 way out: %s reaches the server and nothing beyond it", v6[0])
		} else {
			// A host that forwards IPv6 takes no router advertisements,
			// which may be where its own IPv6 route comes from, unless it
			// is told to (RFC 6204 W-3): told first.
			if out, _ := run("ifconfig", wan); nd6AcceptsRA(out) {
				if err := set("net.inet6.ip6.rfc6204w3"); err != nil {
					return fail(err)
				}
			}
			if err := set("net.inet6.ip6.forwarding"); err != nil {
				return fail(err)
			}
			ruleset += pfGateway6Rules(v6[0], wan, src)
			if what != "" {
				what += ", "
			}
			what += v6[0] + " out " + wan + " as " + src
		}
	}
	if ruleset == "" {
		return revert, nil
	}

	if exec.Command("kldstat", "-q", "-m", "pf").Run() != nil {
		if _, err := run("kldload", "pf"); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { _, _ = run("kldunload", "pf") })
	}
	info, err := run("pfctl", "-s", "info")
	if err != nil {
		return fail(err)
	}
	nat, _ := run("pfctl", "-s", "nat")
	rules, _ := run("pfctl", "-s", "rules")
	enabled, hasAnchor, empty := pfState(info, nat, rules)
	load := func(args ...string) error {
		cmd := exec.Command("pfctl", append(args, "-f", "-")...)
		cmd.Stdin = strings.NewReader(ruleset)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("pfctl %s -f -: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	switch {
	case hasAnchor:
		if err := load("-a", pfAnchor); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { _, _ = run("pfctl", "-a", pfAnchor, "-F", "all") })
		if !enabled {
			if _, err := run("pfctl", "-e"); err != nil {
				return fail(err)
			}
			undo = append(undo, func() { _, _ = run("pfctl", "-d") })
		}
		log.Printf("netcfg: gateway on — NAT %s, in pf anchor %q (will revert on exit)", what, pfAnchor)
	case !enabled && empty:
		if err := load(); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { _, _ = run("pfctl", "-F", "all") })
		if _, err := run("pfctl", "-e"); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { _, _ = run("pfctl", "-d") })
		log.Printf("netcfg: gateway on — NAT %s, pf turned on with these rules alone (will revert on exit)", what)
	default:
		return fail(fmt.Errorf("netcfg: pf is in use here, and -gateway does not change a host's own rules: "+
			"add the line\n\tnat-anchor %q\nto the NAT part of /etc/pf.conf and reload it (pfctl -f /etc/pf.conf), "+
			"or NAT %s yourself and leave -gateway off", pfAnchor, what))
	}
	return revert, nil
}

// SetupDNS makes servers the system's only resolvers by way of resolvconf(8),
// as the interface tunName's, and returns a func that takes them out. Where
// /etc/resolv.conf names resolvers that resolvconf was not told of -- a file
// kept by hand, as on a host with a static address -- it fails and the file
// is left as it was: resolvconf writes the file anew, and would lose them.
//
// A run that is killed leaves its entry, and with it a resolv.conf that
// names resolvers only the tunnel reaches, until the next run (which
// replaces the entry, and takes it out when it stops) or `resolvconf -d`.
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
	var conf strings.Builder
	for _, s := range servers {
		fmt.Fprintf(&conf, "nameserver %s\n", s)
	}
	current, _ := os.ReadFile("/etc/resolv.conf")
	listed, _ := exec.Command("resolvconf", "-l").Output()
	if byHand := unmanagedNameservers(string(current), string(listed)); len(byHand) > 0 {
		return nil, fmt.Errorf("netcfg: /etc/resolv.conf here is kept by hand, not by resolvconf (which does not know %s)", strings.Join(byHand, ", "))
	}
	// -x: these alone while the tunnel is up, as on Linux.
	cmd := exec.Command("resolvconf", "-x", "-a", tunName)
	cmd.Stdin = strings.NewReader(conf.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("resolvconf -x -a %s: %v (%s)", tunName, err, strings.TrimSpace(string(out)))
	}
	return func() { _ = exec.Command("resolvconf", "-d", tunName).Run() }, nil
}
