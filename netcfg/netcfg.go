// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

// Package netcfg wraps the host networking changes the VPN modes make — TUN
// address setup, gateway NAT, and route installation — each returning a revert
// func so every change is undone on exit (the box's networking is only altered
// for the process lifetime). Shared by tsubasa-tun and yamabiko, implemented
// per-OS: Linux via ip/iptables (this file), Windows via netsh.
package netcfg

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"unicode"
)

// IPRun runs `ip <args>`, returning a descriptive error on failure.
func IPRun(args ...string) error {
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// IptRun runs `iptables <args>`.
func IptRun(args ...string) error {
	args = append([]string{"-w"}, args...)
	if out, err := exec.Command("iptables", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("iptables %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// restoreForwarding puts net.ipv4.ip_forward back to what a gateway found, once
// the gateway has taken its own rules out -- unless another gateway of
// tsubasa's or yamabiko's is still on the host, which needs it on. (That one
// found it on and leaves it on: after gateways that overlapped, forwarding
// stays on until the host turns it off.)
func restoreForwarding(prev string) {
	if prev == "1" {
		return
	}
	ipt, _ := exec.Command("iptables", "-w", "-t", "nat", "-S").Output()
	nft, _ := exec.Command("nft", "list", "tables").Output()
	if otherGateways(string(ipt), string(nft)) {
		log.Printf("netcfg: IP forwarding is left on: another gateway is still running on this host")
		return
	}
	_ = exec.Command("sysctl", "-w", "net.ipv4.ip_forward="+prev).Run()
}

// DefaultRoute returns the current default gateway IP and WAN interface.
func DefaultRoute() (gw, iface string, err error) {
	out, e := exec.Command("ip", "route", "show", "default").Output()
	if e != nil {
		return "", "", e
	}
	return parseLinuxDefaultRoute(string(out))
}

// defaultRoute6 is DefaultRoute for IPv6.
func defaultRoute6() (gw, iface string, err error) {
	out, e := exec.Command("ip", "-6", "route", "show", "default").Output()
	if e != nil {
		return "", "", e
	}
	return parseLinuxDefaultRoute(string(out))
}

// SetupTun assigns the address and brings the interface up. These commands are
// scoped to the freshly-created TUN device, so they don't disturb existing
// networking; the interface disappears when the process exits.
func SetupTun(name, addr string, mtu int) error {
	if err := validateInterfaceName(name); err != nil {
		return err
	}
	if err := validateMTU(mtu); err != nil {
		return err
	}
	v4, v6, err := tunAddrs(addr)
	if err != nil {
		return err
	}
	for _, args := range linuxTunCommands(name, v4, v6, mtu) {
		if err := IPRun(args...); err != nil {
			return err
		}
	}
	return nil
}

// SinkIPv6 routes the host's global IPv6 into tunName, where a client started
// with BlockIPv6 refuses it, and returns a func that takes the route out. The
// route is bound to the device, so it also goes if the process dies and the
// device with it. It fails where the host has IPv6 switched off -- there is
// nothing to keep in then.
func SinkIPv6(tunName string) (func(), error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	if err := IPRun(linuxIPv6SinkArgs(tunName, true)...); err != nil {
		return nil, err
	}
	return func() { _ = IPRun(linuxIPv6SinkArgs(tunName, false)...) }, nil
}

// SetupDNS makes servers the system's resolvers, reached through tunName, by way
// of systemd-resolved, and returns a func that undoes it (resolved also forgets
// a link's settings when the link goes). Where resolved does not manage DNS it
// fails, and the system resolver is left as it was.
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
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return nil, fmt.Errorf("netcfg: no resolvectl here (DNS is not managed by systemd-resolved)")
	}
	revert := func() { _ = exec.Command("resolvectl", "revert", tunName).Run() }
	for _, args := range linuxDNSCommands(tunName, servers) {
		if out, err := exec.Command("resolvectl", args...).CombinedOutput(); err != nil {
			revert()
			return nil, fmt.Errorf("resolvectl %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return revert, nil
}

// SetupGateway enables IP forwarding and NATs tunSubnet out the WAN interface,
// returning a revert func that removes exactly what it added (rules are comment-
// tagged) and restores the prior ip_forward value.
func SetupGateway(tunSubnet string) (func(), error) {
	v4, v6, err := splitCIDRs(strings.Split(tunSubnet, ","))
	if err != nil {
		return nil, err
	}
	if len(v4) > 1 || len(v6) > 1 || len(v4)+len(v6) == 0 {
		return nil, fmt.Errorf("netcfg: gateway subnet %q: one IPv4 network, one IPv6 network, or one of each", tunSubnet)
	}
	revert := func() {}
	if len(v4) == 1 {
		if revert, err = setupGateway4(v4[0]); err != nil {
			return nil, err
		}
	}
	if len(v6) == 1 {
		revert6, err := setupGateway6(v6[0])
		if err != nil {
			revert()
			return nil, err
		}
		revert4 := revert
		revert = func() { revert6(); revert4() }
	}
	return revert, nil
}

func setupGateway4(tunSubnet string) (func(), error) {
	_, wan, err := DefaultRoute()
	if err != nil || wan == "" {
		// As with IPv6 below: a host with no way out for a family is a
		// gateway for the other alone. (It ended here, and a server with
		// IPv6 only could not be given -gateway at all.)
		log.Printf("netcfg: this host has no IPv4 default route: %s reaches the server and nothing beyond it", tunSubnet)
		return func() {}, nil
	}
	prevFwd := "0"
	if b, e := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); e == nil {
		prevFwd = strings.TrimSpace(string(b))
	}
	if e := exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1").Run(); e != nil {
		return nil, fmt.Errorf("enable ip_forward: %w", e)
	}
	if _, e := exec.LookPath("iptables"); e != nil {
		// No iptables command here: the same NAT with nft, in a table of its own.
		if _, e := exec.LookPath("nft"); e != nil {
			restoreForwarding(prevFwd)
			return nil, fmt.Errorf("netcfg: -gateway needs iptables or nft, and this host has neither")
		}
		add, del := gatewayNftCommands(tunSubnet, wan)
		revert := func() {
			_ = exec.Command("nft", del...).Run()
			restoreForwarding(prevFwd)
		}
		_ = exec.Command("nft", del...).Run() // a table left by a run that was killed
		for _, a := range add {
			if out, e := exec.Command("nft", a...).CombinedOutput(); e != nil {
				revert()
				return nil, fmt.Errorf("nft %s: %v (%s)", strings.Join(a, " "), e, strings.TrimSpace(string(out)))
			}
		}
		log.Printf("netcfg: gateway on — NAT %s out %s, by nft table %s (will revert on exit)", tunSubnet, wan, gatewayNftTable(tunSubnet))
		return revert, nil
	}
	const tag = gatewayIptTag
	adds := [][]string{
		{"-t", "nat", "-A", "POSTROUTING", "-s", tunSubnet, "-o", wan, "-j", "MASQUERADE", "-m", "comment", "--comment", tag},
		{"-A", "FORWARD", "-s", tunSubnet, "-j", "ACCEPT", "-m", "comment", "--comment", tag},
		{"-A", "FORWARD", "-d", tunSubnet, "-j", "ACCEPT", "-m", "comment", "--comment", tag},
	}
	revert := func() {
		for _, a := range adds {
			d := append([]string(nil), a...)
			for i := range d {
				if d[i] == "-A" {
					d[i] = "-D"
				}
			}
			_ = IptRun(d...)
		}
		restoreForwarding(prevFwd)
	}
	for _, a := range adds {
		if e := IptRun(a...); e != nil {
			revert() // undo the partial setup
			return nil, e
		}
	}
	log.Printf("netcfg: gateway on — NAT %s out %s (will revert on exit)", tunSubnet, wan)
	return revert, nil
}

// setupGateway6 is the gateway for an IPv6 tunnel subnet: forwarding on, and
// the subnet masqueraded out of the interface of the IPv6 default route. A
// host with no IPv6 way out gets neither: the tunnel's IPv6 then reaches the
// server and no further, and that is said.
//
// Turning forwarding on makes Linux stop taking router advertisements on
// interfaces that accept them (accept_ra 1), and a server whose own IPv6
// route comes from them would lose it when it next expired: accept_ra goes
// to 2 on that interface, which keeps taking them, and back on exit.
func setupGateway6(subnet string) (func(), error) {
	_, wan, err := defaultRoute6()
	if err != nil || wan == "" {
		log.Printf("netcfg: this host has no IPv6 default route: %s reaches the server and nothing beyond it", subnet)
		return func() {}, nil
	}
	const fwd = "/proc/sys/net/ipv6/conf/all/forwarding"
	ra := "/proc/sys/net/ipv6/conf/" + wan + "/accept_ra"
	read := func(path string) string {
		b, _ := os.ReadFile(path)
		return strings.TrimSpace(string(b))
	}
	prevFwd, prevRA := read(fwd), read(ra)
	if prevRA == "1" {
		if err := os.WriteFile(ra, []byte("2"), 0); err != nil {
			return nil, fmt.Errorf("keep router advertisements on %s: %w", wan, err)
		}
	}
	restore := func() {
		ipt, _ := exec.Command("ip6tables", "-w", "-t", "nat", "-S").Output()
		nft, _ := exec.Command("nft", "list", "tables").Output()
		if otherGateways6(string(ipt), string(nft)) {
			return // another gateway still needs both
		}
		if prevFwd != "1" && prevFwd != "" {
			_ = os.WriteFile(fwd, []byte(prevFwd), 0)
		}
		if prevRA == "1" {
			_ = os.WriteFile(ra, []byte(prevRA), 0)
		}
	}
	if err := os.WriteFile(fwd, []byte("1"), 0); err != nil {
		restore()
		return nil, fmt.Errorf("enable IPv6 forwarding: %w", err)
	}
	if _, e := exec.LookPath("ip6tables"); e != nil {
		if _, e := exec.LookPath("nft"); e != nil {
			restore()
			return nil, fmt.Errorf("netcfg: -gateway needs ip6tables or nft for %s, and this host has neither", subnet)
		}
		add, del := gateway6NftCommands(subnet, wan)
		revert := func() {
			_ = exec.Command("nft", del...).Run()
			restore()
		}
		_ = exec.Command("nft", del...).Run() // a table left by a run that was killed
		for _, a := range add {
			if out, e := exec.Command("nft", a...).CombinedOutput(); e != nil {
				revert()
				return nil, fmt.Errorf("nft %s: %v (%s)", strings.Join(a, " "), e, strings.TrimSpace(string(out)))
			}
		}
		log.Printf("netcfg: gateway on — NAT %s out %s, by nft table %s (will revert on exit)", subnet, wan, gatewayNftTable(subnet))
		return revert, nil
	}
	run := func(args ...string) error {
		if out, err := exec.Command("ip6tables", append([]string{"-w"}, args...)...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip6tables %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	rules := gateway6Rules(subnet, wan)
	revert := func() {
		for _, a := range rules {
			d := append([]string(nil), a...)
			for i := range d {
				if d[i] == "-A" {
					d[i] = "-D"
				}
			}
			_ = run(d...)
		}
		restore()
	}
	for _, a := range rules {
		if e := run(a...); e != nil {
			revert()
			return nil, e
		}
	}
	log.Printf("netcfg: gateway on — NAT %s out %s (will revert on exit)", subnet, wan)
	return revert, nil
}

// SetupRoutes routes each CIDR through the tunnel, returning a revert func. For a
// full tunnel ("0.0.0.0/0") it first pins each server IP via the existing default
// gateway so the tunnel's own wire packets don't loop back into it.
func SetupRoutes(cidrs []string, tunName string, servers []*net.UDPAddr) (func(), error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	routes, err := routesOfBothFamilies(cidrs, servers, tunName, DefaultRoute, defaultRoute6, nil)
	if err != nil {
		return nil, err
	}
	return installRoutesJournaled(newRouteJournal(tunName), routes, linuxRouteSnapshot, writeLinuxRoutes)
}

// ipBatch runs many `ip` subcommands in a single process via `ip -batch`
// (reading the commands from stdin). This is how route installs that touch
// thousands of prefixes (e.g. the whole China set) stay fast — one exec instead
// of one per route. With force, it keeps going past individual errors (used on
// revert, where some routes may already be gone).
func ipBatch(force bool, lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	args := []string{}
	if force {
		args = append(args, "-force")
	}
	args = append(args, "-batch", "/dev/stdin")
	cmd := exec.Command("ip", args...)
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ip -batch: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// SetupSplitRoutes builds a split tunnel: everything goes through tunName EXCEPT
// directCIDRs (e.g. the China IP set) and the server IPs, which keep going out
// the existing default gateway. It returns a revert func.
//
// "Default via tun" is installed as the two halves 0.0.0.0/1 + 128.0.0.0/1 so it
// out-specifics — without clobbering — the real default route, which stays as a
// fallback. directCIDRs and the pinned server /32s are more specific still, so
// they win over the tunnel halves. All routes go in one `ip -batch` so even a
// multi-thousand-entry China set installs in a single call.
func SetupSplitRoutes(directCIDRs []string, tunName string, servers []*net.UDPAddr) (func(), error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	if strings.IndexFunc(tunName, unicode.IsSpace) >= 0 {
		return nil, fmt.Errorf("netcfg: Linux batch routes do not support whitespace in interface name %q", tunName)
	}
	directCIDRs, err := normalizeIPv4CIDRs(directCIDRs)
	if err != nil {
		return nil, err
	}
	servers4, servers6, err := serverPrefixes(servers)
	if err != nil {
		return nil, err
	}
	gw, wan, err := DefaultRoute()
	if err != nil || gw == "" {
		return nil, fmt.Errorf("split tunnel needs a default gateway: %v", err)
	}
	var gw6, wan6 string
	if len(servers6) > 0 {
		if gw6, wan6, err = defaultRoute6(); err != nil || wan6 == "" {
			return nil, fmt.Errorf("an IPv6 server needs an IPv6 default route to reach it by: %v", err)
		}
	}
	routes := splitRouteSpecs(directCIDRs, servers4, servers6, tunName, wan, gw, wan6, gw6)
	return installRoutesJournaled(newRouteJournal(tunName), routes, linuxRouteSnapshot, writeLinuxRoutes)
}

// linuxRouteSnapshot reads the main table, both families. A host without IPv6
// has an IPv4 table alone.
func linuxRouteSnapshot() (map[routeSpec]bool, error) {
	out, err := exec.Command("ip", "-4", "-j", "route", "show", "table", "main").Output()
	if err != nil {
		return nil, err
	}
	routes, err := parseLinuxRoutes(out, false)
	if err != nil {
		return nil, err
	}
	if out6, err := exec.Command("ip", "-6", "-j", "route", "show", "table", "main").Output(); err == nil {
		if r6, err := parseLinuxRoutes(out6, true); err == nil {
			for r := range r6 {
				routes[r] = true
			}
		}
	}
	return routes, nil
}

func writeLinuxRoutes(routes []routeSpec, del bool) error {
	var lines []string
	for _, r := range routes {
		// ip -batch tokenizes whitespace; reject names it cannot represent.
		if strings.IndexFunc(r.iface, unicode.IsSpace) >= 0 {
			return fmt.Errorf("netcfg: unsupported batch interface %q", r.iface)
		}
		verb := "add"
		if del {
			verb = "del"
		}
		line := "route " + verb + " " + r.prefix
		if r.gateway != "" {
			line += " via " + r.gateway
		}
		line += " dev " + r.iface
		lines = append(lines, line)
	}
	return ipBatch(del, lines)
}

// SetupLANGateway makes this machine the gateway into the tunnel for the
// devices of lans (lanGatewayRules), and returns a func that takes it all out
// again and puts IPv4 forwarding back as it was. It needs iptables.
func SetupLANGateway(lans []string, tunName string, dns netip.Addr) (func(), error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	if len(lans) == 0 {
		return nil, fmt.Errorf("netcfg: no network to be a gateway for")
	}
	if !dns.Is4() {
		return nil, fmt.Errorf("netcfg: the gateway's DNS server %v is not IPv4", dns)
	}
	if _, err := exec.LookPath("iptables"); err != nil {
		return nil, fmt.Errorf("netcfg: the LAN gateway needs iptables")
	}
	_, wan, err := DefaultRoute()
	if err != nil {
		return nil, err
	}
	prevFwd := "0"
	if b, e := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); e == nil {
		prevFwd = strings.TrimSpace(string(b))
	}
	if e := exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1").Run(); e != nil {
		return nil, fmt.Errorf("enable ip_forward: %w", e)
	}
	rules := lanGatewayRules(lans, tunName, wan, dns)
	var added [][]string
	revert := func() {
		for i := len(added) - 1; i >= 0; i-- {
			_ = IptRun(undoRule(added[i])...)
		}
		restoreForwarding(prevFwd)
	}
	for _, r := range rules {
		_ = IptRun(undoRule(r)...) // one left by a run that was killed
		if err := IptRun(r...); err != nil {
			revert()
			return nil, err
		}
		added = append(added, r)
	}
	log.Printf("netcfg: gateway for %v — forwarded into %s (DNS to %v) or out %s (will revert on exit)", lans, tunName, dns, wan)
	return revert, nil
}
