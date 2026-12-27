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
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"unicode"

	"github.com/AFK-in-RL/tsubasa/internal/command"
)

// IPRun runs `ip <args>`, returning a descriptive error on failure.
func IPRun(args ...string) error {
	if out, err := command.Run("ip", args...); err != nil {
		return fmt.Errorf("ip %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// IptRun runs `iptables <args>`.
func IptRun(args ...string) error {
	args = append([]string{"-w"}, args...)
	if out, err := command.Run("iptables", args...); err != nil {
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
	ipt, _ := command.Run("iptables", "-w", "-t", "nat", "-S")
	nft, _ := command.Run("nft", "list", "tables")
	if otherGateways(string(ipt), string(nft)) {
		log.Printf("netcfg: IP forwarding is left on: another gateway is still running on this host")
		return
	}
	_, _ = command.Run("sysctl", "-w", "net.ipv4.ip_forward="+prev)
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

// ClearTun takes the addresses off an adapter that a run before this one has set up, and with
// them its routes: it is to have others.
func ClearTun(name string) {
	if validateInterfaceName(name) == nil {
		_ = IPRun("addr", "flush", "dev", name)
	}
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
	if err := tellResolved(tunName, func(n *linkNames) { n.every = servers }); err != nil {
		return nil, err
	}
	return func() { _ = tellResolved(tunName, func(n *linkNames) { n.every = nil }) }, nil
}

// SetupGateway enables IP forwarding and NATs tunSubnet, the network of the tunnel
// at dev, out the WAN interface, and has the host's firewall forward it (openFor),
// returning a revert func that removes exactly what it added (rules are comment-
// tagged) and restores the prior ip_forward value.
func SetupGateway(tunSubnet string, dev TunDevice) (func(), error) {
	v4, v6, err := splitCIDRs(strings.Split(tunSubnet, ","))
	if err != nil {
		return nil, err
	}
	if len(v4) > 1 || len(v6) > 1 || len(v4)+len(v6) == 0 {
		return nil, fmt.Errorf("netcfg: gateway subnet %q: one IPv4 network, one IPv6 network, or one of each", tunSubnet)
	}
	return passOn(dev.Name(), v4, v6, func(opened []opening) { sayIfShut(dev, opened) })
}

// passOn is SetupGateway for the networks v4 and v6 behind the adapter tun. then is called once
// the host's firewall has been asked for all of it.
func passOn(tun string, v4, v6 []string, then func([]opening)) (func(), error) {
	var nets []backNet
	var opened []opening
	revert := func() {}
	for _, one := range []struct {
		fam     string
		nets    []string
		forward func() (string, func(), error)
	}{{"ip", v4, forward4}, {"ip6", v6, forward6}} {
		if len(one.nets) == 0 {
			continue
		}
		wan, undo, err := one.forward()
		if err != nil {
			revert()
			return nil, err
		}
		if wan == "" {
			// A host with no way out for a family is a gateway for the other alone. (It ended
			// here, and a server with IPv6 only could not be given -gateway at all.)
			log.Printf("netcfg: this host has no %s default route: %s reaches the server and nothing beyond it", map[string]string{"ip": "IPv4", "ip6": "IPv6"}[one.fam], strings.Join(one.nets, ", "))
			continue
		}
		for _, n := range one.nets {
			nets, opened = append(nets, backNet{one.fam, n, wan}), append(opened, forwarded(one.fam, n)...)
		}
		before := revert
		revert = func() { undo(); before() }
	}
	if len(nets) == 0 {
		return revert, nil
	}
	var failed error
	undo := kept(func(again bool) func() {
		var undos []func()
		for _, n := range nets {
			undo, err := masquerade(n, again)
			switch {
			case err != nil && again:
				log.Print(err)
			case err != nil:
				failed = err
			case !again:
				log.Printf("netcfg: gateway on — NAT %s out %s (will revert on exit)", n.subnet, n.out)
			}
			undos = append(undos, undo)
		}
		undos = append(undos, openFor(nets[0].out, tun, func() { then(opened) }, opened...))
		return func() {
			for _, undo := range undos {
				undo()
			}
		}
	})
	if failed != nil {
		undo()
		revert()
		return nil, failed
	}
	return func() { undo(); revert() }, nil
}

// masquerade has what n sends go out under the host's address, until undo: by iptables, or,
// without that command, by a table of nft's own.
func masquerade(n backNet, again bool) (undo func(), err error) {
	cmd := map[string]string{"ip": "iptables", "ip6": "ip6tables"}[n.fam]
	if _, err := exec.LookPath(cmd); err == nil {
		undo = func() { _, _ = command.Run(cmd, gatewayMasquerade("-D", n.subnet, n.out)...) }
		undo() // one that a run that was killed has left
		if out, err := command.Run(cmd, gatewayMasquerade("-A", n.subnet, n.out)...); err != nil {
			return undo, fmt.Errorf("netcfg: %s: NAT for %s: %v (%s)", cmd, n.subnet, err, strings.TrimSpace(string(out)))
		}
		return undo, nil
	}
	undo = func() { _, _ = command.Run("nft", "delete", "table", n.fam, gatewayNftTable(n.subnet)) }
	if _, err := exec.LookPath("nft"); err != nil {
		return undo, fmt.Errorf("netcfg: -gateway needs %s or nft for %s, and this host has neither", cmd, n.subnet)
	}
	if out, err := loadTable(n.fam+" "+gatewayNftTable(n.subnet), gatewayNftRules(n.fam, n.subnet, n.out), again); err != nil {
		return undo, fmt.Errorf("netcfg: nft: NAT for %s: %v (%s)", n.subnet, err, strings.TrimSpace(string(out)))
	}
	return undo, nil
}

// forward4 has the host forward IPv4, until undo, and says by which interface it goes out; none
// if there is no way out.
func forward4() (wan string, undo func(), err error) {
	if _, wan, err = DefaultRoute(); err != nil || wan == "" {
		return "", func() {}, nil
	}
	prev := "0"
	if b, e := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); e == nil {
		prev = strings.TrimSpace(string(b))
	}
	if _, e := command.Run("sysctl", "-w", "net.ipv4.ip_forward=1"); e != nil {
		return "", nil, fmt.Errorf("enable ip_forward: %w", e)
	}
	return wan, func() { restoreForwarding(prev) }, nil
}

// forward6 is forward4 for IPv6.
//
// Turning forwarding on makes Linux stop taking router advertisements on
// interfaces that accept them (accept_ra 1), and a server whose own IPv6
// route comes from them would lose it when it next expired: accept_ra goes
// to 2 on that interface, which keeps taking them, and back on exit.
func forward6() (wan string, undo func(), err error) {
	if _, wan, err = defaultRoute6(); err != nil || wan == "" {
		return "", func() {}, nil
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
			return "", nil, fmt.Errorf("keep router advertisements on %s: %w", wan, err)
		}
	}
	undo = func() {
		ipt, _ := command.Run("ip6tables", "-w", "-t", "nat", "-S")
		nft, _ := command.Run("nft", "list", "tables")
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
		undo()
		return "", nil, fmt.Errorf("enable IPv6 forwarding: %w", err)
	}
	return wan, undo, nil
}

// tableOf is the main table, by ip(8).
func tableOf(tunName string) (*routeTable, error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	return &routeTable{tun: tunName, snapshot: linuxRouteSnapshot, write: writeLinuxRoutes, add: linuxAddRoute, del: linuxDelRoute,
		out: func(v6 bool) (gw, iface string, err error) {
			if v6 {
				return defaultRoute6()
			}
			return DefaultRoute()
		}}, nil
}

// ipBatch runs many `ip` subcommands in a single process via `ip -batch`
// (reading the commands from stdin). This is how route installs that touch
// thousands of prefixes (e.g. the whole China set) stay fast — one exec instead
// of one per route. It keeps going past individual errors.
func ipBatch(lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	if out, err := command.Do(func() *exec.Cmd {
		cmd := exec.Command("ip", "-force", "-batch", "/dev/stdin")
		cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
		return cmd
	}); err != nil {
		return fmt.Errorf("ip -batch: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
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

func writeLinuxRoutes(changes []routeChange) error {
	var lines []string
	for _, r := range changes {
		// ip -batch tokenizes whitespace; reject names it cannot represent.
		if strings.IndexFunc(r.iface, unicode.IsSpace) >= 0 {
			return fmt.Errorf("netcfg: unsupported batch interface %q", r.iface)
		}
		verb := "add"
		if r.del {
			verb = "del"
		}
		line := "route " + verb + " " + r.prefix
		if r.gateway != "" {
			line += " via " + r.gateway
		}
		line += " dev " + r.iface
		lines = append(lines, line)
	}
	return ipBatch(lines)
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
	if _, e := command.Run("sysctl", "-w", "net.ipv4.ip_forward=1"); e != nil {
		return nil, fmt.Errorf("enable ip_forward: %w", e)
	}
	rules := lanGatewayRules(lans, tunName, wan, dns)
	var failed error
	undo := kept(func(again bool) func() {
		for _, r := range rules {
			_ = IptRun(undoRule(r)...) // one left by a run that was killed
			if err := IptRun(r...); err != nil && again {
				log.Printf("netcfg: %v", err)
			} else if err != nil {
				failed = err
			}
		}
		shut := openFor(wan, tunName, func() {}, lanForwarded(lans)...)
		return func() {
			shut()
			for _, r := range slices.Backward(rules) {
				_ = IptRun(undoRule(r)...)
			}
		}
	})
	revert := func() { undo(); restoreForwarding(prevFwd) }
	if failed != nil {
		revert()
		return nil, failed
	}
	log.Printf("netcfg: gateway for %v — forwarded into %s (DNS to %v) or out %s (will revert on exit)", lans, tunName, dns, wan)
	var nets []backNet
	for _, lan := range lans {
		nets = append(nets, backNet{"ip", lan, tunName})
	}
	shut, long := openNAT(nets), ShortWay(tunName)
	return func() { long(); shut(); revert() }, nil
}
