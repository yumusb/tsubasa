// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// GlobalIPv6 is the IPv6 global unicast space: everything a host reaches beyond
// its own links. Routing it into the TUN is what keeps IPv6 from leaving by the
// physical interface while a tunnel that only carries IPv4 is up.
const GlobalIPv6 = "2000::/3"

// The commands below are built here, apart from running them, so their shape is
// under test on every platform.

// linuxIPv6SinkArgs is the `ip` invocation that routes GlobalIPv6 into tun (add)
// or takes the route out again.
func linuxIPv6SinkArgs(tun string, add bool) []string {
	verb := "del"
	if add {
		verb = "add"
	}
	return []string{"-6", "route", verb, GlobalIPv6, "dev", tun, "metric", "1"}
}

// windowsIPv6SinkArgs is the same for netsh; the route lives in the active store
// only and goes when the adapter does.
func windowsIPv6SinkArgs(tunIndex int, add bool) []string {
	if add {
		return []string{"interface", "ipv6", "add", "route", "prefix=" + GlobalIPv6, "interface=" + strconv.Itoa(tunIndex), "store=active"}
	}
	return []string{"interface", "ipv6", "delete", "route", "prefix=" + GlobalIPv6, "interface=" + strconv.Itoa(tunIndex), "store=active"}
}

// linuxTunCommands are the `ip` invocations that give a TUN its addresses and
// MTU and bring it up. An IPv6 address goes on without duplicate address
// detection: nobody else is on a TUN, and the address would wait a second or
// two for it.
func linuxTunCommands(name string, v4, v6 netip.Prefix, mtu int) [][]string {
	var cmds [][]string
	if v4.IsValid() {
		cmds = append(cmds, []string{"addr", "replace", v4.String(), "dev", name}) // which a run before may have given it
	}
	if v6.IsValid() {
		cmds = append(cmds, []string{"-6", "addr", "replace", v6.String(), "dev", name, "nodad"})
	}
	return append(cmds,
		[]string{"link", "set", "dev", name, "mtu", strconv.Itoa(mtu)},
		[]string{"link", "set", "dev", name, "up"})
}

// windowsTun6Commands are the netsh invocations that give an adapter an IPv6
// address beside its IPv4 one: in the active store, as the adapter's other
// settings are, and without duplicate address detection, for which the
// address would wait.
func windowsTun6Commands(name string, v6 netip.Prefix, mtu int) [][]string {
	return [][]string{
		{"interface", "ipv6", "set", "interface", "interface=" + name, "dadtransmits=0", "store=active"},
		{"interface", "ipv6", "add", "address", "interface=" + name, "address=" + v6.String(), "store=active"},
		{"interface", "ipv6", "set", "subinterface", name, "mtu=" + strconv.Itoa(mtu), "store=active"},
	}
}

// bsdTun6Args is the ifconfig invocation that does the same on FreeBSD and
// macOS.
func bsdTun6Args(name string, v6 netip.Prefix) []string {
	return []string{name, "inet6", v6.Addr().String(), "prefixlen", strconv.Itoa(v6.Bits())}
}

// A TunDevice is the tunnel's adapter, as a gateway needs it: by its name, and to put a
// packet in as the tunnel does.
type TunDevice interface {
	Name() string
	Write([]byte) (int, error)
}

// gatewayMasquerade is a gateway's rule for iptables or ip6tables, -A or -D: the
// tunnel's network masqueraded out of wan.
func gatewayMasquerade(verb, subnet, wan string) []string {
	return []string{"-w", "-t", "nat", verb, "POSTROUTING", "-s", subnet, "-o", wan, "-j", "MASQUERADE", "-m", "comment", "--comment", gatewayIptTag}
}

// otherGateways6 is otherGateways for IPv6: `ip6tables -t nat -S`, and nft's
// tables of the ip6 family.
func otherGateways6(ip6tNat, nftTables string) bool {
	if strings.Contains(ip6tNat, gatewayIptTag) {
		return true
	}
	for _, line := range strings.Split(nftTables, "\n") {
		if f := strings.Fields(line); len(f) >= 3 && f[0] == "table" && f[1] == "ip6" && strings.HasPrefix(f[2], gatewayNftPrefix) {
			return true
		}
	}
	return false
}

// gatewayNftTable is the nft table one gateway's NAT rule lives in: a table of
// its own, so that taking it out again is one command and touches nothing
// else, and named for the subnet, so that a second gateway on the host (with
// another tunnel subnet) has a table of its own too. Under one name for all,
// a gateway that started removed the table of the one already running.
func gatewayNftTable(tunSubnet string) string {
	return gatewayNftPrefix + "_" + strings.NewReplacer(".", "_", "/", "_", ":", "_").Replace(tunSubnet)
}

// gatewayNftPrefix begins every such table's name, and is the whole name of
// the table of a build before the tables were named for their subnets.
const gatewayNftPrefix = "tsubasa_gw"

// gatewayIptTag marks a gateway's iptables rules.
const gatewayIptTag = "tsubasa-gw"

// otherGateways reports whether the host still has the rules of a gateway of
// tsubasa's or yamabiko's -- another process's, once this one has taken its
// own out -- in iptables' NAT rules (`iptables -t nat -S`) or among nft's
// tables (`nft list tables`). IP forwarding, which every gateway needs and
// the first one turned on, is not turned off under the ones still running.
func otherGateways(iptNat, nftTables string) bool {
	if strings.Contains(iptNat, gatewayIptTag) || strings.Contains(iptNat, lanTag) {
		return true
	}
	for _, line := range strings.Split(nftTables, "\n") {
		if f := strings.Fields(line); len(f) >= 3 && f[0] == "table" && strings.HasPrefix(f[2], gatewayNftPrefix) {
			return true
		}
	}
	return false
}

// gatewayNftRules is the table that masquerades a tunnel's network out of wan, for a host
// without the iptables command (a current Debian installs only nft).
func gatewayNftRules(fam, subnet, wan string) string {
	return strings.NewReplacer("FAM", fam, "TABLE", gatewayNftTable(subnet), "SUBNET", subnet, "WAN", wan).Replace(`table FAM TABLE
delete table FAM TABLE
table FAM TABLE {
	chain postrouting {
		type nat hook postrouting priority 100;
		FAM saddr SUBNET oifname "WAN" masquerade
	}
}
`)
}

// validateDNSServers checks the resolvers to hand to the TUN: IPv4 only, since
// the tunnel carries IPv4.
func validateDNSServers(servers []netip.Addr) error {
	for _, s := range servers {
		if !s.Is4() || s.IsUnspecified() || s.IsMulticast() {
			return fmt.Errorf("netcfg: DNS server %v is not a usable IPv4 address", s)
		}
	}
	return nil
}

// linkNames is what the system's resolver is to know of the adapter: the servers there
// that are to be asked for every name, and those that are asked for our own names alone.
type linkNames struct {
	every  []netip.Addr
	suffix string // of our own: a name without a dot is looked for under it too
	at     netip.Addr
}

// linuxDNSCommands are the resolvectl invocations that tell systemd-resolved so of tun. The
// domain "~." is every name, and the default-route flag has those that nobody's domain
// is in sent there.
func linuxDNSCommands(tun string, n linkNames) [][]string {
	dns, domain, every := []string{"dns", tun}, []string{"domain", tun}, "true"
	switch {
	case len(n.every) > 0:
		domain = append(domain, "~.")
	case n.suffix != "":
		n.every, every = []netip.Addr{n.at}, "false"
	default:
		return [][]string{{"revert", tun}}
	}
	for _, s := range n.every {
		dns = append(dns, s.String())
	}
	if n.suffix != "" {
		domain = append(domain, n.suffix)
	}
	return [][]string{dns, domain, {"default-route", tun, every}}
}

// windowsDNSCommands are the netsh invocations that give the TUN adapter servers
// as its resolvers, and the lowest interface metric so Windows asks them first.
func windowsDNSCommands(tun string, servers []netip.Addr) [][]string {
	var out [][]string
	for i, s := range servers {
		if i == 0 {
			out = append(out, []string{"interface", "ipv4", "set", "dnsservers", "name=" + tun, "source=static", "address=" + s.String(), "register=none", "validate=no"})
		} else {
			out = append(out, []string{"interface", "ipv4", "add", "dnsservers", "name=" + tun, "address=" + s.String(), "index=" + strconv.Itoa(i+1), "validate=no"})
		}
	}
	return append(out, []string{"interface", "ipv4", "set", "interface", "interface=" + tun, "metric=1"})
}

// windowsLetInArgs is the netsh invocation that adds a firewall rule for what comes
// from the addresses from to own, or, with none, takes it out.
func windowsLetInArgs(own netip.Addr, from []netip.Prefix) []string {
	const name = "name=yamabiko network"
	if len(from) == 0 {
		return []string{"advfirewall", "firewall", "delete", "rule", name}
	}
	list := make([]string, len(from))
	for i, p := range from {
		list[i] = p.String()
	}
	return []string{"advfirewall", "firewall", "add", "rule", name, "dir=in", "action=allow", "localip=" + own.String(), "remoteip=" + strings.Join(list, ",")}
}

// lanTag marks the rules a LAN gateway adds, so that they and nothing else
// are taken out again.
const lanTag = "yamabiko-lan"

// lanGatewayRules are the iptables invocations (each with -A or -I: swap in
// -D to undo) that make this machine a gateway into the tunnel for the
// devices of lans: what they send is forwarded and masqueraded out of the
// tunnel or, for addresses outside it, the WAN interface; their DNS, to
// whatever server, goes to dns through the tunnel, where the names desk
// reads it; and TCP into the tunnel has its MSS clamped to the path. (That the
// host's firewall forwards it is openFor's.)
func lanGatewayRules(lans []string, tun, wan string, dns netip.Addr) [][]string {
	c := []string{"-m", "comment", "--comment", lanTag}
	var r [][]string
	for _, lan := range lans {
		r = append(r,
			append([]string{"-t", "nat", "-A", "POSTROUTING", "-s", lan, "-o", tun, "-j", "MASQUERADE"}, c...),
			append([]string{"-t", "nat", "-A", "POSTROUTING", "-s", lan, "-o", wan, "-j", "MASQUERADE"}, c...),
			append([]string{"-t", "nat", "-A", "PREROUTING", "-s", lan, "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", dns.String() + ":53"}, c...),
			append([]string{"-t", "nat", "-A", "PREROUTING", "-s", lan, "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", dns.String() + ":53"}, c...),
		)
	}
	r = append(r, append([]string{"-t", "mangle", "-A", "FORWARD", "-o", tun, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"}, c...))
	return r
}

// lanForwarded are the openings for the networks of a LAN gateway: what their devices
// send, the answers, and what openNAT lets in.
func lanForwarded(lans []string) (list []opening) {
	for _, lan := range lans {
		list = append(list,
			opening{hook: "forward", fam: "ip", ipt: []string{"-s", lan}, nft: "ip saddr " + lan, tag: lanTag},
			opening{hook: "forward", fam: "ip", ipt: []string{"-d", lan, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED"},
				nft: "ip daddr " + lan + " ct state established,related", tag: lanTag},
			opening{hook: "forward", fam: "ip", ipt: []string{"-d", lan, "-m", "conntrack", "--ctstate", "DNAT"}, nft: "ip daddr " + lan + " ct status dnat", tag: lanTag})
	}
	return list
}

// undoRule is an iptables invocation with its -A or -I made a -D.
func undoRule(r []string) []string {
	d := append([]string(nil), r...)
	for i := range d {
		if d[i] == "-A" || d[i] == "-I" {
			d[i] = "-D"
			break
		}
	}
	return d
}

// LANGatewayNets picks the networks a LAN gateway serves: those given, or
// else the private IPv4 networks this machine is on but for the tunnel's own.
func LANGatewayNets(given []netip.Prefix, onLink []netip.Prefix, tunSubnet netip.Prefix) []string {
	src := given
	if len(src) == 0 {
		src = onLink
	}
	var out []string
	for _, p := range src {
		p = p.Masked()
		if !p.Addr().Is4() || (tunSubnet.IsValid() && p.Overlaps(tunSubnet)) {
			continue
		}
		if len(given) == 0 && !p.Addr().IsPrivate() {
			continue // a public network on a link is other people's
		}
		out = append(out, p.String())
	}
	return out
}
