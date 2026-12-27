// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"strings"
)

// A gateway's NAT lets in the answers of whom a client has spoken to, and nobody else. Games and
// calls that go from one player to another need more: each finds out by a server under which
// address and port it is seen, tells the other, and is sent to there by somebody it has not
// spoken to. So the port that a client's UDP has gone out by leads to that client, whoever sends
// to it, as with a router that a console calls open.

// A backNet is a network behind a gateway, and the interface its packets go out by.
type backNet struct{ fam, subnet, out string }

// openNATRules is the table named name for nets. Who has begun
// a flow by a port last has it, for two hours: noted with the first packet of each flow, whose record
// the kernel has yet to confirm, so that the others pay for a question or three, some 0.1 µs. (All of
// a flow that nobody answers are new to it. Noted anew with each, one third of such a flow went
// through.) A port that a program of the host has is that program's, and one that the host sends
// on to another goes there. (Address and port are
// in a map each: nft 1.0.9, of Ubuntu 24.04, falls over an IPv6 address and a port in one.)
func openNATRules(name string, nets []backNet) string {
	var maps, limits, notes, leads string
	var outs []string
	for _, n := range nets {
		of := strings.NewReplacer("FAM", n.fam, "ADDR", map[string]string{"ip": "ipv4_addr", "ip6": "ipv6_addr"}[n.fam], "OUT", n.out, "SUBNET", n.subnet)
		outs = append(outs, fmt.Sprintf("%q", n.out))
		if m := of.Replace(`	map FAM_who { type inet_service : ADDR; size 65535; flags dynamic,timeout; timeout 2h; }
	map FAM_port { type inet_service : inet_service; size 65535; flags dynamic,timeout; timeout 2h; }
`); !strings.Contains(maps, m) {
			maps += m
			leads += of.Replace("\t\tdnat FAM to udp dport map @FAM_who : udp dport map @FAM_port\n")
		}
		from := `		oifname "OUT" meta l4proto udp ct original FAM saddr SUBNET `
		who, port := "@FAM_who { udp sport : ct original FAM saddr }", "@FAM_port { udp sport : ct original proto-src }"
		limits += of.Replace("\t\tFAM daddr SUBNET ct status dnat jump stranger\n")
		notes += of.Replace(from + "delete " + who + " add " + who + "\n" + from + "delete " + port + " add " + port + "\n")
	}
	return strings.NewReplacer("TABLE", name, "OUTS", strings.Join(outs, ", "),
		"MAPS", maps, "LIMITS", limits, "NOTES", notes, "LEADS", leads).Replace(`table inet TABLE
delete table inet TABLE
table inet TABLE {
MAPS` + strangers + `
	chain goes {
		type filter hook postrouting priority 110; policy accept;
		ct state != new accept
LIMITS		ct status confirmed accept
NOTES	}
	chain comes {
		type nat hook prerouting priority -95; policy accept;
		meta l4proto != udp return
		iifname != { OUTS } return
		fib daddr type != local return
		socket transparent { 0, 1 } return
LEADS	}
}
`)
}
