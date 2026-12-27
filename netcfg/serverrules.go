// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"strconv"
	"strings"
)

// StrangerMark is the mark (SO_MARK) on what a server sends to somebody who is no client of
// its own: under a look a stranger is carried to a site, and has its answers.
const StrangerMark = 0x233300

// How much of what strangers send to a server's ports is let in, a second. Turned away by the
// server itself each packet costs some 7 µs of a core: 150,000 a second, 170 Mbit/s of small
// ones, took all of one, and what its clients sent was lost with the rest. A client whose flow
// has begun to be answered is no stranger. One that begins sends some forty at once, and one
// that goes on by a new flow with an upload under way is answered within a few milliseconds:
// what one address may send holds both many times over.
const (
	strangerRate, strangerBurst   = 1000, 2000   // from one address, or one network of 64 bits
	strangersRate, strangersBurst = 10000, 10000 // from all of them: a fifteenth of a core
)

// strangers is the chain that lets what comes to it by no more than so fast.
var strangers = fmt.Sprintf(`	set seen4 { type ipv4_addr; size 16384; flags dynamic,timeout; timeout 10s; }
	set seen6 { type ipv6_addr; size 16384; flags dynamic,timeout; timeout 10s; }
	chain stranger {
		update @seen4 { ip saddr %[1]s } drop
		update @seen6 { ip6 saddr and ffff:ffff:ffff:ffff:: %[1]s } drop
		%[2]s drop
	}`, fmt.Sprintf("limit rate over %d/second burst %d packets", strangerRate, strangerBurst),
	fmt.Sprintf("limit rate over %d/second burst %d packets", strangersRate, strangersBurst))

// A ServerRules is a server's own rules in the nftables of its host, while it runs: a table of
// their own beside the host's, whose rules all go on holding, so that taking them out is one
// command and touches nothing else. The zero value is a host's without them.
type ServerRules struct {
	table string
	free  bool   // the ports that no program has lead to the server's
	undo  func() // takes them out, and has the host's firewall let the server's ports in no longer
}

// serverRules is the table named name of the server that listens on ports, in the place of the
// one that a run that was killed may have left. With free every UDP port of the host that no
// program has leads to the first of them, and what comes back leaves by the one it was sent to.
// The kernel looks whether a program has a port, for the first packet of each flow: one that
// takes it later has it from then on. Where the host sends ports on to others, to a container
// say, its own rules come first. The host's firewall sees such a packet as one for the server's
// port, so that one is all it has to let in. A stranger hears nothing at them, whatever the
// server would have a site answer: no site is at every port.
//
// Whose packet it is the kernel's record of connections says: a flow that the server has
// answered is no new one, and the server answers nobody but its clients, but for strangers
// under a look (StrangerMark).
func serverRules(name string, ports []uint16, free bool) string {
	list := make([]string, len(ports))
	for i, p := range ports {
		list[i] = strconv.Itoa(int(p))
	}
	rules := `table inet TABLE
delete table inet TABLE
table inet TABLE {
` + strangers + `
	chain comes {
		type filter hook prerouting priority -150; policy accept;
		ct state new udp dport PORTS fib daddr type local jump stranger
		ct mark MARK jump stranger
	}
	chain goes {
		type filter hook output priority 0; policy accept;
		meta mark MARK udp sport PORTS ct original proto-dst != PORTS drop
		meta mark MARK udp sport PORTS ct mark set meta mark
	}
`
	if free {
		rules += `	set came4 { type ipv4_addr . inet_service; size 4096; flags dynamic,timeout; timeout 1m; }
	set came6 { type ipv6_addr . inet_service; size 4096; flags dynamic,timeout; timeout 1m; }
	chain nobodys {
		type nat hook prerouting priority -90; policy accept;
		meta l4proto != udp return
		fib daddr type != local return
		socket transparent { 0, 1 } return
		jump stranger
		update @came4 { ip saddr . udp sport }
		update @came6 { ip6 saddr . udp sport }
		meta l4proto udp redirect to :FIRST
	}
`
	}
	return strings.NewReplacer(
		"TABLE", name,
		"PORTS", "{ "+strings.Join(list, ", ")+" }",
		"FIRST", list[0],
		"MARK", fmt.Sprintf("%#x", StrangerMark),
	).Replace(rules + "}\n")
}
