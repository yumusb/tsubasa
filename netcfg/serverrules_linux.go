// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"bytes"
	"fmt"
	"log"
	"net/netip"

	"github.com/AFK-in-RL/tsubasa/internal/command"
)

// SetupServer gives the server that listens on UDP ports its rules, until Undo; with free, the
// ports that no program has as well (serverRules). And the host's firewall lets the ports in
// (openFor). What cannot be had of them the server does without, as it did, and the log says so;
// where it has no right to change the host's there is nothing to say.
func SetupServer(ports []uint16, free bool) *ServerRules {
	r := &ServerRules{undo: func() {}}
	if len(ports) == 0 {
		return r
	}
	name := fmt.Sprintf("tsubasa_%d", ports[0])
	r.undo = kept(func(again bool) (undo func()) {
		_, wan, err := DefaultRoute()
		if err != nil || wan == "" {
			_, wan, _ = defaultRoute6()
		}
		shut := openFor(wan, "", func() {}, letIn(ports)...)
		if leads, ok := setServer(name, ports, free, again); !ok {
			return shut
		} else if !again {
			r.table, r.free = name, leads
		}
		return func() {
			shut()
			_, _ = command.Run("nft", "delete", "table", "inet", name)
		}
	})
	return r
}

// setServer puts the table of a server's rules there, and says whether the free ports are in it.
func setServer(name string, ports []uint16, free, again bool) (leads, ok bool) {
	out, err := loadTable("inet "+name, serverRules(name, ports, free), again)
	if err != nil && free && !notPermitted(out) {
		log.Printf("netcfg: the UDP ports that no program has do not lead to %d: this host's nftables is too old for it, or lacks a part: %v %s", ports[0], err, bytes.TrimSpace(out))
		free = false
		out, err = loadTable("inet "+name, serverRules(name, ports, free), again)
	}
	if err != nil {
		if !notPermitted(out) {
			log.Printf("netcfg: what strangers send to UDP port %d is not held back in the kernel, which takes nftables: %v %s", ports[0], err, bytes.TrimSpace(out))
		}
		return false, false
	}
	if !again {
		also := ""
		if free {
			also = ", and every UDP port that no program has leads there"
		}
		log.Printf("netcfg: strangers' packets to UDP port %d are let in at %d a second from each%s: nft table %s (-firewall=false leaves the host's rules alone)", ports[0], strangerRate, also, name)
	}
	return free, true
}

func notPermitted(out []byte) bool { return bytes.Contains(out, []byte("not permitted")) }

// ByFreePort is a test of whether the flow from an address came to a port that no program
// has, nil where those do not lead to the server.
func (r *ServerRules) ByFreePort() func(from netip.AddrPort) bool {
	if !r.free {
		return nil
	}
	return func(from netip.AddrPort) bool {
		came := "came4"
		if from.Addr().Is6() {
			came = "came6"
		}
		_, err := command.Run("nft", "get", "element", "inet", r.table, came, fmt.Sprintf("{ %v . %d }", from.Addr(), from.Port()))
		return err == nil
	}
}

// Undo takes the rules out.
func (r *ServerRules) Undo() { r.undo() }
