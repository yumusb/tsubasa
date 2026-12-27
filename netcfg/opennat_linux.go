// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"bytes"
	"log"
	"os/exec"
	"strings"

	"github.com/AFK-in-RL/tsubasa/internal/command"
)

// OpenNAT has a gateway's NAT for tunSubnet, the network of its tunnel, let in whoever sends to a
// client's UDP port (openNATRules), until undo.
func OpenNAT(tunSubnet string) (undo func()) {
	v4, v6, err := splitCIDRs(strings.Split(tunSubnet, ","))
	if err != nil {
		return func() {}
	}
	var nets []backNet
	if _, wan, err := DefaultRoute(); err == nil && wan != "" && len(v4) > 0 {
		nets = append(nets, backNet{"ip", v4[0], wan})
	}
	if _, wan, err := defaultRoute6(); err == nil && wan != "" && len(v6) > 0 {
		nets = append(nets, backNet{"ip6", v6[0], wan})
	}
	return openNAT(nets)
}

func openNAT(nets []backNet) (undo func()) {
	if _, err := exec.LookPath("nft"); err != nil || len(nets) == 0 {
		return func() {}
	}
	name := gatewayNftTable(nets[0].subnet)
	return kept(func(again bool) func() {
		if out, err := loadTable("inet "+name, openNATRules(name, nets), again); err != nil {
			log.Printf("netcfg: whom a client has not spoken to first cannot send to it, which games and calls would have: this host's nftables is too old for it, or lacks a part: %v %s", err, bytes.TrimSpace(out))
			return func() {}
		}
		if !again {
			log.Printf("netcfg: a UDP port that a client has gone out by leads to it for whoever sends there, for games and calls: nft table %s (will revert on exit)", name)
		}
		return func() { _, _ = command.Run("nft", "delete", "table", "inet", name) }
	})
}
