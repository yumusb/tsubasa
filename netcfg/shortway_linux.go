// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"bytes"
	"fmt"
	"log"
	"os/exec"

	"github.com/AFK-in-RL/tsubasa/internal/command"
)

// ShortWay has the kernel pass on what comes out of the tunnel's adapter by its flow table, until
// undo: the packets of a flow that has been answered go out as the first ones did, without the
// routes, the record of connections and the chains of rules being gone through for each. A flow is
// taken up behind all of the host's rules, so that what they refuse is refused as before; rules
// that count or limit what is forwarded see no more of it, this way. The cards count it.
//
// The table is asked about what comes in by that adapter alone. With the network card in it too,
// where the way back would be shorter, each packet that the tunnel itself is sent paid for the
// question, and those of the host's other programs, and uploads by streams were slower for it.
func ShortWay(tun string) (undo func()) {
	if _, err := exec.LookPath("nft"); err != nil {
		return func() {}
	}
	name := "tsubasa_way_" + tun
	return kept(func(again bool) func() {
		out, err := loadTable("inet "+name, shortWayRules(name, tun, "counter;"), again)
		if err != nil {
			out, err = loadTable("inet "+name, shortWayRules(name, tun, ""), again) // nft before 0.9.5
		}
		if err != nil {
			log.Printf("netcfg: what the tunnel sends on goes through all of the kernel's forwarding, as it did: this host has no flow table: %v %s", err, bytes.TrimSpace(out))
			return func() {}
		}
		if !again {
			log.Printf("netcfg: what comes out of %s goes a shorter way through the kernel once its flow is answered, past what rules count and limit: nft table %s (will revert on exit)", tun, name)
		}
		return func() { _, _ = command.Run("nft", "delete", "table", "inet", name) }
	})
}

func shortWayRules(name, tun, counter string) string {
	return fmt.Sprintf(`table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
	flowtable way {
		hook ingress priority 0;
		devices = { %[2]s };
		%[3]s
	}
	chain last {
		type filter hook forward priority 2147483000; policy accept;
		iifname "%[2]s" oifname != "%[2]s" meta l4proto { tcp, udp } ct state established flow add @way
	}
}
`, name, tun, counter)
}
