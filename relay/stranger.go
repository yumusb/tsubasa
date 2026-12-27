// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"
	"slices"

	"github.com/AFK-in-RL/tsubasa/netcfg"
)

// SetupHost gives a server that listens on conn rules of its own in the firewall of its host
// (netcfg.SetupServer), until undo. With cfg, the server's, the ports of the host that no
// program has lead to it too, where it listens on one alone, at every address, and under no TCP
// headers: a client's flow under those goes to the port that its others go to.
func SetupHost(conn packetWire, cfg *Config) (undo func()) {
	ports := udpPorts(conn)
	at, _ := conn.LocalAddr().(*net.UDPAddr)
	rules := netcfg.SetupServer(ports, cfg != nil && len(ports) == 1 && len(fakesOf(conn)) == 0 && at != nil && at.IP.IsUnspecified())
	if cfg != nil {
		cfg.FreePorts = rules.ByFreePort()
	}
	return rules.Undo
}

// udpPorts is the UDP ports a server's wire listens on.
func udpPorts(conn packetWire) []uint16 {
	socks := []*net.UDPConn{}
	switch w := conn.(type) {
	case *net.UDPConn:
		socks = append(socks, w)
	case *PortSet:
		socks = w.socks
	}
	var out []uint16
	for _, c := range socks {
		if port := c.LocalAddr().(*net.UDPAddr).AddrPort().Port(); !slices.Contains(out, port) {
			out = append(out, port)
		}
	}
	return out
}

// toStranger sends b as it is to somebody who is no client, and says so to those rules, which take
// whom the server answers for a client.
func toStranger(conn packetWire, b []byte, to *net.UDPAddr) error {
	if set, ok := conn.(*PortSet); ok {
		conn = set.sock(set.sockFor(to))
	}
	if c, ok := conn.(*net.UDPConn); ok && strangerSays != nil {
		if _, _, err := c.WriteMsgUDP(b, strangerSays, to); err == nil {
			return nil
		}
		// without the right to mark it, it goes unmarked
	}
	_, err := conn.WriteToUDP(b, to)
	return err
}
