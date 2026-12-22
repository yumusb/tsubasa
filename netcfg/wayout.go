// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import "net"

// IPv6WayOut says whether this host would send global IPv6 out by another
// interface than tunName, and by which: what SinkIPv6 is there to keep in.
// It asks the system which address it would send from, by a UDP socket
// connected to an address in GlobalIPv6; nothing is sent.
func IPv6WayOut(tunName string) (string, bool) {
	c, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 9})
	if err != nil {
		return "", false // no route for it: IPv6 off, or nowhere to go
	}
	defer c.Close()
	from := c.LocalAddr().(*net.UDPAddr).IP
	tun, _ := net.InterfaceByName(tunName)
	ifs, err := net.Interfaces()
	if err != nil {
		return "", true
	}
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(from) {
				return ifc.Name, tun == nil || ifc.Index != tun.Index
			}
		}
	}
	return "", true // from an address no interface claims: taken for a way out
}
