// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package procmatch

import (
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
)

type procSocket struct {
	proto  Proto
	local  netip.AddrPort
	remote netip.AddrPort
	state  string // as the table has it, in hex
	inode  uint64
}

func parseProcNet(data string, proto Proto) []procSocket {
	lines := strings.Split(data, "\n")
	out := make([]procSocket, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 10 || !strings.HasSuffix(fields[0], ":") {
			continue
		}
		local, ok := parseProcEndpoint(fields[1])
		if !ok || local.Port() == 0 {
			continue
		}
		remote, ok := parseProcEndpoint(fields[2])
		if !ok {
			continue
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil || inode == 0 {
			continue
		}
		out = append(out, procSocket{proto: proto, local: local, remote: remote, state: fields[3], inode: inode})
	}
	return out
}

func parseProcEndpoint(raw string) (netip.AddrPort, bool) {
	i := strings.LastIndexByte(raw, ':')
	if i <= 0 || i == len(raw)-1 {
		return netip.AddrPort{}, false
	}
	addrHex, portHex := raw[:i], raw[i+1:]
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	b, err := hex.DecodeString(addrHex)
	if err != nil {
		return netip.AddrPort{}, false
	}
	var addr netip.Addr
	switch len(b) {
	case 4:
		addr = netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})
	case 16:
		// /proc prints each 32-bit IPv6 word in host byte order.
		for off := 0; off < len(b); off += 4 {
			b[off], b[off+3] = b[off+3], b[off]
			b[off+1], b[off+2] = b[off+2], b[off+1]
		}
		// A dual-stack socket's IPv4 flow is listed here as ::ffff:a.b.c.d; unmapped,
		// it matches the IPv4 packets the flow sends.
		addr = netip.AddrFrom16([16]byte(b)).Unmap()
	default:
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, uint16(port)), true
}
