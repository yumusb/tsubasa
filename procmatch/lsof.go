// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package procmatch

import (
	"net/netip"
	"strconv"
	"strings"
)

// parseLsof reads what lsof -F pcn says of listening sockets: a line for each field, the
// first letter its kind, and a process's before those of its files.
func parseLsof(out string) []Flow {
	var flows []Flow
	var of Process
	for line := range strings.Lines(out) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		switch field := line[1:]; line[0] {
		case 'p':
			pid, _ := strconv.ParseUint(field, 10, 32)
			of = Process{PID: uint32(pid)}
		case 'c':
			of.Name = strings.ToLower(field)
		case 'n': // *:80, 127.0.0.1:80, [::1]:80
			host, port, _ := strings.Cut(field, "]:")
			if !strings.HasPrefix(field, "[") {
				host, port, _ = strings.Cut(field, ":")
			}
			n, err := strconv.ParseUint(port, 10, 16)
			at := netip.IPv4Unspecified()
			if err == nil && host != "*" {
				host, _, _ = strings.Cut(strings.TrimPrefix(host, "["), "%")
				at, err = netip.ParseAddr(host)
			}
			if err == nil {
				flows = append(flows, Flow{LocalIP: at, LocalPort: uint16(n), Listening: true, Process: of})
			}
		}
	}
	return flows
}
