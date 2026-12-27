// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package ferry

import "net"

// Together is Linux's.
func Together(net.Conn) {}

func takeRun(u *net.UDPConn, use func(ps [][]byte)) error {
	return Datagram(u, func(p []byte) { use([][]byte{p}) })
}
