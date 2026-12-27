// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package ferry

import "net"

// Room is how many bytes of datagrams may wait where this program stands between a program and
// the site it speaks with. A download over QUIC comes in bursts, for which the browser's own socket
// has room; what a system gives one that does not ask holds 90 packets, or 50, and gVisor's stack 160.
const Room = 4 << 20

// MakeRoom gives a UDP socket room for that, or for as near to it as the system lets it. Any other
// connection it leaves as it is.
func MakeRoom(c net.Conn) {
	u, ok := c.(*net.UDPConn)
	if !ok || forceRoom(u) {
		return
	}
	for n := Room; n > 64<<10 && u.SetReadBuffer(n) != nil; n = n / 4 * 3 { // the BSDs refuse what is over their limit
	}
}
