// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package relay

import "net"

// sharedBind: off Linux a server left open to every address has the one
// socket, and answers from the address its routes choose.
const sharedBind = false

func letShare(*net.UDPConn) {}

// udpSocketBuffer is the SO_RCVBUF/SO_SNDBUF we request on every wire UDP socket;
// see the Linux build for why a high-BDP path needs far more than the OS default.
const udpSocketBuffer = 8 << 20 // 8 MiB

// setUDPBuffers enlarges a wire socket's send/receive buffers. Off Linux there is
// no privileged override, so this is the largest the system will give (Windows
// honours large UDP buffers without a low default cap).
func setUDPBuffers(c *net.UDPConn) {
	growBuffer(c.SetReadBuffer)
	growBuffer(c.SetWriteBuffer)
}

// readInTime is Linux's: elsewhere a socket has the room.
func readInTime(*net.UDPConn) {}

// ListenUDP opens a UDP socket on addr. SO_REUSEPORT multi-worker receive is
// Linux-only, so reusePort is ignored here (the relay runs single-worker).
func ListenUDP(addr string, _ bool) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	setUDPBuffers(c)
	return c, nil
}

func listeningOn(packetWire) []net.Conn { return nil } // no program begins anew here with another's sockets

// reusePortConns returns just the base socket; SO_REUSEPORT is Linux-only.
func reusePortConns(base packetWire, _ int) []packetWire {
	return []packetWire{base}
}
