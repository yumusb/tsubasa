// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package relay

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// sharedBind: sockets that say so share a port, one at each address and one
// open to all, and the kernel hands a datagram to the one at its address.
const sharedBind = true

// letShare lets a socket already bound share its port with ones bound after.
func letShare(c *net.UDPConn) {
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		})
	}
}

// reusePortControl sets SO_REUSEPORT so several sockets can share a UDP port and
// the kernel load-balances inbound datagrams across them (multi-core receive).
func reusePortControl(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	}); err != nil {
		return err
	}
	return serr
}

// udpSocketBuffer is the SO_RCVBUF/SO_SNDBUF we request on every wire UDP socket.
// A high-BDP path needs far more than the OS default (~208 KB on Linux): at
// 100 ms RTT a 200 Mbit/s flow has ~2.5 MB in flight, so a small socket buffer
// drops the bursts an inner TCP slow-start produces, which the inner TCP reads
// as loss and collapses on — the dominant cause of poor long-RTT throughput.
// quic-go sizes its UDP buffers the same way.
const udpSocketBuffer = 8 << 20 // 8 MiB

// setUDPBuffers enlarges a wire socket's send/receive buffers. On Linux it first
// tries the privileged *BUFFORCE setsockopts, which bypass net.core.{r,w}mem_max
// when the process has CAP_NET_ADMIN (root) — so big buffers work without a sysctl
// bump — and falls back to the capped setters otherwise (which Linux clamps to
// its limit rather than refuse).
func setUDPBuffers(c *net.UDPConn) {
	var forcedR, forcedW bool
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) {
			forcedR = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, udpSocketBuffer) == nil
			forcedW = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, udpSocketBuffer) == nil
		})
	}
	if !forcedR {
		growBuffer(c.SetReadBuffer)
	}
	if !forcedW {
		growBuffer(c.SetWriteBuffer)
	}
}

// ListenUDP opens a UDP socket on addr. With reusePort it sets SO_REUSEPORT so
// the server can open additional sockets on the same port (see Config.Workers).
func ListenUDP(addr string, reusePort bool) (*net.UDPConn, error) {
	if !reusePort {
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
	lc := net.ListenConfig{Control: reusePortControl}
	pc, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		return nil, err
	}
	c := pc.(*net.UDPConn)
	setUDPBuffers(c)
	return c, nil
}

// reusePortConns returns base plus up to n-1 additional SO_REUSEPORT sockets on
// base's address. Best-effort: if an extra socket can't be opened (e.g. base
// lacks SO_REUSEPORT), it returns what it has. base must itself have been opened
// with reusePort=true for the extras to bind.
func reusePortConns(base packetWire, n int) []packetWire {
	conns := []packetWire{base}
	if set, ok := base.(*PortSet); ok {
		set.widen(n) // the server reads each of the set's sockets (listeners)
		return conns
	}
	u, ok := base.(*net.UDPConn)
	if !ok || n <= 1 {
		return conns // fake-TCP (or single worker): one socket, no SO_REUSEPORT fan-out
	}
	addr := u.LocalAddr().String()
	lc := net.ListenConfig{Control: reusePortControl}
	for i := 1; i < n; i++ {
		pc, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			break
		}
		c := pc.(*net.UDPConn)
		setUDPBuffers(c)
		conns = append(conns, c)
	}
	return conns
}
