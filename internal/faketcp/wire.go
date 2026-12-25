// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"errors"
	"net/netip"
	"time"
)

// ErrUnsupported is returned by Dial/Listen where raw-socket fake-TCP is not
// available: off Linux and Windows, and by Listen on Windows (it only dials).
var ErrUnsupported = errors.New("faketcp: unsupported on this platform")

// WireConn is the client side of a fake-TCP wire: a connected datagram channel
// (each Write is one tsubasa wire datagram carried as a TCP segment). It mirrors
// the subset of *net.UDPConn the relay's client uses.
type WireConn interface {
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// WirePacketConn is the server side: an unconnected datagram channel that demuxes
// peers by address, mirroring the subset of *net.UDPConn the relay's server uses.
type WirePacketConn interface {
	ReadFrom(b []byte) (int, netip.AddrPort, error)
	WriteTo(b []byte, peer netip.AddrPort) (int, error)
	// WriteRun is WriteTo of several datagrams, together. joined says that the peer can take
	// apart what a stack or a card has joined of them (a reader here can).
	WriteRun(data [][]byte, peer netip.AddrPort, joined bool) error
	SetReadDeadline(t time.Time) error
	Close() error
}

// Listen opens a fake-TCP listener on port over IPv4: ListenPorts on one port.
func Listen(port uint16, baseISN uint32) (WirePacketConn, error) {
	return ListenPorts(port, port, baseISN, false)
}
