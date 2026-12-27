// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"errors"
	"net"
	"net/netip"
	"time"
)

// ErrPortUsed is of a port that another program has.
var ErrPortUsed = errors.New("another program has it")

// portRange is the ports a wire takes: one, or a range of them.
type portRange struct{ first, last uint16 }

func onePort(p uint16) portRange { return portRange{p, p} }

func (r portRange) has(p uint16) bool { return p >= r.first && p <= r.last }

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

// Give gives away a connection to a server that is no client's (Listener.OnDoubt). c is the system's, and has all that came by it still to be read; done is to be called when
// that is closed. ok is false where it is over, and where it was answered or is a client's.
type Give = func() (c *net.TCPConn, done func(), ok bool)
