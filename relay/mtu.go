// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"errors"
	"math"
	"net"

	"github.com/AFK-in-RL/tsubasa/link"
)

// How long a datagram may be is the affair of every link on its way, and what is too long for one of them is dropped there, or
// cut in two for the rest of the way. A session's are for links that take packets of 1480 bytes, as nearly all do but those of
// some mobile networks, and of tunnels: with one of 1450 on the way a line of 2000 Mbit/s carried as few as 4. What this system
// knows of the way out is taken from it at once. What it does not is found out by what arrives (link.Fits): whole, or not at
// all (uncut).

// udpHeaders is what goes round a datagram's payload in a packet over IPv4 (ipv6More, fakeTCPWireOverhead).
const udpHeaders = 28

// routeMTU is how long a packet may be on the way that c's go, for all that this system knows: on its first link, and past that
// where a router has said so and the system tells. 0 is not known.
func routeMTU(c *net.UDPConn) int {
	if n := systemMTU(c); n >= 576 { // or it is none
		return n
	}
	return 0
}

// longest is how long a datagram may be on c's wire where a packet may be of mtu bytes.
func (c Config) longest(mtu int, six bool) int {
	n := Config{MaxWire: math.MaxUint16, Transport: c.Transport}.within(mtu).linkConfig().MaxWire
	if six {
		n -= ipv6More
	}
	return n
}

// fits has a session's datagrams be no longer than is known to pass on the way to its client.
func (s *Server) fits(l *link.Link, addr *net.UDPAddr) {
	c := Config{Transport: "udp"}
	if s.underTCP(addr) {
		c.Transport = "faketcp"
	}
	if mtu := s.wayMTU(addr); mtu > 0 {
		l.Fits(c.longest(mtu, overIPv6(placeAt(addr))))
	}
}

// wayMTU is how long a packet may be on the way to a client: by what the two ends of a TCP have said, or by what this system
// knows of it. 0 is not known.
func (s *Server) wayMTU(addr *net.UDPAddr) int {
	if _, _, carried := carrierOf(addr); carried || addr == nil || isWay(placeAt(addr)) {
		return 0
	}
	to := toAddrPort(addr)
	for _, f := range s.fakes {
		if f.tap == nil {
			continue
		}
		if n := f.tap.Segment(to); n > 0 {
			n += udpHeaders + fakeTCPWireOverhead
			if overIPv6(to) {
				n += ipv6More
			}
			return n
		}
	}
	return mtuTo(addr)
}

// mtuTo is routeMTU to addr.
func mtuTo(addr *net.UDPAddr) int {
	c, err := net.DialUDP("udp", nil, addr) // nothing is sent
	if err != nil {
		return 0
	}
	defer c.Close()
	return routeMTU(c)
}

// sock is a client's socket, connected to its server. Where a router finds one of its datagrams too long the system says so in
// place of the next read, or write. That datagram is lost, and nothing else is the matter.
type sock struct{ *net.UDPConn }

func (s sock) Read(p []byte) (n int, err error) {
	for n, err = s.UDPConn.Read(p); errors.Is(err, errTooLong); {
		n, err = s.UDPConn.Read(p)
	}
	return n, err
}

func (s sock) Write(p []byte) (n int, err error) {
	for range 4 { // those before it were, or this one is
		if n, err = s.UDPConn.Write(p); !errors.Is(err, errTooLong) {
			break
		}
	}
	return n, err
}
