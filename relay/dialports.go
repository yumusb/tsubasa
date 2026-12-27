// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"
	"net/netip"
	"slices"
)

// A session made on one of a server's ports carries on over the others
// (explore.go), but a port can stop answering while the others go on: a
// censor that judged a flow blocks the client's traffic to that port for
// minutes, or closes the port for good. So the client keeps each server's
// ports and addresses and sends a handshake to the place last found answering:
// at first the one it was given; once the flows to the session's own have
// died, that of a flow that carries the traffic; once a handshake goes
// unanswered, the server's next.
type dialPlan struct {
	places []netip.AddrPort // the server's ports as it gave them, at each of its addresses
	at     netip.AddrPort   // where the next handshake goes; the zero value: where the client was given
}

// dialAddr is where a handshake with server goes.
func (c *Client) dialAddr(server *net.UDPAddr) *net.UDPAddr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.dial[server.String()]; p != nil && p.at.IsValid() && p.at != placeAt(server) {
		return net.UDPAddrFromAddrPort(p.at)
	}
	return server
}

// tcpAddr is where a flow under TCP headers goes: the further ways to server
// are UDP's. nil: there is nowhere, the server being a node that is reached by others
// alone.
func (c *Client) tcpAddr(server *net.UDPAddr) *net.UDPAddr {
	if c.cfg.further != nil {
		if c.cfg.straight != nil {
			if at := c.cfg.straight(); len(at) > 0 {
				return net.UDPAddrFromAddrPort(at[0])
			}
		}
		return nil
	}
	if a := c.dialAddr(server); a.IP.Equal(server.IP) {
		return a
	}
	return server
}

// learnPorts takes the ports server said it has.
func (c *Client) learnPorts(server *net.UDPAddr, ports []uint16) {
	if c.cfg.further != nil {
		return // a node is asked everywhere (asknode.go)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.planLocked(server, ports)
}

func (c *Client) planLocked(server *net.UDPAddr, ports []uint16) *dialPlan {
	places := c.cfg.places(server, ports)
	if len(places) < 2 {
		delete(c.dial, server.String())
		return nil
	}
	if c.dial == nil {
		c.dial = make(map[string]*dialPlan)
	}
	p := c.dial[server.String()]
	if p == nil {
		p = &dialPlan{}
		c.dial[server.String()] = p
	}
	p.places = places
	return p
}

// planOfLocked is what the client knows of server's places, nil if there is one alone. A
// server not heard from yet has the port the client was given, at each of its addresses.
func (c *Client) planOfLocked(server *net.UDPAddr) *dialPlan {
	if p := c.dial[server.String()]; p != nil || len(c.cfg.Also) == 0 {
		return p
	}
	return c.planLocked(server, []uint16{uint16(server.Port)})
}

// dialFailed moves the next handshake with server on from tried, which did not
// answer, to the server's next place; it says which, the zero value for none.
func (c *Client) dialFailed(server, tried *net.UDPAddr) netip.AddrPort {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.planOfLocked(server)
	if p == nil {
		return netip.AddrPort{}
	}
	i := slices.Index(p.places, placeAt(tried))
	p.at = p.places[(i+1)%len(p.places)]
	return p.at
}

// dialOn sends the next handshake with server to at, found answering.
func (c *Client) dialOn(server *net.UDPAddr, at netip.AddrPort) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.dial[server.String()]; p != nil && slices.Contains(p.places, at) {
		p.at = at
	}
}
