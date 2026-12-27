// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"bytes"
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// What is shared with somebody else.
//
// Somebody is given a key to one thing: a line, as a machine of one's own is (invite.go), but
// with no right in the network, only that to what it names (Cert.Only). The machine that comes
// by it is a guest. It has to do with the nodes whose things those are, and with two of the
// relays, for the day when none of them can be reached. Of these it is told, and of who signed
// for them; that there are others it does not hear. And nobody has anything of a guest's.

// Guest says whether a certificate is of a machine of somebody else's, or an invitation for one.
func (c Cert) Guest() bool { return c.Can&^Invited == 0 && len(c.Only) > 0 }

// guest says whether a node has no right but to what it is given by name.
func (n *node) guest() bool { return n.in && n.cert.Can&^Invited == 0 }

// deal says whether two nodes have to do with each other. Two of one's own always do.
func (m *Map) deal(a, b *node) bool {
	switch {
	case a.guest() && b.guest():
		return false
	case a.guest():
		return m.calls(a, b)
	case b.guest():
		return m.calls(b, a)
	}
	return true
}

// guestRelays is how many relays a guest knows.
const guestRelays = 2

// calls says whether a guest has something at a node, or is to know it as a relay: one of the
// first there are, and to itself each that it knows.
func (m *Map) calls(guest, n *node) bool {
	if slices.ContainsFunc(guest.cert.Only, func(g Grant) bool { return g.Of == n.id }) {
		return true
	}
	relays := func(n *node) bool {
		return n.in && n.cert.Can&(Relay|Invited|Revoked) == Relay && (guest.id == m.self || n.reached().IsValid())
	}
	first := 0
	for _, x := range m.nodes {
		if relays(x) && cmp.Or(cmp.Compare(x.cert.Rank, n.cert.Rank), bytes.Compare(x.id[:], n.id[:])) < 0 {
			first++
		}
	}
	return relays(n) && (guest.id == m.self || first < guestRelays)
}

// Deal is deal of two nodes by their numbers.
func (m *Map) Deal(a, b ID) bool {
	x, y := m.nodes[a], m.nodes[b]
	return x != nil && y != nil && m.deal(x, y)
}

// all is of everything that is held.
func all(entry) bool { return true }

// whole says whether all of the map is a node's to know: it is one of the owner's, and in, or on
// its way by an invitation that is good.
func (m *Map) whole(n *node) bool {
	return n != nil && !n.guest() && n.cert.Can&Revoked == 0 && !m.ended(n.id, m.clock)
}

// shown is what of all that is held crosses between this node and another, the same at both ends,
// for they go by its digest. A guest, and one that is out, does not work it out: it is what the
// other says there is, and what it says of itself. To who is out that is what was signed of it.
func (m *Map) shown(to ID) func(entry) bool {
	if me := m.nodes[m.self]; me != nil && (!m.whole(me) || m.Late(m.clock)) {
		n := m.near[to]
		return func(e entry) bool {
			if me.in && e.of == m.self && (e.by == ofRecord || e.by == m.self || e.by == me.cert.By) {
				return true
			}
			return n != nil && n.shows[e]
		}
	}
	g := m.nodes[to]
	if g == nil || m.whole(g) {
		return all
	}
	with := map[ID]bool{} // the nodes, and whether what they say of themselves too
	var add func(id ID, says bool)
	add = func(id ID, says bool) {
		n := m.nodes[id]
		if n == nil {
			return
		}
		_, is := with[id]
		if with[id] = with[id] || says; !is {
			for by := range n.by {
				add(by, false)
			}
		}
	}
	add(g.id, true)
	over := m.ended(g.id, m.clock)
	for id, n := range m.nodes {
		_, its := n.by[g.id] // the machine that came by it, if g is an invitation
		if its && (!over || n.cert.Can&Revoked != 0) || g.guest() && !over && n.in && n.cert.Can&(Invited|Revoked) == 0 && n != g && m.deal(g, n) {
			add(id, true)
		}
	}
	return func(e entry) bool {
		says, is := with[e.of]
		return is && (says || e.by != ofRecord)
	}
}

// DigestFor is the digest of what crosses between this node and another.
func (m *Map) DigestFor(to ID) Digest {
	if m.whole(m.nodes[m.self]) && m.whole(m.nodes[to]) && !m.Late(m.clock) {
		return m.sum
	}
	return m.digest(m.shown(to))
}

// goodWhat: a thing that can be given by name, as a stream is opened to it (What).
func goodWhat(s string) error {
	if s == Anywhere {
		return nil
	}
	host, port, ok := strings.Cut(strings.TrimPrefix(s, "udp:"), ":")
	if i := strings.LastIndexByte(s, ':'); i >= 0 && strings.Contains(s, "[") {
		host, port, ok = strings.TrimPrefix(s[:i], "udp:"), s[i+1:], true
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if ok = ok && err == nil && n > 0 && strconv.Itoa(int(n)) == port; ok && host != "" {
		a, err := netip.ParseAddrPort(host + ":" + port)
		ok = err == nil && a.String() == host+":"+port
	}
	if !ok {
		return fmt.Errorf("mesh: %q is nothing to be given: :PORT, udp::PORT, ADDRESS:PORT behind the machine, or %s for the internet by it", s, Anywhere)
	}
	return nil
}
