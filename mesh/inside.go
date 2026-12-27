// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"net/netip"
	"slices"
)

// Where the nodes are inside, and what one may have of another.
//
// Between two nodes there are streams alone, each opened to something that the one it
// is opened to has: a port of its own, an address on a network behind it, one on the
// internet, or its tsubasa. No packet crosses, and so an address inside is only how the
// programs of a machine say which other they mean: it is made of the node's key, the
// same for all, and nobody hands it out.

// inside is every node's address, and whose each is.
type inside struct {
	of map[ID]netip.Addr
	is map[netip.Addr]ID
}

// addressOf is the address a node takes, or if others came before it to those before
// the try-th. In 10.0.0.0/8, but not where an adapter is unless it was told otherwise.
func addressOf(k Public, try byte) (netip.Addr, bool) {
	h := sha256.Sum256(append(append([]byte("tsubasa node address 1|"), k.Sign[:]...), try))
	a := [4]byte{10, h[0], h[1], h[2]}
	return netip.AddrFrom4(a), a[1] != 9 && a[3] != 0 && a[3] != 255
}

// where is the addresses as they stand, the nodes that came first having the first choice.
func (m *Map) where() *inside {
	if m.places != nil {
		return m.places
	}
	in := []*node{}
	for _, n := range m.nodes {
		if n.in && n.cert.Can&(Revoked|Invited) == 0 {
			in = append(in, n)
		}
	}
	slices.SortFunc(in, func(a, b *node) int {
		return cmp.Or(cmp.Compare(a.cert.Rank, b.cert.Rank), bytes.Compare(a.id[:], b.id[:]))
	})
	p := &inside{map[ID]netip.Addr{}, map[netip.Addr]ID{}}
	for _, n := range in {
		for try := byte(0); try < 255; try++ {
			a, good := addressOf(n.cert.Key, try)
			if _, taken := p.is[a]; good && !taken && (m.taken == nil || !m.taken(a, n.id)) {
				p.of[n.id], p.is[a] = a, n.id
				break
			}
		}
	}
	m.places = p
	return p
}

// Taken has the nodes keep off addresses that are other machines' already, where this one is of
// more networks than this. What is made of them here nobody else hears.
func (m *Map) Taken(is func(a netip.Addr, by ID) bool) { m.taken, m.places = is, nil }

// Inside is a node's address inside the network; the zero one of what is none.
func (m *Map) Inside(id ID) netip.Addr { return m.where().of[id] }

// At is the nodes an address is reached by: the one whose it is, or else (behind) those
// with the narrowest network behind them that holds it.
func (m *Map) At(a netip.Addr) (ids []ID, behind bool) {
	if id, ok := m.where().is[a]; ok {
		return []ID{id}, false
	}
	bits := -1
	for _, n := range m.sorted() {
		for _, p := range n.cert.Behind {
			if !n.in || n.cert.Can&(Revoked|Invited) != 0 || !p.Contains(a) || p.Bits() < bits {
				continue
			}
			if p.Bits() > bits {
				ids, bits = nil, p.Bits()
			}
			ids = append(ids, n.id)
		}
	}
	return ids, len(ids) > 0
}

// goodBehind: a network that may be behind a node. The whole of the internet is not: that
// is what an exit is for.
func goodBehind(p netip.Prefix) bool {
	a := p.Addr()
	return p.IsValid() && p == p.Masked() && p.Bits() >= 8 && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast()
}

// Kind is what kind of thing a node asks another for.
type Kind byte

const (
	ItsOwn    Kind = iota // a port of its own
	BehindIt              // something on a network behind it
	OutOfIt               // something on the internet
	ItsKeeper             // its tsubasa
)

// May says whether a node may have something of this one's: what, as the stream asks for
// it, a thing of kind k. Has says it of this one and another's.
func (m *Map) May(from ID, k Kind, what string) bool {
	return may(m.nodes[from], m.nodes[m.self], k, what)
}

func (m *Map) Has(of ID, k Kind, what string) bool {
	return may(m.nodes[m.self], m.nodes[of], k, what)
}

func may(n, of *node, k Kind, what string) bool {
	if n == nil || of == nil || !n.in || !of.in || (n.cert.Can|of.cert.Can)&(Revoked|Invited) != 0 || of.guest() {
		return false
	}
	switch can := n.cert.Can; k {
	case OutOfIt:
		return of.cert.Can&Exit != 0 && (can&Leave != 0 || slices.Contains(n.cert.Only, Grant{of.id, Anywhere}))
	case ItsKeeper:
		return can&Manage != 0
	case ItsOwn, BehindIt:
		return can&Open != 0 || what != Anywhere && slices.Contains(n.cert.Only, Grant{of.id, what})
	}
	return false
}
