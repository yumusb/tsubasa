// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Whose word holds.
//
// A network begins with its owner's key, which signs the first machine and is put away.
// From then on machines sign for machines: one that may (Admit) says of any that came
// after it that it is in, and as what, or that it is out; of two that say so of one
// node the later word holds. Of itself a machine says no more than what it is called and
// where it is reached. So nobody is put out, or changed, by one that came later;
// and whoever is put out takes along those that nobody else has signed for: what a
// stolen machine did ends with it.
//
// None of this goes by what was heard first, or by a clock. It is worked out from all
// there is, and comes out the same at every node that holds the same.

// word is a certificate as it is held.
type word struct {
	said
	cert Cert
}

type signer struct {
	rank uint32
	can  Rights // what it has, and so may give
}

// settle works out what stands of each node (node.cert) from all that was signed, and
// lets go of what does not count: a word on a node by one that did not come before it,
// or that may not sign, or no longer.
func (m *Map) settle() {
	var all []word
	for _, n := range m.nodes {
		n.in = false
		all = slices.AppendSeq(all, maps.Values(n.by))
	}
	slices.SortFunc(all, func(a, b word) int {
		x, y := a.cert.Key.ID(), b.cert.Key.ID()
		return cmp.Or(cmp.Compare(a.cert.Rank, b.cert.Rank), bytes.Compare(x[:], y[:]), bytes.Compare(a.cert.By[:], b.cert.By[:]))
	})
	of := func(w word) *node { return m.nodes[w.cert.Key.ID()] }
	signers, names := map[ID]signer{{}: {can: math.MaxUint16}}, map[string]bool{} // the owner came before all
	invites, brought := []*node{}, map[ID]word{}
	stand := func(n *node, holds word, c Cert) {
		if c.Can&(Revoked|Invited) == 0 {
			if own, ok := n.by[n.id]; ok && own.after(holds.said) {
				c.Name, c.At = own.cert.Name, own.cert.At
			}
			for i, name := 2, c.Name; names[c.Name]; i++ { // who came first keeps it
				end := "-" + strconv.Itoa(i)
				c.Name = name[:min(len(name), 63-len(end))] + end
			}
			names[c.Name] = true
		}
		switch {
		case c.Can&Revoked != 0:
		case c.Can&Invited != 0:
			invites = append(invites, n)
		case c.Can&Admit != 0:
			signers[n.id] = signer{c.Rank, c.Can}
		}
		n.cert, n.in = c, true
	}
	counts := func(w word, rank uint32) bool { // on a node that came as the rank-th
		s, ok := signers[w.cert.By]
		return ok && s.rank < min(rank, w.cert.Rank)
	}
	for more := true; more; {
		for _, w := range all { // by rank, so that whoever may say something of a node is settled before it
			n, rank := of(w), w.cert.Rank
			if n.in || !counts(w, rank) {
				continue
			}
			var last word
			for _, w := range n.by {
				if counts(w, rank) && w.after(last.said) {
					last = w
				}
			}
			c, s := last.cert, signers[last.cert.By]
			c.Rank = rank
			c.Can &= s.can | Relay | Exit | Invited | Revoked // nobody gives what it has not
			c.Only = slices.DeleteFunc(slices.Clone(c.Only), func(g Grant) bool {
				return s.can&Open == 0 || g.What == Anywhere && s.can&Leave == 0
			})
			stand(n, last, c)
		}
		more = false
		for _, i := range invites {
			if _, ok := brought[i.id]; ok {
				continue
			}
			var first word // it brings in one machine, the first, and says nothing of those that are in
			for _, w := range all {
				if w.cert.By == i.id && w.cert.Can&(Revoked|Invited) == 0 && i.cert.Rank < w.cert.Rank && (!of(w).in || i.cert.Rank < of(w).cert.Rank) &&
					(first.raw == nil || first.after(w.said)) {
					first = w
				}
			}
			if brought[i.id] = first; first.raw != nil && !of(first).in {
				c := first.cert
				c.Can &= i.cert.Can &^ Invited
				c.Only = i.cert.Only
				stand(of(first), first, c)
				more = true // for those it has signed for
				break
			}
		}
	}
	for id, n := range m.nodes {
		maps.DeleteFunc(n.by, func(by ID, w word) bool {
			i, invited := brought[by]
			own := by == id && n.cert.Can&(Revoked|Invited) == 0
			return !n.in && id != m.self || n.in && !counts(w, n.cert.Rank) && !(invited && i.said.is(w.said)) && !own
		})
		switch {
		case n.in:
			n.hint = false
		case n.hint:
		case id == m.self: // it may be signed for again
			n.cert.Can = 0
		default:
			n.cert.Can = Revoked
		}
		if !n.in || n.cert.Can&(Revoked|Invited) != 0 {
			n.rec, n.recRaw = Record{}, said{}
		}
	}
	m.places = nil
}

// copy is what is held once more, to try something on.
func (m *Map) copy() *Map {
	c := &Map{net: m.net, key: m.key, self: m.self, nodes: map[ID]*node{}}
	for id, n := range m.nodes {
		n := *n
		n.by = maps.Clone(n.by)
		c.nodes[id] = &n
	}
	return c
}

// better says whether of two that e names a is the one to hold: the later, but of an
// invitation's the first.
func (m *Map) better(e entry, a, b said) bool {
	if n := m.nodes[e.by]; n != nil && n.cert.Can&Invited != 0 && a.raw != nil && b.n != 0 {
		return b.after(a)
	}
	return a.after(b)
}

// Change says what the machine with c's key is to be from now on, which is new to the network
// or came after the one that says so: this one, or with as the owner. Of itself this one says
// its name and where it is reached. How manyth it is, and which of its certificates this, is not
// for the caller to say.
func (m *Map) Change(c Cert, as *Owner, now time.Time) error {
	key, err := m.signs(&c, as, now)
	if err != nil {
		return err
	}
	raw, err := c.sign(m.net, key)
	if err != nil {
		return err
	}
	if changed, err := m.Add(raw, now); err != nil || changed {
		return err
	}
	return fmt.Errorf("mesh: what was signed of %s does not hold: there is a later word", c.Name)
}

// signs makes c whole for Change, and is the key to sign it with; or says that it is not this
// machine's to say.
func (m *Map) signs(c *Cert, as *Owner, now time.Time) (ed25519.PrivateKey, error) {
	me, id := m.nodes[m.self], c.Key.ID()
	s, key := signer{me.cert.Rank, me.cert.Can}, m.key.sign
	c.By = m.self
	if as != nil {
		s, key, c.By = signer{can: math.MaxUint16}, as.key, ID{}
		if !as.Net().Owner.Equal(m.net.Owner) {
			return nil, errors.New("mesh: that is another network's key")
		}
	}
	own := as == nil && id == m.self
	if own && (c.Can != me.cert.Can || !slices.Equal(c.Behind, me.cert.Behind) || !slices.Equal(c.Only, me.cert.Only)) {
		return nil, errors.New("mesh: what this machine may do, and what is behind it, is for one that came before it to say")
	}
	if as == nil && !me.in || !own && s.can&Admit == 0 {
		return nil, errors.New("mesh: this machine may not say who is in the network, or as what")
	}
	c.Serial = uint32(now.Unix())
	if n := m.nodes[id]; n != nil && n.in {
		if c.Rank = n.cert.Rank; c.Rank <= s.rank && !own {
			return nil, fmt.Errorf("mesh: %s came before this machine, and is not its to change", n.cert.Name)
		}
		for _, w := range n.by {
			c.Serial = max(c.Serial, w.n+1)
		}
	} else {
		for _, n := range m.nodes {
			c.Rank = max(c.Rank, n.cert.Rank+1)
		}
	}
	if own {
		*c = Cert{Serial: c.Serial, Key: c.Key, By: m.self, Name: c.Name, At: c.At}
	}
	return key, nil
}

// gives says whether what c gives by name is there to give, and this node's to, or as's.
func (m *Map) gives(c Cert, as *Owner) error {
	for _, g := range c.Only {
		if err := goodWhat(g.What); err != nil {
			return err
		}
		of, may := m.nodes[g.Of], Open
		if g.What == Anywhere {
			may = Leave
		}
		switch {
		case of == nil || !of.in || of.guest() || of.cert.Can&(Invited|Revoked) != 0:
			return fmt.Errorf("mesh: the network has no machine %v to have something of", g.Of)
		case g.What == Anywhere && of.cert.Can&Exit == 0:
			return fmt.Errorf("mesh: %s takes nobody's traffic out", of.cert.Name)
		case as == nil && m.nodes[m.self].cert.Can&may == 0:
			return errors.New("mesh: this machine may not have that itself, and so not give it")
		}
		if at, err := netip.ParseAddrPort(strings.TrimPrefix(g.What, "udp:")); err == nil && !slices.ContainsFunc(of.cert.Behind, func(p netip.Prefix) bool { return p.Contains(at.Addr()) }) {
			return fmt.Errorf("mesh: %v is on no network that is said to be behind %s", at.Addr(), of.cert.Name)
		}
	}
	return nil
}

// With is the machines that go with one when it is put out: those that are in by its word
// alone, or by that of one of them.
func (m *Map) With(id ID) []Node {
	return slices.DeleteFunc(m.along(id), func(n Node) bool { return n.Cert.Can&Invited != 0 })
}

// along is With, and the invitations that end so.
func (m *Map) along(id ID) []Node {
	without := m.copy()
	for _, n := range without.nodes {
		delete(n.by, id)
	}
	without.settle()
	return m.those(func(n *node) bool { return n.in && n.id != id && n.cert.Can&Revoked == 0 && !without.nodes[n.id].in })
}

// PutOut says that a machine is one of the network's no longer, and of each that would go with
// it (With) that it is not either, or if it is to stay that it is one still.
func (m *Map) PutOut(id ID, stay []ID, as *Owner, now time.Time) error {
	n := m.nodes[id]
	if n == nil || !n.in {
		return fmt.Errorf("mesh: the network has no machine %v", id)
	}
	out := Cert{Key: n.cert.Key, Name: n.cert.Name, Can: Revoked}
	if _, err := m.signs(&out, as, now); err != nil {
		return err
	}
	with := m.along(id)
	slices.SortFunc(with, func(a, b Node) int { return cmp.Compare(b.Cert.Rank, a.Cert.Rank) }) // each before the one it is in by
	for _, x := range with {
		c := x.Cert
		if !slices.Contains(stay, x.ID) { // so that it hears of it, whenever it asks
			c = Cert{Key: c.Key, Name: c.Name, Can: Revoked | c.Can&Invited}
		}
		if err := m.Change(c, as, now); err != nil {
			return err
		}
	}
	return m.Change(out, as, now)
}

// signerOf is the key a certificate is to be signed with, nil if whoever is to have
// signed it may not, or is not known to: its own certificate comes before it.
func (m *Map) signerOf(c Cert) ed25519.PublicKey {
	if c.By == (ID{}) {
		return m.net.Owner
	}
	n := m.nodes[c.By]
	if n == nil || !n.in || n.cert.Can&Revoked != 0 {
		return nil
	}
	if own := c.By == c.Key.ID() && n.cert.Can&Invited == 0; own || n.cert.Can&(Admit|Invited) != 0 && n.cert.Rank < c.Rank {
		return n.cert.Key.Sign[:]
	}
	return nil
}
