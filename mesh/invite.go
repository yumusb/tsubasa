// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"time"
)

// How a machine comes in: by a line that is pasted once.
//
// An invitation is a key made for that alone, and one of the network's own, with nothing
// to it but what it gives (Invited). The line has its secret, and two or three machines that
// can be reached. The new machine makes a key of its own, signs for it with the invitation's,
// and calls one of those as the invitation; there it hands over what it signed, and hears who
// else there is. From then on it is itself. The one that invited signs for it anew when it
// hears of it, and says that the invitation is over. It brings in one, on the day it was made, and
// is over once that one has been heard as itself.
//
// Where the new machine can be reached and none that is there can, a server beside a laptop at
// home, it is the other way round: the invitation says where it is, and the one that made it
// calls there until it is answered.

// invitedFor is how long an invitation is good.
const invitedFor = 24 * time.Hour

// Until is when an invitation ends.
func (c Cert) Until() time.Time { return time.Unix(int64(c.Serial), 0).Add(invitedFor) }

// ended says whether a node is an invitation that is good no longer. Everybody sees that for
// itself: nobody can say it of the one that brought in the first machine that may sign, which
// has no other word than that one's.
func (m *Map) ended(id ID, now time.Time) bool {
	i := m.nodes[id]
	if i == nil || i.cert.Can&Invited == 0 {
		return false
	}
	if i.cert.Can&Revoked != 0 {
		return true
	}
	for _, n := range m.nodes {
		if _, its := n.by[id]; its && (n.recRaw.raw != nil || n.cert.Can&Revoked != 0) {
			return true
		}
	}
	return now.After(i.cert.Until())
}

// door is what a machine that has yet to come in has of its invitation.
type door struct {
	key  Key
	rank uint32
}

func secretOf(b []byte) (Key, error) {
	sum := sha256.Sum256(append([]byte("tsubasa invitation 1|"), b...))
	return KeyOf(sum[:])
}

const (
	inviteSecret = 16
	inviteCalls  = 3 // the most machines it says how to reach
)

// Invite makes an invitation for a machine that is to have the rights in can, or if there are
// none, for a guest that is to have what is in only (guest.go), and returns its line. With at,
// where that machine is reached, this one calls it.
func (m *Map) Invite(can Rights, only []Grant, at []netip.AddrPort, as *Owner, now time.Time) (string, error) {
	if len(at) > 0 && as != nil {
		return "", errors.New("mesh: a machine is called by the one that signs its invitation, and not by the network's key")
	}
	if can == 0 && (len(only) == 0 || len(at) > 0) {
		return "", errors.New("mesh: a guest is given something, and calls by itself")
	}
	i := Cert{Name: "invitation", Can: Invited | can, Only: only, At: at}
	if err := m.gives(i, as); err != nil {
		return "", err
	}
	secret := make([]byte, inviteSecret)
	_, _ = rand.Read(secret)
	k, err := secretOf(secret)
	if err != nil {
		return "", err
	}
	var calls []byte
	count := 0
	entry := func(n *node, a netip.AddrPort) {
		calls = append(append(calls, n.id[:]...), n.cert.Key.Agree[:]...)
		if count++; !a.IsValid() {
			calls = append(calls, 0)
			return
		}
		calls = binary.BigEndian.AppendUint16(appendAddr(calls, a.Addr()), a.Port())
	}
	if len(at) > 0 {
		entry(m.nodes[m.self], netip.AddrPort{}) // the one that will call
	}
	for _, near := range []bool{true, false} { // those there is a session with are there
		for _, n := range m.sorted() {
			if a := n.reached(); a.IsValid() && count < inviteCalls && near == (n.id == m.self || m.near[n.id] != nil) &&
				n.cert.Can&(Revoked|Invited) == 0 && m.deal(&node{in: true, cert: i}, n) {
				entry(n, a)
			}
		}
	}
	if count == 0 && m.finds { // it is found by the word that it leaves (Leave), as the new one is
		for _, n := range m.sorted() {
			if has := slices.ContainsFunc(only, func(g Grant) bool { return g.Of == n.id }); count < inviteCalls && (can != 0 && n.id == m.self || can == 0 && has) {
				entry(n, netip.AddrPort{})
			}
		}
	}
	if count == 0 {
		return "", ErrNobody
	}
	i.Key = k.Public()
	if err := m.Change(i, as, now); err != nil {
		return "", err
	}
	b := append(append([]byte(nil), m.net.Owner...), secret...)
	b = binary.BigEndian.AppendUint32(b, m.nodes[k.Public().ID()].cert.Rank)
	kind := inviteLine
	if can == 0 {
		kind = shareLine
	}
	return line(kind, append(b, calls...)), nil
}

// Finds says that the nodes of this network find each other where nobody can be reached (Leave).
func (m *Map) Finds(is bool) { m.finds = is }

// ErrNobody is of an invitation for which there is nobody to call.
var ErrNobody = errors.New("mesh: no machine of the network can be reached from outside, so a new one has nobody to call: say where the new one is reached, if it can be, or have one that can be reached say where (at)")

// reached is where a node can be reached from outside, by what was signed or what it says.
func (n *node) reached() (at netip.AddrPort) {
	if len(n.cert.At) > 0 {
		return n.cert.At[0]
	}
	for _, p := range n.rec.At {
		if !p.Seen && !p.Near && (!at.IsValid() || p.Addr.Addr().Is4()) {
			at = p.Addr
		}
	}
	return at
}

// invited is a map of a machine that has a line and is not in yet: the network, and who can
// be called.
func invited(s string, key Key) (*Map, error) {
	kind := inviteLine
	if IsShare(s) {
		kind = shareLine
	}
	b, err := readLine(kind, s)
	if err != nil {
		return nil, err
	}
	r := reader{b: b}
	m := newMap(Network{bytes.Clone(r.take(32))}, key)
	k, err := secretOf(r.take(inviteSecret))
	m.door = &door{k, r.u32()}
	for len(r.b) > 0 {
		n := &node{hint: true}
		copy(n.id[:], r.take(len(n.id)))
		copy(n.cert.Key.Agree[:], r.take(len(n.cert.Key.Agree)))
		if n.cert.Name = n.id.String(); len(r.b) > 0 && r.b[0] == 0 {
			r.u8() // it calls
		} else {
			a := r.addr()
			n.cert.At = []netip.AddrPort{netip.AddrPortFrom(a, r.u16())}
		}
		if was := m.nodes[n.id]; was == nil || len(was.cert.At) == 0 {
			m.nodes[n.id] = n
		}
	}
	if r.bad || err != nil {
		return nil, errors.New("mesh: the invitation is cut short")
	}
	return m, nil
}

// CameBy says whether it was by a line that this machine came in, or is coming.
func (m *Map) CameBy(l string) bool {
	i, err := invited(l, m.key)
	if err != nil || m.nodes[m.self] == nil {
		return false
	}
	_, its := m.nodes[m.self].by[i.door.key.Public().ID()]
	return its || m.door != nil && m.door.key.Public() == i.door.key.Public()
}

// arrive has a machine that was invited sign for itself, as the invitation: it has what that gives,
// once the others have heard of it.
func (m *Map) arrive(name string, now time.Time) error {
	c := Cert{Rank: m.door.rank + 1, Serial: uint32(now.Unix()), Can: Own | Serves, Key: m.key.Public(), By: m.door.key.Public().ID(), Name: name}
	raw, err := c.sign(m.net, m.door.key.sign)
	if err != nil {
		return err
	}
	m.nodes[m.self] = &node{id: m.self, by: map[ID]word{c.By: {hashed(raw, c.Serial), c}}, cert: c}
	m.settle()
	m.sum = m.digest(all)
	return nil
}

// enter has a machine that was invited be itself, once a neighbour knows it: that one holds what it
// holds, or has told it who signed for it since.
func (m *Map) enter(now time.Time) {
	me := m.nodes[m.self]
	if m.door == nil || me == nil || !me.in {
		return
	}
	known := me.cert.By != m.door.key.Public().ID()
	for _, n := range m.near {
		known = known || n.told && n.have == m.DigestFor(n.link.To)
	}
	if known {
		m.door = nil
		for _, n := range m.nodes {
			n.shared = nil
		}
		m.weigh(now)
	}
}

// In says whether this machine is known by its own key, and not on its way in by an invitation.
func (m *Map) In() bool { return m.door == nil }

// As is whom the others take this machine for: itself, or on its way in its invitation.
func (m *Map) As() ID {
	if m.door != nil {
		return m.door.key.Public().ID()
	}
	return m.self
}

// tidy does what is this node's to do about the invitations it made, or the owner did after it
// had come first of those that may.
func (m *Map) tidy(now time.Time) {
	me := m.nodes[m.self]
	if !me.in || me.cert.Can&Admit == 0 {
		return
	}
	first := true
	for _, n := range m.nodes {
		first = first && (n.cert.Can&(Admit|Invited|Revoked) != Admit || n.cert.Rank >= me.cert.Rank)
	}
	for _, i := range m.sorted() {
		if i.cert.Can&(Invited|Revoked) != Invited || i.cert.Rank <= me.cert.Rank || i.cert.By != m.self && !(first && i.cert.By == ID{}) {
			continue
		}
		for _, n := range m.sorted() {
			if w, its := n.by[i.id]; its && n.in && n.cert.By == i.id {
				c := n.cert
				c.Can = w.cert.Can & i.cert.Can &^ Invited
				if len(c.At) == 0 {
					c.At = i.cert.At // where it was found
				}
				_ = m.Change(c, nil, now)
			}
		}
		if m.ended(i.id, now) {
			_ = m.Change(Cert{Key: i.cert.Key, Name: i.cert.Name, Can: Invited | Revoked}, nil, now)
		}
	}
}
