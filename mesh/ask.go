// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// Ask is what a person has done to the network, by the panel or the command line of one of its
// machines, or of one that may see to that (Manage).
type Ask struct {
	Do     string   // invite: make an invitation; share: one for a guest; change: a machine; out: put one out; with: who would go with it then
	Who    string   // the machine to change or put out: its ID, or its name
	Name   string   // what it is to be called;
	Can    string   // what it may (ParseRights);
	Behind []string // the networks behind it;
	At     []string // where it is reached from outside; each as it was if it is not said. Of invite: where the new one is, for this one to call
	Only   []Given  // and what it may have of others though it may not open all there is: of share, all that it may
	Stay   []string // of those that would go with one that is put out (With), the ones that stay
	Key    string   // the network's own (Owner), for what is not this machine's to say
}

// Answer is what came of an Ask.
type Answer struct {
	Line string    `json:",omitempty"` // the invitation's
	With []Machine `json:",omitempty"` // those that go with the one put out, or went
}

// Given is a Grant as a person names it: whose by ID or name.
type Given struct{ Of, What string }

// Machine is one as an Answer names it.
type Machine struct{ ID, Name string }

// find is a machine by its ID or its name.
func (m *Map) find(who string) (*node, error) {
	for _, n := range m.sorted() {
		if n.id.String() == who || n.in && n.cert.Name == who && n.cert.Can&(Revoked|Invited) == 0 {
			return n, nil
		}
	}
	return nil, fmt.Errorf("mesh: the network has no machine %q", who)
}

// Do has what is asked done, if it is this machine's to do, or the key is given.
func (m *Map) Do(a Ask, now time.Time) (out Answer, err error) {
	var as *Owner
	if a.Key != "" {
		o, err := ParseOwner(a.Key)
		if err != nil {
			return out, err
		}
		as = &o
	}
	can, err := ParseRights(a.Can)
	if err != nil {
		return out, err
	}
	at, err := each(a.At, netip.ParseAddrPort)
	if err != nil {
		return out, err
	}
	only, err := each(a.Only, func(g Given) (Grant, error) {
		n, err := m.find(g.Of)
		if err != nil {
			return Grant{}, err
		}
		return Grant{n.id, g.What}, nil
	})
	if err != nil {
		return out, err
	}
	switch a.Do {
	case "invite":
		if can == 0 {
			can = Serves
		}
		out.Line, err = m.Invite(can, only, at, as, now)
		return out, err
	case "share":
		out.Line, err = m.Invite(0, only, nil, as, now)
		return out, err
	}
	n, err := m.find(a.Who)
	if err != nil {
		return out, err
	}
	switch a.Do {
	case "change":
		c := n.cert
		if a.Can != "" {
			c.Can = can
		}
		if a.Name != "" && a.Name != c.Name {
			if _, err := m.find(a.Name); err == nil {
				return out, ErrName
			}
			c.Name = a.Name
		}
		if a.Behind != nil {
			if c.Behind, err = each(a.Behind, netip.ParsePrefix); err != nil {
				return out, err
			}
		}
		if a.At != nil {
			c.At = at
		}
		if a.Only != nil {
			c.Only = only
			if err := m.gives(c, as); err != nil {
				return out, err
			}
		}
		return out, m.Change(c, as, now)
	case "out", "with":
		var stay []ID
		for _, x := range m.With(n.id) {
			if slices.Contains(a.Stay, x.ID.String()) || slices.Contains(a.Stay, x.Cert.Name) {
				stay = append(stay, x.ID)
			} else {
				out.With = append(out.With, Machine{x.ID.String(), x.Cert.Name})
			}
		}
		if a.Do == "with" {
			return out, nil
		}
		return out, m.PutOut(n.id, stay, as, now)
	}
	return out, errors.New("mesh: invite, share, change, out or with")
}

// ErrName is of a name another machine has.
var ErrName = errors.New("mesh: another machine of the network has this name")

func each[S, T any](s []S, parse func(S) (T, error)) (out []T, err error) {
	for _, x := range s {
		v, err := parse(x)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
