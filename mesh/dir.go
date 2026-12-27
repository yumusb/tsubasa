// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Dir is where a node keeps what is its own:
//
//	key      its secret, made when there is none
//	network  which network it is in; until it is in, the invitation it was given, and its name
//	map      the certificates, and what else it has heard: it knows the others when it starts anew
//	table    whom it asks where the others are, when nobody else can say (relay, find.go)
type Dir string

func (d Dir) file(name string) string { return filepath.Join(string(d), name) }

// Key is the node's key.
func (d Dir) Key() (Key, error) {
	b, err := os.ReadFile(d.file("key"))
	if errors.Is(err, fs.ErrNotExist) {
		k := NewKey()
		return k, d.write("key", b64.EncodeToString(k.Seed())+"\n")
	}
	if err != nil {
		return Key{}, err
	}
	seed, err := b64.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil {
		return Key{}, fmt.Errorf("mesh: %s: %w", d.file("key"), err)
	}
	return KeyOf(seed)
}

// ErrNone is of a machine that is in no network.
var ErrNone = errors.New("mesh: this machine is in no network")

// In says whether the machine is in a network, or was invited to one.
func (d Dir) In() bool { _, err := os.Stat(d.file("network")); return err == nil }

func (d Dir) free() error {
	if d.In() {
		return fmt.Errorf("mesh: this machine has a network already, in %s", d)
	}
	return nil
}

// Found makes a network with this machine as its first, and returns the network's key, which is
// for its owner to put away and is kept nowhere.
func (d Dir) Found(name string, can Rights, now time.Time) (Owner, error) {
	if err := d.free(); err != nil {
		return Owner{}, err
	}
	k, err := d.Key()
	if err != nil {
		return Owner{}, err
	}
	o := NewOwner()
	raw, err := o.Sign(Cert{Rank: 1, Serial: uint32(now.Unix()), Can: can, Key: k.Public(), Name: name})
	if err == nil {
		err = d.write("map", b64.EncodeToString(raw)+"\n")
	}
	if err == nil {
		err = d.write("network", o.Net().String()+"\n")
	}
	return o, err
}

// Join has the machine come into a network, when its node runs, by the line of an invitation;
// as name, or without one as its system calls it.
func (d Dir) Join(invitation, name string) error {
	if err := d.free(); err != nil {
		return err
	}
	if name == "" {
		name = hostName()
	}
	if !GoodName(name) {
		return badName(name)
	}
	k, err := d.Key()
	if err == nil {
		_, err = invited(invitation, k)
	}
	if err != nil {
		return err
	}
	_ = os.Remove(d.file("map")) // another network's
	return d.write("network", strings.TrimSpace(invitation)+" "+name+"\n")
}

// Open is the node's map, as it last kept it.
func (d Dir) Open(now time.Time) (*Map, error) {
	text, err := os.ReadFile(d.file("network"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNone
	}
	if err != nil {
		return nil, err
	}
	k, err := d.Key()
	if err != nil {
		return nil, err
	}
	var m *Map
	of, name, _ := strings.Cut(strings.TrimSpace(string(text)), " ")
	if strings.HasPrefix(of, inviteLine) || IsShare(of) {
		m, err = invited(of, k)
	} else {
		var net Network
		net, err = ParseNetwork(of)
		m = newMap(net, k)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", d.file("network"), err)
	}
	// All of it is signed: what is not good is left out, and heard again.
	var kept [][]byte
	if b, err := os.ReadFile(d.file("map")); err == nil {
		_ = eachLine(b, func(s string) error {
			if raw, err := b64.DecodeString(s); err == nil {
				kept = append(kept, raw)
			}
			return nil
		})
	}
	_ = m.load(kept, now)
	switch me := m.nodes[m.self]; {
	case me != nil && me.in:
		m.door = nil // it was heard of: it came in before it could say so here
	case m.door != nil:
		return m, m.arrive(name, now)
	case me == nil:
		return nil, fmt.Errorf("%w: %s has no certificate of its", ErrNone, d.file("map"))
	}
	return m, nil
}

// Keep writes down what m holds.
func (d Dir) Keep(m *Map) error {
	var b strings.Builder
	for _, raw := range m.All() {
		b.WriteString(b64.EncodeToString(raw) + "\n")
	}
	if err := d.write("map", b.String()); err != nil || m.door != nil {
		return err
	}
	return d.write("network", m.net.String()+"\n")
}

// Table is the nodes of BitTorrent's table that answered last, and KeepTable writes them down.
func (d Dir) Table() (at []netip.AddrPort) {
	b, _ := os.ReadFile(d.file("table"))
	_ = eachLine(b, func(s string) error {
		if a, err := netip.ParseAddrPort(s); err == nil {
			at = append(at, a)
		}
		return nil
	})
	return at
}

func (d Dir) KeepTable(at []netip.AddrPort) {
	var b strings.Builder
	for _, a := range at {
		b.WriteString(a.String() + "\n")
	}
	_ = d.write("table", b.String()) // else it begins with those that are always there
}

// write puts a file in the place of the one there was, whole or not at all.
func (d Dir) write(name, text string) error {
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(string(d), name+".*")
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), d.file(name))
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// hostName is what this machine's system calls it, as a name in the network.
func hostName() string {
	host, _ := os.Hostname()
	name := strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			return r
		}
		return '-'
	}, strings.SplitN(host, ".", 2)[0])
	if name = strings.Trim(name[:min(len(name), 63)], "-"); name == "" {
		return "machine"
	}
	return name
}
