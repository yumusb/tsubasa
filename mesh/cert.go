// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Rights is what a node does for the others, and what it may have of them.
type Rights uint16

const (
	Relay   Rights = 1 << iota // it carries their sessions to one another
	Exit                       // it takes their traffic out
	Open                       // it may have what is on them, and behind them (May)
	Leave                      // it may go out by those that are exits
	Manage                     // it may see to their tsubasa
	Admit                      // it may make others nodes, which come after it
	Invited Rights = 1 << 14   // it is no machine, but the key that brings one in (invite.go), which has the rest
	Revoked Rights = 1 << 15   // nothing: it is a node no longer
)

// Own is what a machine its owner sits at has, and Serves what one that stands somewhere
// on its own does: whoever gets into that one is not in the others with it.
const (
	Own    = Open | Leave | Manage | Admit
	Serves = Relay | Exit | Leave
)

// Cert is the word that a node is one of the network's: the owner's, or that of a node
// that may give it (Admit) and came before. Whose word holds is settled in order.go.
type Cert struct {
	Rank   uint32 // the how manyth it came: who signs for a node has a lower one
	Serial uint32 // of all that is signed of one node the highest holds
	Can    Rights
	Key    Public
	By     ID               // the node that signed it; zero: the owner
	Name   string           // a DNS label
	Behind []netip.Prefix   // the networks behind it that the others reach by it
	At     []netip.AddrPort // where it is reached from outside, where who signed it says so
	Only   []Grant          // what it may have though it may not Open
}

// Grant is one thing of one node's, by the address a stream is opened to it with (What).
type Grant struct {
	Of   ID
	What string
}

// Anywhere is a grant of all that an exit reaches on the internet.
const Anywhere = "*"

// What crosses between nodes, and is kept on disk, begins with what it is.
const (
	kindCert   byte = 1
	kindRecord byte = 2
	kindList   byte = 3
)

// A signature is made over what it is for, so that one kind's is no good for
// another, and over whose network it is in.
const (
	certLabel   = "tsubasa node certificate 1|"
	recordLabel = "tsubasa node record 1|"
)

const (
	maxBehind = 8
	maxPlaces = 8
	maxGrants = 16
	maxWhat   = 64
)

var errShort = errors.New("mesh: cut short")

// GoodName: one that can be asked for by name.
func GoodName(s string) bool {
	return len(s) > 0 && len(s) <= 63 && s[0] != '-' && s[len(s)-1] != '-' &&
		strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
}

func badName(s string) error {
	return fmt.Errorf("mesh: %q is no name for a machine: a to z, 0 to 9 and -, 63 at most", s)
}

// sign is the certificate as it is given out, by key, which is c.By's.
func (c Cert) sign(net Network, key ed25519.PrivateKey) ([]byte, error) {
	if !GoodName(c.Name) {
		return nil, badName(c.Name)
	}
	if len(c.Behind) > maxBehind || len(c.At) > maxPlaces || len(c.Only) > maxGrants {
		return nil, fmt.Errorf("mesh: more than %d networks behind a node, %d addresses outside, or %d things it may have", maxBehind, maxPlaces, maxGrants)
	}
	b := binary.BigEndian.AppendUint32([]byte{kindCert}, c.Rank)
	b = binary.BigEndian.AppendUint32(b, c.Serial)
	b = binary.BigEndian.AppendUint16(b, uint16(c.Can))
	b = append(append(b, c.Key.Sign[:]...), c.Key.Agree[:]...)
	b = append(b, c.By[:]...)
	b = append(append(b, byte(len(c.Name))), c.Name...)
	b = append(b, byte(len(c.Behind)))
	for _, p := range c.Behind {
		if !goodBehind(p) {
			return nil, fmt.Errorf("mesh: %v is no network to have behind a node", p)
		}
		b = append(appendAddr(b, p.Addr()), byte(p.Bits()))
	}
	b = append(b, byte(len(c.At)))
	for _, a := range c.At {
		b = binary.BigEndian.AppendUint16(appendAddr(b, a.Addr()), a.Port())
	}
	b = append(b, byte(len(c.Only)))
	for _, g := range c.Only {
		if len(g.What) > maxWhat {
			return nil, fmt.Errorf("mesh: %q is too long", g.What)
		}
		b = append(append(append(b, g.Of[:]...), byte(len(g.What))), g.What...)
	}
	return append(b, ed25519.Sign(key, net.over(certLabel, b))...), nil
}

// over is what is signed of b.
func (n Network) over(label string, b []byte) []byte {
	return append(append([]byte(label), n.Owner...), b...)
}

// readCert takes a certificate apart. Who signed it is still to be seen (Network.signed).
// What follows the parts it knows is a later version's to say, and signed too.
func readCert(raw []byte) (c Cert, err error) {
	if len(raw) < 1+ed25519.SignatureSize || raw[0] != kindCert {
		return c, errShort
	}
	r := reader{b: raw[1 : len(raw)-ed25519.SignatureSize]}
	c.Rank = r.u32()
	c.Serial = r.u32()
	c.Can = Rights(r.u16())
	copy(c.Key.Sign[:], r.take(len(c.Key.Sign)))
	copy(c.Key.Agree[:], r.take(len(c.Key.Agree)))
	copy(c.By[:], r.take(len(c.By)))
	c.Name = string(r.take(int(r.u8())))
	for range r.count(maxBehind) {
		a := r.addr()
		c.Behind = append(c.Behind, netip.PrefixFrom(a, int(r.u8())))
	}
	for range r.count(maxPlaces) {
		a := r.addr()
		c.At = append(c.At, netip.AddrPortFrom(a, r.u16()))
	}
	for range r.count(maxGrants) {
		var g Grant
		copy(g.Of[:], r.take(len(g.Of)))
		g.What = string(r.take(int(r.u8())))
		c.Only = append(c.Only, g)
	}
	if r.bad || !GoodName(c.Name) || slices.ContainsFunc(c.Behind, func(p netip.Prefix) bool { return !goodBehind(p) }) {
		return Cert{}, errShort
	}
	return c, nil
}

// signed says whether key signed raw, for what label says, in this network.
func (n Network) signed(label string, raw []byte, key ed25519.PublicKey) bool {
	body, sig := raw[:len(raw)-ed25519.SignatureSize], raw[len(raw)-ed25519.SignatureSize:]
	return len(key) == ed25519.PublicKeySize && ed25519.Verify(key, n.over(label, body), sig)
}

// appendAddr writes an address: its length, and its bytes.
func appendAddr(b []byte, a netip.Addr) []byte {
	s := a.Unmap().AsSlice()
	return append(append(b, byte(len(s))), s...)
}

// reader takes a message apart; past its end everything is zero and bad set.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if n > len(r.b) {
		r.bad, r.b = true, nil
		return make([]byte, n)
	}
	p := r.b[:n]
	r.b = r.b[n:]
	return p
}

func (r *reader) u8() byte    { return r.take(1)[0] }
func (r *reader) u16() uint16 { return binary.BigEndian.Uint16(r.take(2)) }
func (r *reader) u32() uint32 { return binary.BigEndian.Uint32(r.take(4)) }

// count reads how many of something follow, of most at most.
func (r *reader) count(most int) int {
	n := int(r.u8())
	if n > most {
		r.bad = true
		return 0
	}
	return n
}

func (r *reader) addr() netip.Addr {
	n := int(r.u8())
	if n != 4 && n != 16 {
		r.bad = true
		return netip.Addr{}
	}
	a, _ := netip.AddrFromSlice(r.take(n))
	return a
}
