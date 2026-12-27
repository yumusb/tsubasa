// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func room1100(ID) int { return 1100 }

type testNet struct {
	net   Network
	owner Owner
	keys  []Key
	certs [][]byte
}

func newTestNet(t *testing.T, nodes int) testNet {
	owner := testOwner(9)
	x := testNet{net: owner.Net(), owner: owner}
	for i := range nodes {
		x.keys = append(x.keys, testKey(byte(i), 77))
		x.certs = append(x.certs, testCert(t, owner, x.keys[i], i, 1, Relay|Exit))
	}
	return x
}

// mapOf is node i's map with every certificate in it.
func (x testNet) mapOf(t *testing.T, i int) *Map {
	m, err := New(x.net, x.keys[i], x.certs[i])
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range x.certs {
		if _, err := m.Add(c, simEpoch); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func (x testNet) record(i int, version uint32) []byte {
	return Record{Node: x.keys[i].Public().ID(), Version: version,
		At:    []Place{{Addr: netip.MustParseAddrPort("192.0.2.9:5300")}, {Addr: netip.MustParseAddrPort("[2001:db8::9]:5300"), Seen: true, Near: true}},
		Links: []Link{{To: x.keys[0].Public().ID(), RTT: 33 * time.Millisecond, Loss: 0.1, Rate: 12.5e6, Via: true}},
		Wants: []ID{x.keys[0].Public().ID()},
		Runs:  "tsubasa-tun 999.99",
	}.sign(x.net, x.keys[i])
}

// A certificate or a record with any bit another, one signed by the wrong key,
// one of the other kind's signature, one from before: none of them changes a map.
func TestNothingForgedIsTaken(t *testing.T) {
	x := newTestNet(t, 3)
	m := x.mapOf(t, 0)
	refused := func(what string, raw []byte) {
		t.Helper()
		before := m.Digest()
		if changed, _ := m.Add(raw, simEpoch); changed || m.Digest() != before {
			t.Fatalf("%s was taken", what)
		}
	}
	taken := func(what string, raw []byte) {
		t.Helper()
		if changed, err := m.Add(raw, simEpoch); !changed || err != nil {
			t.Fatalf("%s was not taken: %v", what, err)
		}
	}
	flips := func(what string, raw []byte) {
		t.Helper()
		for i := range 8 * len(raw) {
			b := bytes.Clone(raw)
			b[i/8] ^= 1 << (i % 8)
			refused(what+" with a bit another", b)
		}
		for n := range raw {
			refused(what+" cut short", raw[:n])
		}
	}

	rec := x.record(1, 7)
	flips("a record", rec)
	taken("a record", rec)
	refused("a record a second time", rec)
	refused("an earlier record", x.record(1, 6))
	taken("a later record", x.record(1, 8))

	cert := testCert(t, x.owner, x.keys[1], 1, 5, Exit)
	flips("a certificate", cert)
	taken("a later certificate", cert)
	refused("the certificate before it", x.certs[1])

	stranger := testKey(200)
	refused("a certificate the node signed itself", testCert(t, Owner{x.keys[2].sign}, stranger, 9, 1, Relay))
	refused("another network's certificate", testCert(t, testOwner(8), stranger, 9, 1, Relay))
	refused("a stranger's record", Record{Node: stranger.Public().ID(), Version: 1}.sign(x.net, stranger))
	refused("a record another node signed", Record{Node: x.keys[2].Public().ID(), Version: 1}.sign(x.net, x.keys[1]))

	// The owner signs what a node says: the owner's key is no node's.
	r := Record{Node: x.keys[2].Public().ID(), Version: 1}.sign(x.net, x.keys[2])
	body := r[:len(r)-ed25519.SignatureSize]
	refused("a record signed as a certificate is",
		append(bytes.Clone(body), ed25519.Sign(x.keys[2].sign, x.net.over(certLabel, body))...))

	// One put out is out: nothing of it is held or taken but the certificate
	// that says so.
	taken("a certificate that puts a node out", testCert(t, x.owner, x.keys[1], 1, 6, Revoked))
	refused("a record of a node put out", x.record(1, 99))
	refused("the certificate from before it was put out", cert)
	for _, n := range m.Nodes() {
		if n.ID == x.keys[1].Public().ID() && (n.Said.Version != 0 || n.Cert.Can&Revoked == 0) {
			t.Fatal("a node put out has still a word in the map")
		}
	}
}

func TestARecordSaysWhatWasSaid(t *testing.T) {
	x := newTestNet(t, 2)
	r, err := readRecord(x.record(1, 7))
	if err != nil {
		t.Fatal(err)
	}
	l := r.Links[0]
	if r.Version != 7 || len(r.At) != 2 || !r.At[1].Seen || !r.At[1].Near || r.At[0].Seen || r.At[0].Near || r.At[0].Addr.String() != "192.0.2.9:5300" || len(r.Wants) != 1 ||
		r.Runs != "tsubasa-tun 999.99" || !l.Via || l.RTT != 33*time.Millisecond || math.Abs(l.Loss-0.1) > 0.002 || math.Abs(l.Rate/12.5e6-1) > 0.05 {
		t.Fatalf("%+v", r)
	}
	// What a later version puts behind it is passed over, and is signed.
	raw := x.record(1, 8)
	body := append(bytes.Clone(raw[:len(raw)-ed25519.SignatureSize]), "more"...)
	raw = append(body, ed25519.Sign(x.keys[1].sign, x.net.over(recordLabel, body))...)
	if changed, err := x.mapOf(t, 0).Add(raw, simEpoch); !changed || err != nil {
		t.Fatalf("a record with more behind it: %v", err)
	}
	// The most a record holds goes in one datagram of a path of 1280 bytes.
	full := Record{Wants: make([]ID, 99), Links: make([]Link, 99), Runs: strings.Repeat("x", 99)}
	for range 99 {
		full.At = append(full.At, Place{Addr: netip.MustParseAddrPort("[2001:db8::9]:5300")})
	}
	if n := len(full.sign(x.net, x.keys[1])); n > 1100 {
		t.Fatalf("a record of %d bytes", n)
	}
}

// Both ends of a pair come to one key, and no other pair, or network, to it.
func TestAPairHasOneKey(t *testing.T) {
	x := newTestNet(t, 3)
	key := func(net Network, a, b int) string {
		k, err := x.keys[a].Shared(net, x.keys[b].Public())
		if err != nil || len(k) != 32 {
			t.Fatal(err)
		}
		return string(k)
	}
	if key(x.net, 0, 1) != key(x.net, 1, 0) {
		t.Fatal("the two ends of a pair have different keys")
	}
	if key(x.net, 0, 1) == key(x.net, 0, 2) || key(x.net, 0, 1) == key(testOwner(1).Net(), 0, 1) {
		t.Fatal("two pairs have one key")
	}
	k, err := KeyOf(x.keys[0].Seed())
	if err != nil || k.Public() != x.keys[0].Public() {
		t.Fatal("a key is another when it is read back")
	}
	if _, err := New(x.net, x.keys[0], x.certs[1]); err == nil {
		t.Fatal("a node took another's certificate for its own")
	}
}

// Two that hold more than one message's list agree, and what the lists bring is
// what was missing and no more.
func TestListsOfMany(t *testing.T) {
	const nodes = 130
	x := newTestNet(t, nodes)
	a, b := x.mapOf(t, 0), x.mapOf(t, 1)
	ida, idb := x.keys[0].Public().ID(), x.keys[1].Public().ID()
	for i := 2; i < nodes; i++ {
		m := a
		if i%3 == 0 {
			m = b
		}
		if _, err := m.Add(x.record(i, uint32(i)), simEpoch); err != nil {
			t.Fatal(err)
		}
	}
	now, records := simEpoch, 0
	a.Up(idb, now)
	b.Up(ida, now)
	a.Have(idb, b.Digest(), now)
	b.Have(ida, a.Digest(), now)
	for range 20 {
		for _, p := range []struct {
			m, other *Map
			id       ID
		}{{a, b, ida}, {b, a, idb}} {
			for _, o := range p.m.Due(now, room1100) {
				if len(o.Msgs) > 1100 {
					t.Fatalf("a message of %d bytes", len(o.Msgs))
				}
				for q := o.Msgs; len(q) > 0; q = q[2+int(binary.BigEndian.Uint16(q)):] {
					if q[2] == kindRecord {
						records++
					}
				}
				if _, err := p.other.Hear(p.id, o.Msgs, now); err != nil {
					t.Fatal(err)
				}
			}
			p.other.Have(p.id, p.m.Digest(), now)
		}
		now = now.Add(20 * time.Millisecond)
	}
	if a.Digest() != b.Digest() || len(a.All()) != 2*nodes {
		t.Fatalf("%d and %d messages held", len(a.All()), len(b.All()))
	}
	if records > nodes+4 {
		t.Fatalf("%d records sent for %d", records, nodes)
	}
	now = now.Add(time.Hour)
	if out := append(a.Due(now, room1100), b.Due(now, room1100)...); out != nil {
		t.Fatalf("%d more messages between two that hold the same", len(out))
	}
}

func FuzzHear(f *testing.F) {
	owner, k := testOwner(9), testKey(1)
	m, err := New(owner.Net(), k, testCert(f, owner, k, 1, 1, Relay))
	if err != nil {
		f.Fatal(err)
	}
	from := ID{1}
	m.Up(from, simEpoch)
	f.Add([]byte{0, 1, kindList})
	f.Add(append([]byte{0, 33, kindList}, make([]byte, 32)...))
	f.Add([]byte{0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		before := m.Digest()
		if changed, _ := m.Hear(from, b, simEpoch); changed || m.Digest() != before {
			t.Fatal("something nobody signed was taken")
		}
		m.Due(simEpoch, room1100)
	})
}
