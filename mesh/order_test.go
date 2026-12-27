// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

var simEpoch = time.Unix(1_800_000_000, 0)

func testKey(b ...byte) Key {
	seed := sha256.Sum256(b)
	k, err := KeyOf(seed[:])
	if err != nil {
		panic(err)
	}
	return k
}

// Whatever was signed, by whom ever, and in whatever order it comes: all come to hold the same.
func TestTheOrderOfComingIsNoMatter(t *testing.T) {
	seeds := 4000
	if testing.Short() {
		seeds = 400
	}
	const nodes = 7
	var keys []Key
	for i := range nodes {
		keys = append(keys, testKey(byte(i), 5))
	}
	in, out, invited := 0, 0, 0
	for seed := range seeds {
		sum := sha256.Sum256(fmt.Append(nil, "owner ", seed))
		owner := Owner{ed25519.NewKeyFromSeed(sum[:])}
		r := rand.New(rand.NewPCG(uint64(seed), 1))
		var signed [][]byte
		for range 4 + r.IntN(30) {
			by, of := r.IntN(nodes+1)-1, r.IntN(nodes)
			c := Cert{Rank: uint32(1 + r.IntN(6)), Serial: uint32(1 + r.IntN(4)), Can: Rights(r.IntN(64)), Key: keys[of].Public(), Name: []string{"a", "b"}[r.IntN(2)]}
			if r.IntN(2) == 0 {
				c.Can |= Admit
			}
			switch r.IntN(8) {
			case 0:
				c.Can |= Revoked
			case 1:
				c.Can |= Invited
			}
			key := owner.key
			if by >= 0 {
				key, c.By = keys[by].sign, keys[by].Public().ID()
			}
			raw, err := c.sign(owner.Net(), key)
			if err != nil {
				t.Fatal(err)
			}
			signed = append(signed, raw)
		}
		var first *Map
		for try := range 6 {
			m := newMap(owner.Net(), testKey(99))
			r.Shuffle(len(signed), func(i, j int) { signed[i], signed[j] = signed[j], signed[i] })
			if err := m.load(signed, simEpoch); err != nil {
				t.Fatal(err)
			}
			for _, raw := range signed {
				if is, _ := m.Add(raw, simEpoch); is {
					t.Fatalf("seed %d, order %d: what was signed pushes itself out for ever", seed, try)
				}
			}
			if first == nil {
				first = m
				for _, n := range m.nodes {
					switch {
					case !n.in:
					case n.cert.Can&Revoked != 0:
						out++
					case m.nodes[n.cert.By] != nil && m.nodes[n.cert.By].cert.Can&Invited != 0:
						invited++
					default:
						in++
					}
				}
				continue
			}
			if m.Digest() != first.Digest() || !slices.EqualFunc(m.All(), first.All(), bytes.Equal) || fmt.Sprint(m.view()) != fmt.Sprint(first.view()) {
				t.Fatalf("seed %d, order %d: %d and %d held\n%v\n%v", seed, try, len(first.All()), len(m.All()), first.view(), m.view())
			}
		}
	}
	t.Logf("%d in, %d out, %d in by an invitation", in, out, invited)
	if min(in, out, invited) < seeds/50 {
		t.Fatal("the networks made were not of every kind")
	}
}

// view is what a map makes of its nodes.
func (m *Map) view() (s []string) {
	for _, n := range m.sorted() {
		if n.in {
			s = append(s, fmt.Sprintf("%v %s rank %d can %b", n.id, n.cert.Name, n.cert.Rank, n.cert.Can))
		}
	}
	return s
}

// home is a network as people have it: a laptop its owner's key signed, a phone and a server
// the laptop did, and what the phone brought in. Each has its own map; tell has them all hear
// what any holds.
type home struct {
	t     *testing.T
	owner Owner
	now   time.Time
	m     map[string]*Map
}

func newHome(t *testing.T) *home {
	h := &home{t: t, owner: testOwner(3), now: simEpoch, m: map[string]*Map{}}
	k := testKey(1)
	raw, err := h.owner.Sign(Cert{Rank: 1, Serial: 1, Can: Own, Key: k.Public(), Name: "laptop", At: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:5300")}})
	if err != nil {
		t.Fatal(err)
	}
	if h.m["laptop"], err = New(h.owner.Net(), k, raw); err != nil {
		t.Fatal(err)
	}
	h.join("phone", Own, "laptop", nil)
	h.join("server", Serves, "laptop", nil)
	h.join("nas", Serves, "phone", nil)
	return h
}

// join brings a machine in by the line of an invitation that by makes.
func (h *home) join(name string, can Rights, by string, as *Owner) *Map {
	h.t.Helper()
	h.now = h.now.Add(time.Minute)
	l, err := h.m[by].Invite(can, nil, nil, as, h.now)
	if err != nil {
		h.t.Fatal(err)
	}
	h.tell()
	return h.comes(l, name, by)
}

// comes has a machine come in by a line, and call another.
func (h *home) comes(l, name, calls string) *Map {
	h.t.Helper()
	m, err := h.arrive(l, name)
	h.must(err)
	h.m[name] = m
	h.tell()
	m.Up(h.id(calls), h.now)
	m.Have(h.id(calls), m.Digest(), h.now) // and is itself
	h.tell()
	return m
}

func (h *home) arrive(l, name string) (*Map, error) {
	m, err := invited(l, testKey([]byte(name)...))
	if err == nil {
		err = m.arrive(name, h.now)
	}
	return m, err
}

func (h *home) id(name string) ID { return h.m[name].self }

// tell goes on until nobody has anything new to say, which must come.
func (h *home) tell() {
	h.t.Helper()
	sums := func() (all string) {
		for _, name := range slices.Sorted(maps.Keys(h.m)) {
			d := h.m[name].Digest()
			all += string(d[:])
		}
		return all
	}
	for i, was := 0, ""; i < 4 || was != sums(); i++ {
		if was = sums(); i == 30 {
			h.t.Fatal("they never have done with it")
		}
		h.now = h.now.Add(time.Second)
		for _, m := range h.m {
			m.Due(h.now, room1100)
		}
		for _, from := range h.m {
			for _, to := range h.m {
				if err := to.load(from.All(), h.now); err != nil {
					h.t.Fatal(err)
				}
			}
		}
	}
}

// in is what the laptop has of who is in, by name.
func (h *home) in(of string) string {
	var s []string
	for _, n := range h.m[of].Nodes() {
		if n.Cert.Can&(Revoked|Invited) == 0 {
			s = append(s, n.Cert.Name)
		}
	}
	return strings.Join(s, " ")
}

func (h *home) want(of, in string) {
	h.t.Helper()
	if got := h.in(of); got != in {
		h.t.Fatalf("to %s in the network are %q, and not %q", of, got, in)
	}
}

func (h *home) must(err error) {
	h.t.Helper()
	if err != nil {
		h.t.Fatal(err)
	}
}

// Each says of those that came after it alone; the later word holds; and what one that is put
// out has signed goes with it, but for what is signed for anew.
func TestWhoMaySayWhat(t *testing.T) {
	h := newHome(t)
	for _, n := range []string{"laptop", "phone", "server", "nas"} {
		h.want(n, "laptop nas phone server")
	}
	refused := func(by, of string) {
		t.Helper()
		if err := h.m[by].PutOut(h.id(of), nil, nil, h.now); err == nil {
			t.Fatalf("%s put %s out", by, of)
		}
	}
	refused("phone", "laptop") // which came before it
	refused("server", "nas")   // it may not say
	refused("laptop", "laptop")

	// The laptop has a thing of the phone's another way, the phone puts the laptop's server out, and
	// the laptop has it back.
	c := h.m["laptop"].Node(h.id("nas")).Cert
	c.Name, c.Can = "store", Serves|Open
	h.must(h.m["laptop"].Change(c, nil, h.now))
	h.tell()
	h.want("nas", "laptop phone server store")
	h.must(h.m["phone"].PutOut(h.id("server"), nil, nil, h.now))
	h.tell()
	h.want("nas", "laptop phone store")
	if h.m["nas"].Shared(h.id("server")) != nil || h.m["server"].May(h.id("laptop"), ItsOwn, ":22") {
		t.Fatal("a machine that was put out is dealt with as before")
	}

	// The phone is stolen. What it brought in goes with it if nobody else has signed for that, and
	// what it said of the server is as if it had not been.
	h.join("cam", Serves, "phone", nil)
	h.join("tv", Serves, "phone", nil)
	with := []string{}
	for _, n := range h.m["laptop"].With(h.id("phone")) {
		with = append(with, n.Cert.Name)
	}
	if fmt.Sprint(with) != "[cam tv]" {
		t.Fatalf("with the phone go %v", with)
	}
	h.must(h.m["laptop"].PutOut(h.id("phone"), []ID{h.id("tv")}, nil, h.now))
	h.tell()
	for _, n := range []string{"laptop", "server", "nas", "tv"} {
		h.want(n, "laptop server store tv")
	}
	if n := h.m["phone"].Node(h.id("phone")); n.Cert.Can != Revoked {
		t.Fatalf("the phone does not know that it is out: %v", n.Cert.Can)
	}

	// Nobody can put the first one out but the owner, and with it goes what it alone signed.
	refused("tv", "laptop")
	h.must(h.m["tv"].PutOut(h.id("laptop"), []ID{h.id("server"), h.id("tv")}, &h.owner, h.now))
	h.tell()
	h.want("server", "server tv")
	other := testOwner(4)
	if h.m["tv"].PutOut(h.id("server"), nil, &other, h.now) == nil {
		t.Fatal("another network's key was taken")
	}
}

// A machine says of itself what it is called and where it is reached, and no more; until one that
// may says something later.
func TestWhatAMachineSaysOfItself(t *testing.T) {
	h := newHome(t)
	of := func(m, n string) Cert { return h.m[m].Node(h.id(n)).Cert }
	c := of("server", "server")
	c.Name, c.At = "rome", []netip.AddrPort{netip.MustParseAddrPort("192.0.2.77:5300")}
	h.must(h.m["server"].Change(c, nil, h.now))
	h.tell()
	h.want("nas", "laptop nas phone rome")
	if got := of("nas", "server"); len(got.At) != 1 || got.At[0] != c.At[0] || got.Can != Serves || got.Rank != of("laptop", "server").Rank {
		t.Fatalf("it is %+v", got)
	}
	for _, but := range []func(*Cert){func(c *Cert) { c.Can = Own }, func(c *Cert) { c.Behind = []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24")} }, func(c *Cert) { c.Only = []Grant{{h.id("laptop"), ":22"}} }} {
		c := of("server", "server")
		if but(&c); h.m["server"].Change(c, nil, h.now) == nil {
			t.Fatal("a machine gave itself something")
		}
	}
	// By hand: what else it says there is passed over.
	raw, err := Cert{Rank: 1, Serial: uint32(h.now.Unix()) + 9, Can: Own, Key: of("server", "server").Key, By: h.id("server"), Name: "nas",
		Behind: []netip.Prefix{netip.MustParsePrefix("192.168.7.0/24")}}.sign(h.owner.Net(), testKey([]byte("server")...).sign)
	h.must(err)
	h.must(h.m["server"].load([][]byte{raw}, h.now))
	h.tell()
	if got := of("laptop", "server"); got.Can != Serves || got.Behind != nil || got.Name == "nas" && h.id("nas") != h.id("server") && of("laptop", "nas").Name == "nas" {
		t.Fatalf("it made itself %+v", got)
	}
	c = of("laptop", "server")
	c.Name = "milan"
	h.must(h.m["laptop"].Change(c, nil, h.now))
	h.tell()
	if got := of("server", "server").Name; got != "milan" {
		t.Fatalf("by a later word it is milan, and it says %s", got)
	}
	h.must(h.m["laptop"].PutOut(h.id("server"), nil, nil, h.now))
	h.tell()
	if h.m["server"].Change(c, nil, h.now) == nil {
		t.Fatal("one that was put out says what it is called")
	}
}

// Nobody gives what it has not, comes before who signed for it, or takes a name that is taken.
func TestWhatCannotBeGiven(t *testing.T) {
	h := newHome(t)
	c := h.m["laptop"].Node(h.id("phone")).Cert
	c.Can = Admit
	h.must(h.m["laptop"].Change(c, nil, h.now))
	h.join("tablet", Own|Serves, "phone", nil)
	if can := h.m["laptop"].Node(h.id("tablet")).Cert.Can; can != Admit|Relay|Exit {
		t.Fatalf("one that may only admit has made one that can %v", can)
	}
	// One made by hand, that says it came before the one who signed it.
	k := testKey(77)
	for _, x := range []struct {
		rank uint32
		in   bool
	}{{1, false}, {h.m["phone"].Node(h.id("phone")).Cert.Rank, false}, {99, true}} {
		raw, err := Cert{Rank: x.rank, Serial: 9, Can: Serves, Key: k.Public(), By: h.id("phone"), Name: "laptop"}.sign(h.owner.Net(), testKey([]byte("phone")...).sign)
		h.must(err)
		if in, err := h.m["server"].Add(raw, h.now); in != x.in || err != nil {
			t.Fatalf("one that came as %d: taken: %v, %v", x.rank, in, err)
		}
	}
	if n := h.m["server"].Node(k.Public().ID()); n.Cert.Name != "laptop-2" {
		t.Fatalf("a second laptop is called %q", n.Cert.Name)
	}
	h.must(h.m["laptop"].Change(Cert{Key: testKey(78).Public(), Name: strings.Repeat("x", 63), Can: Serves}, nil, h.now))
	h.must(h.m["laptop"].Change(Cert{Key: testKey(79).Public(), Name: strings.Repeat("x", 63), Can: Serves}, nil, h.now))
	if !strings.Contains(h.in("laptop"), strings.Repeat("x", 61)+"-2") {
		t.Fatal("of two with one long name the second has no name")
	}
}

// An invitation brings in one machine, the first, on the day it was made; and is good no longer
// once that machine is there as itself.
func TestAnInvitationIsForOne(t *testing.T) {
	h := newHome(t)
	l, err := h.m["laptop"].Invite(Own, nil, nil, nil, h.now)
	h.must(err)
	if len(l) > 240 {
		t.Fatalf("a line of %d characters", len(l))
	}
	h.tell()
	key := func(m *Map, of string) string { return string(m.Shared(h.id(of))) }
	a, err := h.arrive(l, "first")
	h.must(err)
	if a.Node(a.self).Cert.Can != 0 || a.May(h.id("laptop"), ItsOwn, ":22") {
		t.Fatal("a machine nobody has heard of has something, or gives it")
	}
	// It calls as the invitation: the laptop knows no other key of it.
	i := a.door.key.Public().ID()
	if key(a, "laptop") == "" || key(a, "laptop") != string(h.m["laptop"].Shared(i)) {
		t.Fatal("the two do not have one key")
	}
	// Two paste the same line, and are heard of in the other order.
	h.now = h.now.Add(5 * time.Second)
	b, err := h.arrive(l, "second")
	h.must(err)
	h.m["first"], h.m["second"] = a, b
	for _, m := range []*Map{b, a} {
		for _, name := range []string{"server", "nas"} {
			h.must(h.m[name].load(m.All(), h.now))
		}
	}
	h.want("server", "first laptop nas phone server")
	h.tell()
	h.want("laptop", "first laptop nas phone server")
	if n := h.m["server"].Node(h.id("first")); n.Cert.By != h.id("laptop") || n.Cert.Can != Own {
		t.Fatalf("the laptop did not sign for it: %+v", n.Cert)
	}
	if !a.In() {
		t.Fatal("the laptop has signed for it, and it does not know that it is in")
	}
	// It may be what it hears after that word that makes the two alike.
	late, err := h.arrive(l, "first")
	h.must(err)
	late.Up(h.id("laptop"), h.now)
	late.Have(h.id("laptop"), h.m["laptop"].Digest(), h.now)
	if late.In() {
		t.Fatal("a machine that has heard nothing is in")
	}
	if h.must(late.load(h.m["laptop"].All(), h.now)); !late.In() {
		t.Fatal("it holds what the laptop does, and waits")
	}
	if key(a, "laptop") != string(h.m["laptop"].Shared(a.self)) {
		t.Fatal("as itself it has another key than the laptop has for it")
	}
	h.tell()
	if h.m["server"].Shared(i) != nil {
		t.Fatal("the invitation is good still")
	}
	c, err := h.arrive(l, "third")
	h.must(err)
	h.must(h.m["server"].load(c.All(), h.now))
	h.want("server", "first laptop nas phone server")

	// One nobody used ends by itself; and before that nobody hears it any more.
	l, err = h.m["phone"].Invite(Serves, nil, nil, nil, h.now)
	h.must(err)
	h.tell()
	d, err := h.arrive(l, "late")
	h.must(err)
	i = d.door.key.Public().ID()
	msgs := sent(d)
	server := h.m["server"]
	server.Up(i, h.now)
	server.Have(i, Digest{1}, h.now)
	if got := h.hears("server", i, h.now.Add(time.Second)); got != "first invitation laptop nas phone server" {
		t.Fatalf("one that calls by an invitation is told of %q", got)
	}
	server.Have(i, Digest{2}, h.now)
	if _, err := server.Hear(i, msgs, h.now.Add(25*time.Hour)); err == nil {
		t.Fatal("an invitation of yesterday was good")
	}
	if got := h.hears("server", i, h.now.Add(25*time.Hour)); got != "invitation laptop phone" { // that it was one, and by whom
		t.Fatalf("one that calls by an invitation of yesterday is told of %q", got)
	}
	server.Down(i, h.now)
	h.now = h.now.Add(25 * time.Hour)
	h.tell()
	if h.m["server"].Shared(i) != nil {
		t.Fatal("an invitation of yesterday stands")
	}
	for _, bad := range []string{"", "tsubasa-join:", l[:len(l)-5], "tsubasa-join:AAAA", strings.Replace(l, "join", "net", 1)} {
		if _, err := h.arrive(bad, "x"); err == nil {
			t.Fatalf("%q was taken for an invitation", bad)
		}
	}
}

// hears is the machines that a neighbour is told of at a time, by name.
func (h *home) hears(from string, to ID, at time.Time) string {
	h.t.Helper()
	m, names := h.m[from], map[string]bool{}
	for _, o := range m.Due(at, room1100) {
		for b := o.Msgs; o.To == to && len(b) > 2; {
			msg := b[2 : 2+int(b[0])<<8+int(b[1])]
			b = b[2+len(msg):]
			if msg[0] != kindList {
				e, _ := about(msg)
				names[m.Name(e.of)] = true
				continue
			}
			for b := msg[1+2*16:]; len(b) > 0; b = b[lineLen:] {
				names[m.Name(ID(b[:8]))] = true
			}
		}
	}
	return strings.Join(slices.Sorted(maps.Keys(names)), " ")
}

// sent is all that a map holds as it crosses.
func sent(m *Map) (msgs []byte) {
	for _, raw := range m.All() {
		msgs = append(append(msgs, byte(len(raw)>>8), byte(len(raw))), raw...)
	}
	return msgs
}

// With the owner's key a server that may sign for nobody brings a new laptop in, which then may.
func TestTheOwnersKeyPutsItRight(t *testing.T) {
	h := newHome(t)
	h.must(h.m["server"].PutOut(h.id("laptop"), []ID{h.id("server")}, &h.owner, h.now))
	h.tell()
	h.want("server", "server")
	delete(h.m, "laptop")
	delete(h.m, "phone")
	delete(h.m, "nas")
	if _, err := h.m["server"].Invite(Own, nil, nil, nil, h.now); err == nil {
		t.Fatal("a server that may not invite did")
	}
	h.m["server"].Reached([]Place{{Addr: netip.MustParseAddrPort("192.0.2.3:5300")}}, h.now)
	h.tell()
	if _, err := h.m["server"].Invite(Own, nil, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.9:1")}, &h.owner, h.now); err == nil {
		t.Fatal("the network's key is to call a machine")
	}
	l, err := h.m["server"].Invite(Own, nil, nil, &h.owner, h.now)
	h.must(err)
	h.tell()
	thief, err := h.arrive(l, "thief") // who has seen the line, and signs before the one it is for
	h.must(err)
	i := thief.door.key.Public().ID()
	h.now = h.now.Add(time.Minute)
	h.comes(l, "new", "server")
	h.want("server", "new server")
	server := h.m["server"]
	if server.Up(i, h.now); len(server.Invitations(h.now)) != 0 {
		t.Fatal("the invitation is open, and its machine is here")
	}
	if _, err := server.Hear(i, sent(thief), h.now); err == nil {
		t.Fatal("another was heard by the same invitation")
	}
	server.Have(i, Digest{1}, h.now)
	if got := h.hears("server", i, h.now.Add(time.Second)); got != "invitation" {
		t.Fatalf("it is told of %q", got)
	}
	if at := server.Next(h.now); !at.IsZero() && !at.After(h.now) {
		t.Fatal("there is always something to be said to it")
	}
	server.Down(i, h.now)
	h.want("server", "new server")
	h.join("phone2", Own, "new", nil)
	h.want("server", "new phone2 server")
}
