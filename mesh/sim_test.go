// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"bytes"
	"container/heap"
	"crypto/ed25519"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// A network of nodes in made-up time: datagrams with a delay and a loss, the
// digest declared as the session layer declares (said again until it is named),
// nodes that start anew with or without what they had on disk, ways that break
// and come back.

type simEvent struct {
	at  time.Duration
	seq int
	do  func()
}

type simQueue []simEvent

func (q simQueue) Len() int { return len(q) }
func (q simQueue) Less(i, j int) bool {
	return q[i].at < q[j].at || q[i].at == q[j].at && q[i].seq < q[j].seq
}
func (q simQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *simQueue) Push(x any)   { *q = append(*q, x.(simEvent)) }
func (q *simQueue) Pop() any {
	old := *q
	e := old[len(old)-1]
	*q = old[:len(old)-1]
	return e
}

type simNode struct {
	i    int
	key  Key
	cert []byte
	m    *Map
	disk [][]byte
	to   map[int]*simSession
	wake time.Duration // the earliest wake-up asked for
	err  error
}

// simSession is one end of a session: how far the declaration of the digest is.
type simSession struct {
	life  int
	said  Digest
	ver   int
	seen  bool
	again time.Duration
	tries int
	took  int // the peer's version last taken
	name  bool
}

type sim struct {
	t     *testing.T
	rng   *rand.Rand
	now   time.Duration
	seq   int
	q     simQueue
	net   Network
	owner Owner
	n     []*simNode
	way   map[[2]int]time.Duration // one way
	loss  float64
	cut   map[[2]int]bool
	life  int
	sent  int // the monitor's count: datagrams, and bytes of messages
	bytes int
}

func (s *sim) at(d time.Duration) time.Time { return simEpoch.Add(d) }

func (s *sim) after(d time.Duration, do func()) {
	s.seq++
	heap.Push(&s.q, simEvent{s.now + d, s.seq, do})
}

func (s *sim) run(until time.Duration) {
	for len(s.q) > 0 && s.q[0].at <= until {
		e := heap.Pop(&s.q).(simEvent)
		s.now = e.at
		e.do()
	}
	s.now = until
}

func pair(a, b int) [2]int { return [2]int{min(a, b), max(a, b)} }

func newSim(t *testing.T, seed uint64, nodes int, loss float64) *sim {
	s := &sim{t: t, rng: rand.New(rand.NewPCG(seed, 7)), way: map[[2]int]time.Duration{}, cut: map[[2]int]bool{}, loss: loss}
	s.owner = testOwner(byte(seed))
	s.net = s.owner.Net()
	for i := range nodes {
		k := testKey(byte(i+1), byte(seed), byte(seed>>8))
		n := &simNode{i: i, key: k, cert: testCert(t, s.owner, k, i, 1, Relay), to: map[int]*simSession{}}
		s.n = append(s.n, n)
	}
	for a := range nodes {
		for b := range a {
			s.way[pair(a, b)] = time.Duration(3+s.rng.IntN(120)) * time.Millisecond
		}
	}
	for _, n := range s.n {
		s.boot(n)
	}
	return s
}

func testOwner(b byte) Owner { return Owner{ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32))} }

func testCert(t testing.TB, owner Owner, k Key, i int, serial uint32, can Rights) []byte {
	t.Helper()
	raw, err := owner.Sign(Cert{Rank: uint32(i + 1), Serial: serial, Can: can, Key: k.Public(), Name: fmt.Sprintf("n%d", i),
		At: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), 5300)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// boot starts a node with what its disk has.
func (s *sim) boot(n *simNode) {
	m, err := New(s.net, n.key, n.cert)
	if err != nil {
		s.t.Fatal(err)
	}
	n.m, n.to, n.wake = m, map[int]*simSession{}, 0
	for _, x := range s.n {
		if _, err := m.Add(x.cert, s.at(s.now)); err != nil {
			s.t.Fatal(err)
		}
	}
	for _, raw := range n.disk {
		if _, err := m.Add(raw, s.at(s.now)); err != nil {
			s.t.Fatal(err)
		}
	}
	m.Reached([]Place{{Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(n.i + 1)}), 5300)}}, s.at(s.now))
	s.step(n)
}

// connect makes a session between two nodes, in the place of the one there was.
func (s *sim) connect(a, b int) {
	if s.cut[pair(a, b)] {
		return
	}
	s.life++
	for _, x := range [][2]int{{a, b}, {b, a}} {
		n := s.n[x[0]]
		id := s.n[x[1]].key.Public().ID()
		n.m.Down(id, s.at(s.now))
		n.m.Up(id, s.at(s.now))
		n.m.Measured(Link{To: id, RTT: 2 * s.way[pair(a, b)]}, s.at(s.now))
		n.to[x[1]] = &simSession{life: s.life}
		s.step(n)
	}
}

func (s *sim) drop(a, b int) {
	for _, x := range [][2]int{{a, b}, {b, a}} {
		n := s.n[x[0]]
		delete(n.to, x[1])
		n.m.Down(s.n[x[1]].key.Public().ID(), s.at(s.now))
		s.step(n)
	}
}

type simPacket struct {
	msgs []byte
	have *Digest
	ver  int
	name int // the version named, 0: none
}

// step sends what a node has to send now, and sees to it that it is asked again
// when it has more.
func (s *sim) step(n *simNode) {
	now := s.at(s.now)
	out := n.m.Due(now, room1100)
	for _, j := range slices.Sorted(maps.Keys(n.to)) { // that a seed is one run
		x, d := n.to[j], n.m.DigestFor(s.n[j].key.Public().ID())
		if x.ver == 0 || x.said != d {
			x.said, x.seen, x.tries, x.again = d, false, 0, s.now
			x.ver++
		}
		id := s.n[j].key.Public().ID()
		first := true
		send := func(msgs []byte) {
			p := simPacket{msgs: msgs}
			if first {
				if !x.seen && s.now >= x.again {
					h := x.said
					p.have, p.ver = &h, x.ver
					x.again = s.now + max(4*s.way[pair(n.i, j)], 20*time.Millisecond)<<min(x.tries, 6)
					x.tries++
				}
				if x.name {
					p.name, x.name = x.took, false
				}
				first = false
			}
			s.send(n.i, j, x.life, p)
		}
		for _, o := range out {
			if o.To == id {
				send(o.Msgs)
			}
		}
		if first && (x.name || !x.seen && s.now >= x.again) {
			send(nil)
		}
	}
	next := time.Duration(-1)
	if at := n.m.Next(now); !at.IsZero() {
		next = max(at.Sub(simEpoch), s.now)
	}
	for _, x := range n.to {
		if !x.seen && (next < 0 || x.again < next) {
			next = max(x.again, s.now)
		}
	}
	if next >= 0 && (n.wake <= s.now || next < n.wake) {
		n.wake = next
		m := n.m
		s.after(next-s.now, func() {
			if n.m == m && n.wake == s.now {
				s.step(n)
			} else if n.m == m && n.wake < s.now {
				n.wake = 0
			}
		})
	}
}

func (s *sim) send(from, to, life int, p simPacket) {
	s.sent++
	s.bytes += len(p.msgs)
	if s.cut[pair(from, to)] || s.rng.Float64() < s.loss {
		return
	}
	way := s.way[pair(from, to)]
	way += time.Duration(s.rng.Int64N(int64(way)/10 + 1))
	s.after(way, func() {
		n := s.n[to]
		x := n.to[from]
		if x == nil || x.life != life {
			return
		}
		id := s.n[from].key.Public().ID()
		if p.msgs != nil {
			if _, err := n.m.Hear(id, p.msgs, s.at(s.now)); err != nil {
				s.t.Fatal(err)
			}
		}
		if p.name != 0 && p.name == x.ver {
			x.seen = true
		}
		if p.have != nil {
			if p.ver > x.took {
				x.took = p.ver
				n.m.Have(id, *p.have, s.at(s.now))
			}
			x.name = true
		}
		s.step(n)
	})
}

// same is the scoreboard: whether all nodes hold the same, and of each what is so now.
func (s *sim) same() bool {
	for _, n := range s.n {
		if n.m.Digest() != s.n[0].m.Digest() || !n.m.spoke || !slices.EqualFunc(n.m.All(), s.n[0].m.All(), bytes.Equal) {
			return false
		}
		who, how := n.m.own().same(n.m.nodes[n.m.self].rec)
		if len(n.m.near) != len(n.to) || !who || !how && n.m.sayAt.IsZero() {
			return false
		}
	}
	return true
}

// settle runs until all hold the same, and says how long that took.
func (s *sim) settle(most time.Duration) time.Duration {
	from := s.now
	for s.now < from+most {
		if s.same() {
			return s.now - from
		}
		s.run(s.now + 10*time.Millisecond)
	}
	return most
}

func TestTheMapsAgree(t *testing.T) {
	seeds := 200 // the coverage: each is another network, and other things happen to it
	if testing.Short() {
		seeds = 20
	}
	const nodes = 6
	var worst, sum time.Duration
	for seed := range seeds {
		s := newSim(t, uint64(seed), nodes, 0.3)
		for a := range nodes {
			for b := range a {
				s.connect(a, b)
			}
		}
		for range 40 { // the driver
			s.run(s.now + time.Duration(s.rng.IntN(1500))*time.Millisecond)
			a, b := s.rng.IntN(nodes), s.rng.IntN(nodes)
			switch s.rng.IntN(5) {
			case 0: // starts anew: with what it had, with what it had a while ago, or with nothing
				n := s.n[a]
				switch s.rng.IntN(3) {
				case 0:
					n.disk = n.m.All()
				case 1:
					n.disk = nil
				}
				s.boot(n)
				for b := range nodes {
					if b != a {
						s.after(time.Duration(s.rng.IntN(1000))*time.Millisecond, func() { s.connect(a, b) })
					}
				}
			case 1: // a way breaks
				if a != b && !s.cut[pair(a, b)] {
					s.cut[pair(a, b)] = true
					s.after(2*time.Second, func() { s.drop(a, b) })
				}
			case 2: // and comes back
				if a != b && s.cut[pair(a, b)] {
					delete(s.cut, pair(a, b))
					s.after(200*time.Millisecond, func() { s.connect(a, b) })
				}
			case 3: // or becomes longer
				if a != b {
					s.way[pair(a, b)] = time.Duration(3+s.rng.IntN(120)) * time.Millisecond
					for _, x := range [][2]int{{a, b}, {b, a}} {
						if s.n[x[0]].to[x[1]] != nil {
							s.n[x[0]].m.Measured(Link{To: s.n[x[1]].key.Public().ID(), RTT: 2 * s.way[pair(a, b)]}, s.at(s.now))
							s.step(s.n[x[0]])
						}
					}
				}
			case 4:
				s.n[a].disk = s.n[a].m.All()
			}
		}
		// Every node is left with a way to some other: what is cut off from all
		// cannot agree with them.
		for a := range nodes {
			for b := range a {
				if s.cut[pair(a, b)] && s.rng.IntN(2) == 0 || b == a-1 {
					delete(s.cut, pair(a, b))
				}
			}
		}
		s.run(s.now + 3*time.Second)
		for a := range nodes {
			for b := range a {
				if !s.cut[pair(a, b)] && s.n[a].to[b] == nil {
					s.connect(a, b)
				}
			}
		}
		took := s.settle(time.Minute)
		sum += took
		worst = max(worst, took)
		if took > 10*time.Second {
			t.Errorf("seed %d: the nodes held different maps for %v", seed, took)
		}
		// Then quiet, though every way's figures tremble: after the first few
		// minutes, in which a figure at the edge of being said is, and once
		// every digest has been named, which at this loss may take a while.
		tremble := func(d time.Duration) (sent int) {
			from, before := s.now, s.sent
			for s.now < from+d {
				s.run(s.now + time.Second)
				for a, n := range s.n {
					for b := range n.to {
						rtt := 2*s.way[pair(a, b)] + time.Duration(s.rng.IntN(4)-2)*time.Millisecond
						n.m.Measured(Link{To: s.n[b].key.Public().ID(), RTT: rtt, Loss: 0.01 * s.rng.Float64()}, s.at(s.now))
					}
					s.step(n)
				}
			}
			return s.sent - before
		}
		tremble(5 * time.Minute)
		for range 100 {
			if !slices.ContainsFunc(s.n, func(n *simNode) bool {
				for _, x := range n.to {
					if !x.seen || x.name {
						return true
					}
				}
				return false
			}) {
				break
			}
			tremble(time.Minute)
		}
		if n := tremble(10 * time.Minute); n != 0 {
			t.Errorf("seed %d: %d datagrams in ten minutes in which nothing happened", seed, n)
		}
		if !s.same() {
			t.Errorf("seed %d: the maps came apart", seed)
		}
	}
	t.Logf("%d networks: the same map after %v on average, %v at worst", seeds, sum/time.Duration(seeds), worst)
}

// A node that lost its memory gives out numbers it has given out before, for
// other words: whichever of two with one number the others hold, all come to
// hold what it says now.
func TestANumberGivenTwice(t *testing.T) {
	for seed := range uint64(100) {
		s := newSim(t, seed, 3, 0.2)
		for _, x := range [][2]int{{0, 1}, {1, 2}, {0, 2}} {
			s.connect(x[0], x[1])
		}
		s.settle(time.Minute)
		n := s.n[1]
		had := n.m.said.Version
		s.drop(0, 1)
		s.drop(1, 2)
		s.run(s.now + 10*time.Second)
		n.disk = nil
		s.boot(n)
		for port := uint16(1); n.m.said.Version+1 < had+uint32(seed%5); port++ {
			s.run(s.now + time.Second)
			n.m.Reached([]Place{{Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 2}), port)}}, s.at(s.now))
			s.step(n)
		}
		s.run(s.now + time.Second)
		s.connect(0, 1) // and no other: a second would have it speak once more
		if took := s.settle(time.Minute); took > 10*time.Second {
			t.Fatalf("seed %d: number %d a second time: %v and the maps differ", seed, had, took)
		}
	}
}

// What one node's news costs a network in which each has a session with each.
func TestWhatNewsCosts(t *testing.T) {
	for _, nodes := range []int{3, 6, 16} {
		for _, loss := range []float64{0, 0.1} {
			s := newSim(t, 5, nodes, loss)
			for a := range nodes {
				for b := range a {
					s.connect(a, b)
				}
			}
			s.settle(time.Minute)
			s.run(s.now + time.Minute)
			var took time.Duration
			sent, size := s.sent, s.bytes
			const news = 20
			for range news {
				b := 1 + s.rng.IntN(nodes-1)
				s.way[pair(0, b)] = time.Duration(3+s.rng.IntN(120)) * time.Millisecond
				s.n[0].m.Reached([]Place{{Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 1}), uint16(s.rng.IntN(60000)))}}, s.at(s.now))
				s.step(s.n[0])
				took += s.settle(time.Minute)
				s.run(s.now + time.Minute)
			}
			t.Logf("%2d nodes, %2.0f %% lost: %v until all have it, %d datagrams and %d bytes of messages each",
				nodes, 100*loss, took/news, (s.sent-sent)/news, (s.bytes-size)/news)
		}
	}
}

// Machines that may sign sign, all at once and cut off from one another: they give and take
// away, put out, and bring others in. When the ways are back, all that are in hold the same.
func TestTheMapsAgreeOnWhoIsIn(t *testing.T) {
	seeds := 150
	if testing.Short() {
		seeds = 15
	}
	const nodes = 6
	did := map[string]int{}
	for seed := range seeds {
		s := newSim(t, uint64(seed), nodes, 0.2)
		// The first is the owner's, and each other was signed by one that came before it.
		var certs [][]byte
		for i, n := range s.n {
			c := Cert{Rank: uint32(i + 1), Serial: 1, Can: Own, Key: n.key.Public(), Name: fmt.Sprintf("n%d", i)}
			key := s.owner.key
			if s.rng.IntN(3) == 0 && i > 0 {
				c.Can = Serves
			}
			if i > 0 {
				by := s.n[s.rng.IntN(i)]
				for c, _ := readCert(by.cert); c.Can&Admit == 0; c, _ = readCert(by.cert) {
					by = s.n[s.rng.IntN(i)]
				}
				key, c.By = by.key.sign, by.key.Public().ID()
			}
			raw, err := c.sign(s.net, key)
			if err != nil {
				t.Fatal(err)
			}
			n.cert, certs = raw, append(certs, raw)
		}
		boot := func(n *simNode, disk [][]byte) {
			m, err := New(s.net, n.key, certs...)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.load(disk, s.at(s.now)); err != nil {
				t.Fatal(err)
			}
			n.m, n.to, n.wake = m, map[int]*simSession{}, 0
			m.Reached([]Place{{Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(n.i + 1)}), 5300)}}, s.at(s.now))
			s.step(n)
		}
		for _, n := range s.n {
			boot(n, nil)
		}
		id := func(i int) ID { return s.n[i].key.Public().ID() }
		// Sessions come and go as the relay has it: between two that have each other in.
		var meet func()
		meet = func() {
			for a := range nodes {
				for b := range a {
					is, may := s.n[a].to[b] != nil && s.n[b].to[a] != nil, !s.cut[pair(a, b)] && s.n[a].m.Shared(id(b)) != nil && s.n[b].m.Shared(id(a)) != nil
					switch {
					case may && !is:
						s.connect(a, b)
					case is && !may:
						s.drop(a, b)
					}
				}
			}
			s.after(300*time.Millisecond, meet)
		}
		meet()
		for range 40 {
			s.run(s.now + time.Duration(s.rng.IntN(800))*time.Millisecond)
			a, b := s.rng.IntN(nodes), s.rng.IntN(nodes)
			n, now := s.n[a], s.at(s.now)
			switch what := s.rng.IntN(8); what {
			case 0, 1:
				if a != b {
					s.cut[pair(a, b)] = what == 0
					if what == 1 {
						delete(s.cut, pair(a, b))
					}
				}
			case 2: // with what it had now or when it last kept it
				if s.rng.IntN(2) == 0 {
					n.disk = n.m.All()
				}
				for b := range nodes {
					if n.to[b] != nil {
						s.drop(a, b)
					}
				}
				boot(n, n.disk)
			case 3:
				n.disk = n.m.All()
			case 4, 5:
				if x := n.m.Node(id(b)); x.Cert.Can&Revoked == 0 {
					if x.Cert.Name = fmt.Sprintf("m%d", s.rng.IntN(3)); a != b {
						x.Cert.Can = []Rights{Own, Serves, Open, Own &^ Manage}[s.rng.IntN(4)]
					}
					if n.m.Change(x.Cert, nil, now) == nil {
						did["changed"]++
					}
				}
			case 6:
				if a != b {
					with, stay := n.m.With(id(b)), []ID{}
					for _, x := range with {
						if s.rng.IntN(2) == 0 {
							stay = append(stay, x.ID)
						}
					}
					if n.m.PutOut(id(b), stay, nil, now) == nil {
						did["put out"]++
						did["took along"] += len(with) - len(stay)
					}
				}
			case 7:
				o := s.owner // who has the key puts it right from wherever
				if x := n.m.Node(id(b)); x.Cert.Can&Revoked == 0 && b > 0 && s.rng.IntN(4) == 0 {
					x.Cert.Can = Own
					if n.m.Change(x.Cert, &o, now) == nil {
						did["by the owner"]++
					}
				}
			}
			s.step(n)
		}
		clear(s.cut)
		agree := func() bool {
			for i := range nodes {
				if x := s.n[0].m.Node(id(i)); x.Cert.Can&Revoked == 0 && x.Cert.Name != "" && s.n[i].m.Digest() != s.n[0].m.Digest() {
					return false
				}
			}
			return true
		}
		from := s.now
		for !agree() && s.now < from+2*time.Minute {
			s.run(s.now + 50*time.Millisecond)
		}
		if !agree() {
			for i, n := range s.n {
				t.Logf("%d: %x\n%v", i, n.m.Digest(), n.m.view())
			}
			t.Fatalf("seed %d: two minutes after all ways were back the maps are not the same", seed)
		}
		s.run(s.now + time.Minute)
		if !agree() {
			t.Fatalf("seed %d: the maps came apart", seed)
		}
		for i := range nodes {
			if s.n[0].m.Node(id(i)).Cert.Can&Revoked == 0 {
				did["in at the end"]++
			}
		}
	}
	t.Log(did)
	if min(did["changed"], did["put out"], did["by the owner"]) < seeds/2 || !testing.Short() && did["took along"] == 0 {
		t.Fatal("too little was done")
	}
}
