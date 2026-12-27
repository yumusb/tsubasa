// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package dht puts a few bytes where anybody on the internet can fetch them who
// knows the key they are signed with, and fetches them: into BitTorrent's
// distributed hash table (BEP 5), as a mutable item (BEP 44). By it two machines
// behind routers find each other with no server of their own to ask.
//
// It only asks (BEP 43): it answers nobody, stands in nobody's table, and sends
// nothing while neither Put nor Get runs. It opens no socket either, so that
// what it learns of its address from outside is that of the caller's.
package dht

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Entries are the nodes that are always there, by name: whom to ask while no
// others are known.
var Entries = []string{
	"router.bittorrent.com:6881",
	"router.utorrent.com:6881",
	"dht.transmissionbt.com:6881",
	"dht.libtorrent.org:25401",
}

const (
	Most = 996 // bytes that can be put: with their length before them, the 1000 that every node takes

	copies = 8                      // the nodes nearest to a key keep what is under it
	wide   = 12                     // questions out at once,
	slow   = 300 * time.Millisecond // but those that have been for so long make room for others: most answers are there by then, from anywhere on earth
	late   = 2 * slow               // and nothing is waited for any longer than that
	most   = 100 - copies           // questions that finding those nodes may take
	within = 8 * time.Second        // after which there are no more
	keeps  = 100                    // nodes that are remembered
)

var (
	ErrAlone = errors.New("dht: no node answers")
	ErrNone  = errors.New("dht: nothing is there")
	ErrNewer = errors.New("dht: what is there is newer")
)

// A Node asks the table's nodes. Its methods may be called at the same time.
type Node struct {
	send func(to netip.AddrPort, b []byte)
	id   id

	mu    sync.Mutex
	out   map[question]asked
	known []host           // those that answered, the last to do so first
	seen  []netip.AddrPort // and the address that each of them saw this one have
}

// host is a node of the table's.
type host struct {
	at netip.AddrPort
	id id // zero: not known, and so not what it is near to
}

type id [20]byte

func (a id) xor(b id) id {
	for i := range a {
		a[i] ^= b[i]
	}
	return a
}

// question is one that was sent: to whom, and the number on it.
type question struct {
	to netip.AddrPort
	n  [4]byte
}

type asked struct {
	at     time.Time
	answer chan<- answer
}

type answer struct {
	from netip.AddrPort
	says map[string][]byte // nil: that it will not
}

// New makes one that sends by send, from a socket whose packets are shown to
// Take. known are the nodes to begin with: what Known said last, then Entries.
// Only IPv4 addresses count: the table in IPv6 is another one, and a small one.
func New(send func(to netip.AddrPort, b []byte), known []netip.AddrPort) *Node {
	n := &Node{send: send, out: make(map[question]asked)}
	rand.Read(n.id[:])
	for _, a := range known {
		if a = plain(a); public(a) {
			n.known = append(n.known, host{at: a})
		}
	}
	return n
}

// Known are the nodes to begin with next time, those that answered last first.
func (n *Node) Known() (all []netip.AddrPort) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, h := range n.known {
		all = append(all, h.at)
	}
	return all
}

// Seen is where the nodes that answered last saw the packets come from, as most
// of them have it, and whether they agree. Where they do not, the router gives
// every destination a port of its own, and nobody else can know which is his.
func (n *Node) Seen() (at netip.AddrPort, same bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	votes := make(map[netip.AddrPort]int)
	for _, a := range n.seen {
		if votes[a]++; votes[a] > votes[at] {
			at = a
		}
	}
	return at, votes[at] > 2 && 2*votes[at] > len(n.seen)
}

// Take reports whether b, which came from from, is of the table: it answers a
// question of the node's, and is taken, or is one to it, which gets no answer.
func (n *Node) Take(from netip.AddrPort, b []byte) bool {
	if len(b) == 0 || b[0] != 'd' {
		return false
	}
	is := dict(b)
	if kind, _ := text(is["y"]); string(kind) == "q" {
		return true
	}
	number, _ := text(is["t"])
	if len(number) != 4 {
		return false
	}
	q := question{plain(from), [4]byte(number)}
	n.mu.Lock()
	defer n.mu.Unlock()
	a, ok := n.out[q]
	if !ok {
		return false
	}
	delete(n.out, q)
	d := dict(bytes.Clone(b))
	says := dict(d["r"])
	if own, _ := text(says["id"]); len(own) == len(n.id) {
		n.known = slices.DeleteFunc(n.known, func(h host) bool { return h.at == q.to })
		n.known = slices.Insert(n.known, 0, host{q.to, id(own)})
		n.known = n.known[:min(len(n.known), keeps)]
	}
	if ip, _ := text(d["ip"]); len(ip) == 6 {
		n.seen = slices.Insert(n.seen, 0, address(ip))
		n.seen = n.seen[:min(len(n.seen), 2*copies)]
	}
	a.answer <- answer{q.to, says}
	return true
}

// ask sends a question: verb, and what else is in it, in the order that the
// table wants (by name, after the id). Its answer goes to a channel that has
// room for all of them.
func (n *Node) ask(to netip.AddrPort, answer chan<- answer, verb string, rest []byte) {
	q := question{to: to}
	rand.Read(q.n[:])
	n.mu.Lock()
	n.out[q] = asked{time.Now(), answer}
	n.mu.Unlock()
	n.send(to, fmt.Appendf(nil, "d1:ad2:id20:%s%se1:q%d:%s2:roi1e1:t4:%s1:y1:qe", n.id[:], rest, len(verb), verb, q.n[:]))
}

// Get fetches what was put last under key, and its seq.
func (n *Node) Get(ctx context.Context, key ed25519.PublicKey) (v []byte, seq int64, err error) {
	at, err := n.look(ctx, key)
	if err == nil && at.v == nil {
		err = ErrNone
	}
	return at.v, at.seq, err
}

// Put puts under key what say says, in place of what has a lower seq, for two hours. kept is
// how many nodes say that they have it, of eight. It is asked once those are found: by then
// Seen may know what there is to say. Of nil nothing is put.
func (n *Node) Put(ctx context.Context, key ed25519.PrivateKey, say func() (seq int64, v []byte)) (kept int, err error) {
	public := key.Public().(ed25519.PublicKey)
	at, err := n.look(ctx, public)
	if err != nil {
		return 0, err
	}
	seq, v := say()
	switch {
	case v == nil:
		return 0, nil
	case len(v) > Most:
		return 0, fmt.Errorf("dht: %d bytes do not fit", len(v))
	case at.v != nil && (at.seq > seq || at.seq == seq && !bytes.Equal(at.v, v)):
		return 0, ErrNewer
	}
	v = fmt.Appendf(nil, "%d:%s", len(v), v)
	sig := ed25519.Sign(key, signed(seq, v))
	answers := make(chan answer, copies)
	for _, s := range at.near {
		n.ask(s.at, answers, "put", fmt.Appendf(nil, "1:k32:%s3:seqi%de3:sig64:%s5:token%d:%s1:v%s", public, seq, sig, len(s.token), s.token, v))
	}
	over := time.After(late)
	for range at.near {
		select {
		case a := <-answers:
			if a.says != nil {
				kept++
			}
			continue
		case <-over:
		case <-ctx.Done():
			err = ctx.Err()
		}
		break
	}
	if kept == 0 && err == nil {
		err = ErrAlone
	}
	return kept, err
}

// signed is what the signature of a value is over, the value encoded.
func signed(seq int64, v []byte) []byte {
	return fmt.Appendf(nil, "3:seqi%de1:v%s", seq, v)
}

// spot is a node on the way to a key.
type spot struct {
	host
	asked time.Time // zero: not yet
	told  bool      // and it has answered
	token []byte    // without which it keeps nothing
}

// place is where a key's value is kept.
type place struct {
	near []*spot // the nodes nearest to it that keep things
	v    []byte  // what they have, the newest of it; nil: nothing
	seq  int64
}

// look finds the place of key. It asks the nearest nodes that it has heard of,
// always, which name others that are nearer, until none is left to ask that is
// nearer than the eight it has found. Of the nodes that are named near a key
// four in five have gone.
func (n *Node) look(ctx context.Context, key ed25519.PublicKey) (p place, err error) {
	target := id(sha1.Sum(key))
	var all []*spot
	by := make(map[netip.Addr]*spot) // of a network one is asked: nobody is to be all of the nearest
	of := func(a netip.AddrPort) netip.Addr { return netip.PrefixFrom(a.Addr(), 24).Masked().Addr() }
	add := func(h host) {
		switch s := by[of(h.at)]; {
		case !public(h.at):
		case s == nil:
			s = &spot{host: h}
			by[of(h.at)], all = s, append(all, s)
		case s.at == h.at && s.id == id{} && s.asked.IsZero():
			s.id = h.id
		}
	}
	// The nearest first, and last those of which it is not known.
	order := func() {
		slices.SortStableFunc(all, func(a, b *spot) int {
			if a.id == (id{}) || b.id == (id{}) {
				return bytes.Compare(b.id[:], a.id[:])
			}
			x, y := a.id.xor(target), b.id.xor(target)
			return bytes.Compare(x[:], y[:])
		})
	}
	n.mu.Lock()
	maps.DeleteFunc(n.out, func(_ question, a asked) bool { return time.Since(a.at) > within })
	for _, h := range n.known {
		add(h)
	}
	n.mu.Unlock()
	order()

	answers := make(chan answer, most)
	alone := true
	over, wait := time.After(within), time.NewTimer(0)
	defer wait.Stop()
	for sent := 0; ; {
		var next *spot
		var silent []*spot
		p.near = p.near[:0]
		busy, waits, soon := 0, 0, late
		for _, s := range all {
			since := time.Since(s.asked)
			switch {
			case s.asked.IsZero():
				next = cmp.Or(next, s)
			case s.token != nil:
				p.near = append(p.near, s)
			case s.told:
			case since < slow:
				busy++
				waits++
				soon = min(soon, slow-since)
			case since < late:
				waits++
				soon = min(soon, late-since)
			default:
				silent = append(silent, s)
			}
			if len(p.near) == copies {
				break
			}
		}
		switch {
		case next != nil && busy < wide && sent < most:
			verb := "get"
			if next.id == (id{}) {
				verb = "find_node" // which all of them answer, those too that keep nothing
			}
			next.asked = time.Now()
			n.ask(next.at, answers, verb, fmt.Appendf(nil, "6:target20:%s", target[:]))
			sent++
			continue
		case waits > 0:
		case len(p.near) < copies && len(silent) > 0 && sent < most:
			for _, s := range silent { // it may have been the line
				s.asked = time.Time{}
			}
			continue
		case alone:
			return p, ErrAlone
		default:
			return p, nil
		}
		wait.Reset(soon)
		select {
		case <-wait.C:
		case <-over:
			sent = most
		case <-ctx.Done():
			return p, ctx.Err()
		case a := <-answers:
			s := by[of(a.from)]
			s.told, alone = true, false
			own, _ := text(a.says["id"])
			if len(own) != len(target) {
				continue
			}
			if s.id == (id{}) {
				*s = spot{host: s.host} // to be asked what it has, if it is near
			}
			s.id = id(own)
			s.token, _ = text(a.says["token"])
			if v, seq, ok := item(a.says, key); ok && (p.v == nil || seq > p.seq) {
				p.v, p.seq = v, seq
			}
			nodes, _ := text(a.says["nodes"])
			for ; len(nodes) >= 26; nodes = nodes[26:] {
				add(host{address(nodes[20:26]), id(nodes[:20])})
			}
			order()
		}
	}
}

// item is what a node has under key, if it is what key's owner signed.
func item(says map[string][]byte, key ed25519.PublicKey) (v []byte, seq int64, ok bool) {
	k, _ := text(says["k"])
	sig, _ := text(says["sig"])
	seq, whole := number(says["seq"])
	v, plain := text(says["v"])
	return v, seq, whole && plain && bytes.Equal(k, key) && len(sig) == ed25519.SignatureSize && ed25519.Verify(key, signed(seq, says["v"]), sig)
}
