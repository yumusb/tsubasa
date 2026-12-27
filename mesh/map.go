// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// Map is one node's copy of what the network knows of itself: of every node its
// certificates, and what it last said.
//
// Two neighbours tell each other the digest of all they hold, and while it is
// the same nothing crosses between them. One that hears another digest than its
// own sends what the other lacks: the last changes, if the digest is one it had
// itself before them; or, if it never had it, the list of what it holds, to
// which the other answers with what is missing there. Nothing hangs on any one
// message: until the digests agree they are sent again, ever more seldom.
//
// A Map is for one caller at a time.
type Map struct {
	net    Network
	key    Key
	self   ID
	nodes  map[ID]*node
	sum    Digest
	past   []change // the last maxPast, the newest at the end
	near   map[ID]*neighbour
	places *inside                        // where; nil: to be made anew
	taken  func(a netip.Addr, by ID) bool // Taken
	door   *door                          // until it is in: what it was invited with
	finds  bool                           // Finds

	at     []Place
	wants  []ID
	runs   string
	said   Record // as this node last said it
	spoke  bool
	over   bool      // someone holds a later word of this node's than its last
	saidAt time.Time // when
	sayAt  time.Time // when it speaks again; zero: it has nothing new
	clock  time.Time // as it was told last
	signed int       // Signed
}

// tick notes what time it is. That may be long before what it was: the clock was put right.
func (m *Map) tick(now time.Time) {
	if now.After(m.clock) || !now.IsZero() && m.clock.Sub(now) > time.Minute {
		m.clock = now
	}
}

// Signed is how often what is signed of anybody has become another.
func (m *Map) Signed() int { return m.signed }

// Digest is the same for two nodes that hold the same.
type Digest [8]byte

// said is a message as it was signed. Of two about one node the later is the one
// with the higher number, and of two with one number, which a node that lost
// its memory may give out, the one with the higher check: which it is does not
// matter, so long as all choose the same.
type said struct {
	raw   []byte
	n     uint32 // its serial or version
	check uint32 // the beginning of its hash
}

func hashed(raw []byte, n uint32) said {
	sum := sha256.Sum256(raw)
	return said{raw: raw, n: n, check: binary.BigEndian.Uint32(sum[:])}
}

func (s said) after(o said) bool {
	return cmp.Or(cmp.Compare(s.n, o.n), cmp.Compare(s.check, o.check)) > 0
}

func (s said) is(o said) bool { return s.n == o.n && s.check == o.check }

type node struct {
	id     ID
	by     map[ID]word // what was signed of it, by who signed it
	cert   Cert        // what stands of that (settle)
	in     bool        // if something does
	hint   bool        // it is known by an invitation alone
	rec    Record
	recRaw said   // none (n 0) of a node that has yet to speak, or is one no longer
	shared []byte // Map.Shared
}

// entry names a message by whom it is of and who signed it; a record by no signer there is.
type entry struct{ of, by ID }

var ofRecord = ID{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}

func (e entry) compare(o entry) int {
	return cmp.Or(bytes.Compare(e.of[:], o.of[:]), bytes.Compare(e.by[:], o.by[:]))
}

// change is one that made this node's digest another than was.
type change struct {
	was  Digest
	what entry
}

const (
	maxPast = 64

	// A node's word is said anew no sooner than this after the last: for whom
	// it has a session with, and for how the ways there are, by which others
	// only pick the ways worth a trial.
	sayWho = time.Second
	sayHow = 30 * time.Second

	rttUnknown = 200 * time.Millisecond
	leastWait  = 50 * time.Millisecond
	mostWait   = time.Minute
)

type neighbour struct {
	link  Link
	have  Digest // what it last said it holds
	told  bool   // it has said
	owes  map[entry]struct{}
	shows map[entry]bool // what it has said there is, to one that is no full member (shown)
	due   time.Time      // when to speak, if it still holds something else; zero: it does not
	tries int
}

func newMap(net Network, key Key) *Map {
	return &Map{net: net, key: key, self: key.Public().ID(), nodes: map[ID]*node{}, near: map[ID]*neighbour{}}
}

// New is the map of a node by certificates: its own, and those of the ones that signed it.
func New(net Network, key Key, certs ...[]byte) (*Map, error) {
	m := newMap(net, key)
	if err := m.load(certs, time.Time{}); err != nil {
		return nil, err
	}
	if n := m.nodes[m.self]; n == nil || !n.in || n.cert.Can&Invited != 0 {
		return nil, errors.New("mesh: no certificate that holds is this node's")
	}
	return m, nil
}

// load takes messages in whatever order they are: a certificate counts once that of
// who signed it does, so that each round has one more of them settled.
func (m *Map) load(msgs [][]byte, now time.Time) (err error) {
	for i, more := 0, true; more && i <= len(msgs); i++ {
		more, err = false, nil
		for _, raw := range msgs {
			is, e := m.Add(raw, now)
			more, err = more || is, errors.Join(err, e)
		}
	}
	return err
}

func (m *Map) Self() ID         { return m.self }
func (m *Map) Digest() Digest   { return m.sum }
func (m *Map) Network() Network { return m.net }

func (m *Map) sorted() []*node {
	return slices.SortedFunc(maps.Values(m.nodes), func(a, b *node) int { return bytes.Compare(a.id[:], b.id[:]) })
}

// entries is what is held, of what is shown, in the order the digest and the lists have it.
func (m *Map) entries(shown func(entry) bool) (out []entry) {
	for _, n := range m.nodes {
		for by := range n.by {
			out = append(out, entry{n.id, by})
		}
		if n.recRaw.raw != nil {
			out = append(out, entry{n.id, ofRecord})
		}
	}
	out = slices.DeleteFunc(out, func(e entry) bool { return !shown(e) })
	slices.SortFunc(out, entry.compare)
	return out
}

// held is the message e names; none (n 0): there is none.
func (m *Map) held(e entry) said {
	n := m.nodes[e.of]
	if n == nil {
		return said{}
	}
	if e.by == ofRecord {
		return n.recRaw
	}
	return n.by[e.by].said
}

// line is what a list, and the digest, have of a message.
func (m *Map) line(b []byte, e entry) []byte {
	s := m.held(e)
	b = append(append(b, e.of[:]...), e.by[:]...)
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(b, s.n), s.check)
}

const lineLen = 2*8 + 2*4

func (m *Map) digest(shown func(entry) bool) (d Digest) {
	h := sha256.New()
	for _, e := range m.entries(shown) {
		h.Write(m.line(nil, e))
	}
	copy(d[:], h.Sum(nil))
	return d
}

// changed is called when what is held of a node has become another.
func (m *Map) changed(what entry, now time.Time) {
	m.past = append(m.past, change{m.sum, what})
	if len(m.past) > maxPast {
		m.past = slices.Delete(m.past, 0, len(m.past)-maxPast)
	}
	m.sum = m.digest(all)
	for _, n := range m.near {
		n.tries = 0
		m.differs(n, now.Add(n.rtt()))
	}
	m.enter(now)
}

// differs has a neighbour spoken to by at, if it holds something else than this
// node. A change it has yet to hear of it mostly hears from the one whose change
// it is, and says so within the round trip that is waited.
func (m *Map) differs(n *neighbour, at time.Time) {
	if n.told && n.have == m.DigestFor(n.link.To) {
		n.due, n.tries = time.Time{}, 0
	} else if n.told && (n.due.IsZero() || at.Before(n.due)) {
		n.due = at
	}
}

func (n *neighbour) rtt() time.Duration {
	if n.link.RTT == 0 {
		return rttUnknown
	}
	return n.link.RTT
}

// Up says that there is a session with a node, or another in the place of the one
// there was, on which nothing has been told; Down that there is none.
func (m *Map) Up(id ID, now time.Time) {
	if id == m.self {
		return
	}
	n := &neighbour{link: Link{To: id}, owes: map[entry]struct{}{}, shows: map[entry]bool{}}
	if was := m.near[id]; was != nil {
		n.link = was.link
	}
	m.near[id] = n
	m.weigh(now)
}

func (m *Map) Down(id ID, now time.Time) {
	if m.near[id] != nil {
		delete(m.near, id)
		m.weigh(now)
	}
}

// Measured says how the way to a neighbour is.
func (m *Map) Measured(l Link, now time.Time) {
	if n := m.near[l.To]; n != nil {
		n.link = l
		m.weigh(now)
	}
}

// Runs says what program this node is, and its version; Reached where it can be sent to,
// and Want which nodes it would have a way to with none between.
func (m *Map) Runs(what string, now time.Time)   { m.runs = what; m.weigh(now) }
func (m *Map) Reached(at []Place, now time.Time) { m.at = at; m.weigh(now) }
func (m *Map) Want(ids []ID, now time.Time)      { m.wants = ids; m.weigh(now) }

// Have says what digest a neighbour gave.
func (m *Map) Have(from ID, d Digest, now time.Time) {
	m.tick(now)
	n := m.near[from]
	if n == nil || n.told && n.have == d {
		return
	}
	at := now
	if n.told {
		at = now.Add(n.rtt()) // it is hearing of things: from others too
	}
	n.have, n.told, n.tries = d, true, 0
	m.differs(n, at)
	m.enter(now)
}

// Hear takes what a neighbour sent (Out): each message behind its length, to a
// length of zero, or the end. It reports whether the map is another for it.
func (m *Map) Hear(from ID, msgs []byte, now time.Time) (changed bool, err error) {
	m.tick(now)
	over := m.ended(from, now) // it hears that, and is not heard
	for len(msgs) >= 2 {
		n := int(binary.BigEndian.Uint16(msgs))
		if n == 0 {
			break
		}
		if n > len(msgs)-2 {
			return changed, errors.Join(err, errShort)
		}
		msg := msgs[2 : 2+n]
		msgs = msgs[2+n:]
		if msg[0] == kindList {
			err = errors.Join(err, m.hearList(from, msg[1:]))
			continue
		}
		if over {
			err = errors.New("mesh: an invitation is used that is good no longer")
			continue
		}
		if n := m.near[from]; n != nil && !m.member() {
			if e, ok := about(msg); ok {
				n.shows[e] = true
			}
		}
		is, e := m.Add(msg, now)
		changed, err = changed || is, errors.Join(err, e)
	}
	if n := m.near[from]; n != nil && !m.member() { // it may have said that there is less
		m.differs(n, now.Add(n.rtt()))
		m.enter(now)
	}
	return changed, err
}

// member says whether this node is one of its owner's, and in: it holds all there is.
func (m *Map) member() bool { return m.door == nil && m.whole(m.nodes[m.self]) }

// about is the entry that a message is.
func about(msg []byte) (e entry, ok bool) {
	if c, err := readCert(msg); err == nil {
		return entry{c.Key.ID(), c.By}, true
	}
	r, err := readRecord(msg)
	return entry{r.Node, ofRecord}, err == nil
}

// Add takes a certificate or a record, whoever brings it: it is signed. It
// reports whether the map is another for it.
func (m *Map) Add(msg []byte, now time.Time) (bool, error) {
	if len(msg) == 0 {
		return false, errShort
	}
	switch msg[0] {
	case kindCert:
		return m.addCert(msg, now)
	case kindRecord:
		return m.addRecord(msg, now)
	}
	return false, nil // a later version's
}

func (m *Map) addCert(raw []byte, now time.Time) (bool, error) {
	c, err := readCert(raw)
	if err != nil {
		return false, err
	}
	id, s, by := c.Key.ID(), hashed(bytes.Clone(raw), c.Serial), m.signerOf(c)
	n := m.nodes[id]
	if by == nil || n != nil && !m.better(entry{id, c.By}, s, n.by[c.By].said) {
		return false, nil
	}
	if !m.net.signed(certLabel, raw, by) {
		return false, fmt.Errorf("mesh: a certificate for %q that was not signed by who it says", c.Name)
	}
	try := m.copy()
	if n = try.nodes[id]; n == nil {
		n = &node{id: id}
		try.nodes[id] = n
	}
	if n.by == nil {
		n.by = map[ID]word{}
	}
	n.by[c.By] = word{s, c}
	if try.settle(); !n.by[c.By].is(s) {
		return false, nil // it does not count, and so changes nothing
	}
	m.nodes, m.places = try.nodes, nil
	for id, n := range m.nodes {
		if n.shared = nil; !n.in && !n.hint && id != m.self && m.near[id] == nil {
			delete(m.nodes, id)
		}
	}
	e := entry{id, c.By}
	for id, at := range m.near {
		switch n := m.nodes[id]; {
		case n == nil:
			at.owes[e] = struct{}{}
		case n.cert.Can&Revoked != 0 || !m.deal(m.nodes[m.self], n):
			for _, e := range m.entries(m.shown(id)) { // the last thing it is told, and by whose word
				at.owes[e] = struct{}{}
			}
		}
	}
	m.signed++
	m.changed(e, now)
	m.weigh(now)
	return true, nil
}

func (m *Map) addRecord(raw []byte, now time.Time) (bool, error) {
	r, err := readRecord(raw)
	if err != nil {
		return false, err
	}
	n := m.nodes[r.Node]
	if n == nil || !n.in || n.cert.Can&(Revoked|Invited) != 0 {
		return false, nil // its certificate comes before it, or says that it is out
	}
	s := hashed(bytes.Clone(raw), r.Version)
	if !s.after(n.recRaw) {
		return false, nil
	}
	if !m.net.signed(recordLabel, raw, n.cert.Key.Sign[:]) {
		return false, errors.New("mesh: a record its node did not sign")
	}
	n.rec, n.recRaw = r, s
	m.changed(entry{r.Node, ofRecord}, now)
	if r.Node == m.self {
		// What this node said before it lost its memory. It has said
		// something later since, or is about to.
		m.over = true
		m.weigh(now)
	}
	return true, nil
}

// hearList takes a neighbour's list of all it holds between two entries: what it
// lacks of that is owed it.
func (m *Map) hearList(from ID, b []byte) error {
	n := m.near[from]
	if n == nil {
		return nil
	}
	if len(b) < 2*16 || (len(b)-2*16)%lineLen != 0 {
		return errShort
	}
	is := func(b []byte) entry { return entry{ID(b[:8]), ID(b[8:16])} }
	lo, hi, b := is(b), is(b[16:]), b[2*16:]
	has := map[entry]said{}
	for ; len(b) > 0; b = b[lineLen:] {
		has[is(b)] = said{n: binary.BigEndian.Uint32(b[16:]), check: binary.BigEndian.Uint32(b[20:])}
	}
	if !m.member() {
		maps.DeleteFunc(n.shows, func(e entry, _ bool) bool { return e.compare(lo) >= 0 && e.compare(hi) <= 0 })
		for e := range has {
			n.shows[e] = true
		}
	}
	for _, e := range m.entries(m.shown(from)) {
		if e.compare(lo) >= 0 && e.compare(hi) <= 0 && m.better(e, m.held(e), has[e]) {
			n.owes[e] = struct{}{}
		}
	}
	return nil
}

// weigh looks whether this node has something new to say of itself.
func (m *Map) weigh(now time.Time) {
	r, me := m.own(), m.nodes[m.self]
	who, how := r.same(m.said)
	switch {
	case me == nil || !me.in || me.cert.Can&Revoked != 0 || m.door != nil:
		m.sayAt = time.Time{}
	case !m.spoke:
		m.sayAt = now
	case !who || m.over:
		m.sayAt = m.saidAt.Add(sayWho)
	case !how:
		m.sayAt = m.saidAt.Add(sayHow)
	default:
		m.sayAt = time.Time{}
	}
}

func (m *Map) own() Record {
	r := Record{Node: m.self, At: m.at, Wants: m.wants, Runs: m.runs}
	for id, n := range m.near {
		if x := m.nodes[id]; x != nil && x.in && x.cert.Can&(Invited|Revoked) == 0 {
			r.Links = append(r.Links, n.link)
		}
	}
	slices.SortFunc(r.Links, func(a, b Link) int { return bytes.Compare(a.To[:], b.To[:]) })
	return r
}

// Links is how the ways to the neighbours are now, which the others are told a moment later.
func (m *Map) Links() []Link { return m.own().Links }

// say makes what this node has to say its record, and owes it to all.
func (m *Map) say(now time.Time) {
	me := m.nodes[m.self]
	m.said, m.spoke, m.over, m.saidAt, m.sayAt = m.own(), true, false, now, time.Time{}
	m.said.Version = me.recRaw.n + 1
	raw := m.said.sign(m.net, m.key)
	me.rec, _ = readRecord(raw)
	me.recRaw = hashed(raw, m.said.Version)
	e := entry{m.self, ofRecord}
	m.changed(e, now)
	for _, n := range m.near {
		if n.told { // else its digest is on its way, and says what it lacks
			n.owes[e] = struct{}{}
			n.wait(now)
		}
	}
}

// wait is after something was sent: it is sent again if nothing comes of it, a few
// times at the pace of the way, for it was lost, and then ever more slowly, for it
// may be that the two cannot agree.
func (n *neighbour) wait(now time.Time) {
	n.due = now.Add(min(max(2*n.rtt(), leastWait)<<min(max(n.tries-4, 0), 10), mostWait))
	n.tries++
}

// Next is when Due has something, if nothing is heard before; the zero time if
// it has not.
func (m *Map) Next(now time.Time) time.Time {
	at := m.sayAt
	for _, n := range m.near {
		if len(n.owes) > 0 {
			return now
		}
		if !n.due.IsZero() && (at.IsZero() || n.due.Before(at)) {
			at = n.due
		}
	}
	for id, i := range m.nodes {
		if i.cert.Can&Invited != 0 && !m.ended(id, now) {
			if end := i.cert.Until().Add(time.Second); at.IsZero() || end.Before(at) {
				at = end
			}
		}
	}
	return at
}

// Good is how many invitations are good still.
func (m *Map) Good(now time.Time) (n int) {
	for id, i := range m.nodes {
		if i.cert.Can&Invited != 0 && !m.ended(id, now) {
			n++
		}
	}
	return n
}

// Out is something to send to a neighbour, for its Hear.
type Out struct {
	To   ID
	Msgs []byte
}

// Due is what is to be sent now, each of no more bytes than there is room for on
// the way to its node.
func (m *Map) Due(now time.Time, roomTo func(ID) int) (out []Out) {
	m.tick(now)
	m.tidy(now)
	if !m.sayAt.IsZero() && !now.Before(m.sayAt) {
		m.say(now)
	}
	for id, n := range m.near {
		if n.due.After(now) && len(n.owes) == 0 {
			continue
		}
		var msgs []byte
		room := roomTo(id)
		put := func(msg []byte) {
			if len(msgs) > 0 && len(msgs)+2+len(msg) > room {
				out, msgs = append(out, Out{id, msgs}), nil
			}
			msgs = append(binary.BigEndian.AppendUint16(msgs, uint16(len(msg))), msg...)
		}
		shown := m.shown(id)
		if !n.due.IsZero() && !now.Before(n.due) {
			if i := slices.IndexFunc(m.past, func(c change) bool { return c.was == n.have }); i >= 0 {
				for _, c := range m.past[i:] {
					n.owes[c.what] = struct{}{}
				}
			} else {
				for _, l := range m.list(room-2, shown) {
					put(l)
				}
			}
			n.wait(now)
		}
		maps.DeleteFunc(n.owes, func(e entry, _ struct{}) bool { return !shown(e) })
		for _, raw := range m.messages(slices.Collect(maps.Keys(n.owes))) {
			put(raw)
		}
		clear(n.owes)
		if len(msgs) > 0 {
			out = append(out, Out{id, msgs})
		}
	}
	return out
}

// messages is those that entries name, of those there still are: who signs before who is
// signed for, and what a node says after it.
func (m *Map) messages(of []entry) (out [][]byte) {
	of = slices.DeleteFunc(of, func(e entry) bool { return m.held(e).raw == nil })
	record := func(e entry) int {
		if e.by == ofRecord {
			return 1
		}
		return 0
	}
	slices.SortFunc(of, func(a, b entry) int {
		return cmp.Or(cmp.Compare(record(a), record(b)), cmp.Compare(m.nodes[a.of].cert.Rank, m.nodes[b.of].cert.Rank), a.compare(b))
	})
	for _, e := range of {
		out = append(out, m.held(e).raw)
	}
	return out
}

// All is everything the map holds, as Add takes it.
func (m *Map) All() [][]byte { return m.messages(m.entries(all)) }

// list is what this node holds, in as many messages as it takes: each says of
// all there is between two entries what it has.
func (m *Map) list(room int, shown func(entry) bool) (out [][]byte) {
	all, most := m.entries(shown), max((room-1-2*16)/lineLen, 2)
	lo := entry{}
	for {
		n, hi := min(len(all), most), entry{ofRecord, ofRecord}
		if n < len(all) {
			hi = all[n-1]
		}
		b := []byte{kindList}
		for _, e := range []entry{lo, hi} {
			b = append(append(b, e.of[:]...), e.by[:]...)
		}
		for _, e := range all[:n] {
			b = m.line(b, e)
		}
		out = append(out, b)
		if n == len(all) {
			return out
		}
		all, lo = all[n-1:], hi // which is in both
	}
}

// Way is how the way from one node to another is, by the word of the one, and
// where that does not know the round trip, as the end that did not make the session
// may not, by the other's.
func (m *Map) Way(from, to ID) (Link, bool) {
	l, ok := m.word(from, to)
	if back, said := m.word(to, from); ok && said && l.RTT == 0 {
		l.RTT = back.RTT
	}
	return l, ok
}

func (m *Map) word(from, to ID) (Link, bool) {
	if n := m.nodes[from]; n != nil {
		if i := slices.IndexFunc(n.rec.Links, func(l Link) bool { return l.To == to }); i >= 0 {
			return n.rec.Links[i], true
		}
	}
	return Link{}, false
}

// Name is what a node is called.
func (m *Map) Name(id ID) string {
	if n := m.nodes[id]; n != nil {
		return n.cert.Name
	}
	return id.String()
}

// Shared is the key of a session with a node (Key.Shared), nil if it is none, or none that this
// one has to do with. One that has yet to come in is not known by its own key: it calls as its
// invitation.
func (m *Map) Shared(id ID) []byte {
	n := m.nodes[id]
	if n == nil || n.cert.Can&Revoked != 0 || m.door == nil && !m.deal(m.nodes[m.self], n) {
		return nil
	}
	return m.pair(n)
}

func (m *Map) pair(n *node) []byte {
	if n.shared == nil {
		k := m.key
		if m.door != nil {
			k = m.door.key
		}
		n.shared, _ = k.shared(m.net, n.id, n.cert.Key.Agree) // no key a machine makes fails
	}
	return n.shared
}

// outFor is how long one that was put out is told so, if it was not there to hear it; and outMost
// how many are, the last of them: each has a key here.
const (
	outFor  = 60 * 24 * time.Hour
	outMost = 100
)

// Outs is the keys of sessions with those that were put out, with somebody else's machines that
// have what they are given elsewhere now, and with invitations that are good no longer. On these
// they hear that and nothing else (shown), while they may not have.
func (m *Map) Outs(now time.Time) map[ID][]byte {
	out := map[ID][]byte{}
	if m.door != nil {
		return out
	}
	var all []*node
	for id, n := range m.nodes {
		elsewhere := n.guest() && n.cert.Can&Invited == 0 && !m.deal(m.nodes[m.self], n)
		if id != m.self && (n.cert.Can&Revoked != 0 || elsewhere || m.ended(id, now)) && now.Sub(time.Unix(int64(n.cert.Serial), 0)) < outFor {
			all = append(all, n)
		}
	}
	slices.SortFunc(all, func(a, b *node) int {
		return cmp.Or(cmp.Compare(b.cert.Serial, a.cert.Serial), bytes.Compare(a.id[:], b.id[:]))
	})
	for _, n := range all[:min(len(all), outMost)] {
		out[n.id] = m.pair(n)
	}
	return out
}

// Late says that this machine has come by a line that is good no longer.
func (m *Map) Late(now time.Time) bool {
	if m.door == nil || m.nodes[m.self] == nil || m.nodes[m.self].in {
		return false
	}
	i := m.nodes[m.door.key.Public().ID()]
	return i != nil && i.in && (i.cert.Can&Revoked != 0 || now.After(i.cert.Until()))
}

// Knows says whether a node and this one deal with each other as who they are, and not by an
// invitation of either, or for the one to hear that it is out.
func (m *Map) Knows(id ID) bool {
	n, me := m.nodes[id], m.nodes[m.self]
	return n != nil && me != nil && m.door == nil && (n.cert.Can&(Invited|Revoked)|me.cert.Can&Revoked) == 0 && m.deal(me, n)
}

// Node is what the map has of one.
type Node struct {
	ID   ID
	Cert Cert
	Said Record     // Version 0: it has yet to speak
	In   netip.Addr // its address inside (Inside)
}

// Node is what the map has of one node.
func (m *Map) Node(id ID) Node {
	n := m.nodes[id]
	if n == nil {
		return Node{ID: id}
	}
	return Node{ID: id, Cert: n.cert, Said: n.rec, In: m.Inside(id)}
}

// Nodes is every node there is, by name.
func (m *Map) Nodes() []Node { return m.those(func(n *node) bool { return n.cert.Can&Invited == 0 }) }

// Invitations is those that are good still. Each is a node to the ones its machine calls.
func (m *Map) Invitations(now time.Time) []Node {
	return m.those(func(n *node) bool { return n.cert.Can&(Invited|Revoked) == Invited && !m.ended(n.id, now) })
}

func (m *Map) those(is func(*node) bool) (out []Node) {
	for _, n := range m.nodes {
		if is(n) {
			out = append(out, m.Node(n.id))
		}
	}
	slices.SortFunc(out, func(a, b Node) int {
		return cmp.Or(cmp.Compare(a.Cert.Name, b.Cert.Name), bytes.Compare(a.ID[:], b.ID[:]))
	})
	return out
}
