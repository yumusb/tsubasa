// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	mrand "math/rand/v2"
	"net"
	"slices"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/netstack"
)

// What two nodes have open to one another.
//
// Between two nodes there are streams and nothing else, each opened by the one for
// something the other has (asked.go), and all on one stream connection: the talk of the
// two. It is of no session. It goes on whichever the two speak on (neighbour.spoken),
// and on the next when that one is let go or falls silent; so what is open stays so
// while a machine changes its way, its network, or sleeps the night through.
//
// Each of the two draws a number, its half of the talk's name, and says it with the
// digest of its map (link.SayHave): the talk is the one that both halves name, and
// either may begin to use it. A node that has started anew draws another half. The other
// hears it, and what it had open with the one before ends at once, and not when
// somebody has waited long enough: nothing there knows of it any more. One that stops
// ends the talk, and there is none until it is back with another half; who opens
// something to it meanwhile waits for that.
//
// By way of one node alone (NodeExit) the two have a talk of its own beside, on a
// session that goes no other way. Its name is the maker's to give, and has of the half
// that the maker has at the time what tells it from one of before; the other takes it up
// as it hears it. With either half gone all of it is over, that one too.
type talk struct {
	x     *Mesh
	with  mesh.ID
	token uint32
	half  uint32 // the other's as it was when this began; 0: it was not known yet
	made  bool   // beside the other, and by this end
	conn  *rstream.Conn
	on    atomic.Pointer[nodeSession] // nil: they have none at the moment
	path  streamPaths                 // the connection's own, and so is room
	room  []byte

	// Of one that goes on in another program (Mesh.goOn): a datagram's overhead as it was, and
	// what the path carried, at which its next session begins.
	overhead int
	knew     *cc.Resume
	began    atomic.Bool

	up, down atomic.Uint64
	carried  atomic.Uint64 // the bytes of what is open, without what repairs them (rstream.Config.Carried)
}

// aTalk is set in the token of every talk, as in a client's (Client.streamConn), and
// besideIt in that of one beside the talk of the two.
const (
	aTalk    uint32 = 1 << 31
	besideIt uint32 = 1 << 30
)

// tokenOf is a token of these bits: the last byte is never 0, for it names the talk
// alone, most of the time (link.tokens).
func tokenOf(bits uint32) uint32 {
	return aTalk | bits&^(aTalk|besideIt|0xff) | 1 + (bits&0xff)%255
}

// besideOf is the token of a talk that the one whose half this is makes beside the
// other, and isOf whether one is.
func besideOf(half uint32) uint32 {
	return tokenOf(half&0x3fff<<16|drawHalf()&0xffff) | besideIt
}

func isOf(token, half uint32) bool { return token>>16&0x3fff == half&0x3fff }

// named is the token of the talk whose name has these halves, first that of the node
// with the lower ID.
func named(lower, higher uint32) uint32 {
	h := sha256.Sum256(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, lower), higher))
	return tokenOf(binary.BigEndian.Uint32(h[:]))
}

func drawHalf() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

// half is this node's half of the name of its talk with another (mu).
func (x *Mesh) half(with mesh.ID) uint32 {
	h, ok := x.halves[with]
	if !ok {
		h = drawHalf()
		x.halves[with] = h
	}
	return h
}

// talksOn has the talk with a node, whose half of its name is theirs, go on s (mu).
func (x *Mesh) talksOn(with mesh.ID, theirs uint32, s *nodeSession) {
	if over, is := x.over[with]; x.leaving || is && over == theirs || !x.m.Knows(with) {
		return
	}
	delete(x.over, with)
	me := x.m.Self()
	first := bytes.Compare(me[:], with[:]) < 0
	name := named(theirs, x.half(with))
	if first {
		name = named(x.half(with), theirs)
	}
	t := x.talks[with]
	if t == nil || t.token != name {
		x.forget(with, func(t *talk) bool {
			if !t.made {
				return !isOf(t.token, theirs)
			}
			if t.half == 0 {
				t.half = theirs // by way of another it had begun before the two had spoken
			}
			return t.half != theirs
		}, false)
		t = x.newTalk(with, name, first, s)
		t.half = theirs
		x.talks[with] = t
		x.index()
	}
	t.goOn(s)
}

// forget ends the talk with a node, and what is beside it if over says so: the other end
// knows nothing of them, or if told, hears it (mu).
func (x *Mesh) forget(with mesh.ID, over func(beside *talk) bool, told bool) {
	end := (*rstream.Conn).Drop
	if told {
		end = (*rstream.Conn).Close
	}
	had := len(x.talks) + len(x.beside)
	if t := x.talks[with]; t != nil {
		end(t.conn)
		delete(x.talks, with)
	}
	for k, t := range x.beside {
		if k.with == with && over(t) {
			end(t.conn)
			delete(x.beside, k)
		}
	}
	if len(x.talks)+len(x.beside) != had {
		x.index()
	}
}

func all(*talk) bool { return true }

// lessens looks whether a node may have less here than it might. What it has open was looked up
// as it was opened (asked), and is over then: the two begin their talk anew, by another half (mu).
func (x *Mesh) lessens(c mesh.Cert, now time.Time) {
	id, me := c.Key.ID(), x.m.Self()
	was, is := x.may[id]
	x.may[id] = c
	const has = mesh.Open | mesh.Leave | mesh.Manage // the rest is what others have of it
	if !is || was.Can&^c.Can&has == 0 && !slices.ContainsFunc(was.Only, func(g mesh.Grant) bool { return g.Of == me && !slices.Contains(c.Only, g) }) {
		return
	}
	x.forget(id, all, false) // the other hears of it by the half
	delete(x.halves, id)
	if n := x.near[id]; n != nil {
		n.told = false
		x.have(id, n.spoken(), now)
	}
}

type talkKey struct {
	with  mesh.ID
	token uint32
}

// index is the talks as what arrives is looked up in them (mu).
func (x *Mesh) index() {
	all := maps.Clone(x.beside)
	for id, t := range x.talks {
		all[talkKey{id, t.token}] = t
	}
	x.heardOn.Store(&all)
}

// newTalk begins one. first: of the two this is the end that numbers its streams as a
// client does (rstream.Config.Client).
func (x *Mesh) newTalk(with mesh.ID, token uint32, first bool, on *nodeSession) *talk {
	t := &talk{x: x, with: with, token: token, made: first && token&besideIt != 0}
	t.on.Store(on)
	cfg := t.config(first)
	cfg.Overhead, _ = on.link.StreamOverhead()
	t.begin(rstream.New(cfg))
	return t
}

func (t *talk) config(first bool) rstream.Config {
	x, token := t.x, t.token
	idle := time.Duration(0)
	if token&besideIt != 0 && !first {
		idle = streamIdle // its maker lets go of it without a word, if that is lost
	}
	return rstream.Config{
		Client:    first,
		Send:      t.send,
		Datagrams: t.sendDatagrams,
		SendBatch: t.sendAll,
		Tells:     true,
		MaxPacket: func() int {
			if s := t.on.Load(); s != nil {
				return s.link.MaxStreamPayload(token)
			}
			return 0
		},
		Owed: func() int {
			if s := t.on.Load(); s != nil {
				return s.link.Owed()
			}
			return 0
		},
		Paths: func(room []rstream.Path) ([]rstream.Path, int) {
			var l *link.Link
			if s := t.on.Load(); s != nil {
				l = s.link
			}
			return t.path.of(l, room)
		},
		Reporting: func(path uint8, again bool) {
			if s := t.on.Load(); s != nil {
				s.link.ReportNow(path, again)
			}
		},
		Reads312:     func() bool { return true }, // there is no older node
		Reserve:      x.reserve(t),
		TailRepair:   !x.cfg.NoTailRepair,
		StreamWindow: x.cfg.StreamWindow,
		ConnWindow:   x.cfg.ConnWindow,
		SendBuffer:   x.cfg.StreamSendBuffer,
		IdleTimeout:  idle,
		Heard: func() (at time.Time) {
			if s := t.on.Load(); s != nil {
				at = s.link.HeardAt()
			}
			return at
		},
		Carried: &t.carried,
		Logf:    x.cfg.logf,
	}
}

func (t *talk) begin(conn *rstream.Conn) {
	x := t.x
	t.conn = conn
	t.path.conn.Store(conn)
	traceStream(x.cfg.logf, fmt.Sprintf("with node %v", t.with), conn)
	go func() {
		for {
			s, err := t.conn.Accept(context.Background())
			if err != nil {
				return
			}
			go x.asked(t.with, s)
		}
	}()
	go func() {
		<-t.conn.Ended()
		t.path.over()
		x.ended(t)
	}()
	x.talking.Tell()
}

// endBeside ends the talks beside that this end made, for what they are for is in this program
// and goes on nowhere, and has none begin any more. The far ends are told while there are the
// sessions to tell them by.
func (x *Mesh) endBeside() {
	x.mu.Lock()
	x.leaving = true
	all := *x.heardOn.Load()
	x.mu.Unlock()
	for _, t := range all {
		if t.made {
			t.conn.Close()
		}
	}
	for _, t := range all {
		if t.made {
			<-t.conn.Ended()
		}
	}
}

// holds adds the talks to what a server stands still with (hold.go).
func (x *Mesh) holds(h *Held, conns map[*rstream.Conn]*heldConn) {
	x.mu.Lock()
	defer x.mu.Unlock()
	h.Halves, h.Over = maps.Clone(x.halves), maps.Clone(x.over)
	for _, t := range *x.heardOn.Load() {
		if t.made {
			continue
		}
		c := &heldConn{Node: t.with, Half: t.half, Token: t.token, Overhead: t.overhead}
		if s := t.on.Load(); s != nil {
			c.Overhead, _ = s.link.StreamOverhead()
		}
		c.Rate = t.knew
		st, _ := t.conn.Measured()
		if r, ok := measuredOf(st); ok {
			c.Rate = &r
		}
		conns[t.conn] = c
	}
}

// ownAgain takes up a connection to one of this machine's own ports; nil if that cannot be.
func (x *Mesh) ownAgain(k netstack.Kept) net.Conn {
	e := x.engine.Load()
	if e == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(x.ctx, time.Second)
	defer cancel()
	c, err := e.GoOn(ctx, k)
	if err != nil {
		x.cfg.logf("a connection to %v does not go on: %v", k.To, err)
		return nil
	}
	return c
}

// goOn takes up the talks that the one before stood still with. They have the names they
// had, for the halves stay, and wait for a session.
func (x *Mesh) goOn(h *Held, socks []net.Conn) {
	x.mu.Lock()
	defer x.mu.Unlock()
	maps.Copy(x.halves, h.Halves)
	maps.Copy(x.over, h.Over)
	me := x.m.Self()
	for i := range h.Conns {
		c := &h.Conns[i]
		if c.PSK != nil {
			continue
		}
		if !x.m.Knows(c.Node) {
			c.cut(socks)
			continue
		}
		t := &talk{x: x, with: c.Node, token: c.Token, half: c.Half, overhead: c.Overhead}
		t.knew = c.Rate
		beside := c.Token&besideIt != 0
		cfg := t.config(!beside && bytes.Compare(me[:], c.Node[:]) < 0)
		cfg.Overhead = c.Overhead
		conn, open := rstream.Thaw(cfg, c.Conn)
		t.begin(conn)
		if beside {
			x.beside[talkKey{c.Node, c.Token}] = t
		} else {
			x.talks[c.Node] = t
		}
		x.server.rejoin(c, open, socks, func(str *rstream.Stream) someDatagrams { return &datagrams{s: str, n: byte(mrand.IntN(256))} }, // no piece of it is taken for one of a datagram before
			func(str *rstream.Stream) { x.asked(c.Node, str) })
	}
	x.index()
}

// ended is after a talk is over. If the two are still to talk it is by another name, for
// the other end may have what was open in this one still: with another half of its own if
// that ended it, and else of this one's.
func (x *Mesh) ended(t *talk) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if k := (talkKey{t.with, t.token}); x.beside[k] == t {
		delete(x.beside, k)
		x.index()
	}
	if x.talks[t.with] != t {
		return
	}
	if x.leaving { // it may go on in another program, by the name it has, and so may those beside it
		delete(x.talks, t.with)
		return
	}
	x.forget(t.with, all, false)
	if t.conn.EndedThere() { // what had it has ended, or begins anew, and with it every session of the two
		x.over[t.with] = t.half
		if n := x.near[t.with]; n != nil {
			for _, s := range n.on {
				s.link.Over()
			}
		}
		return
	}
	x.halves[t.with] = drawHalf()
	if n := x.near[t.with]; n != nil {
		n.told = false
		x.have(t.with, n.spoken(), time.Now())
		x.news.Tell()
	}
}

// goOn has the talk go on s, or nil for as long as there is no session. What was on its
// way on one that fell silent is sent again.
func (t *talk) goOn(s *nodeSession) {
	if s != nil && s.client != nil {
		s.client.talk.Store(t)
	}
	was := t.on.Swap(s)
	if was == nil && s != nil && t.knew != nil && !t.began.Swap(true) {
		s.link.Account(0).Resume(*t.knew)
	}
	switch {
	case s == was || s == nil:
		return
	case was == nil || was.link.Silent():
		t.conn.Astray()
	default:
		t.conn.Ping()
	}
	t.x.talking.Tell()
}

func (t *talk) send(path uint8, p []byte, filler bool) error {
	s := t.on.Load()
	if s == nil {
		return ErrNoStreams
	}
	w, err := s.link.AppendStream(t.room[:0], path, t.token, p, filler, time.Now())
	if err != nil {
		return err
	}
	t.room = w
	t.up.Add(uint64(len(p)))
	s.send(w)
	return nil
}

func (t *talk) sendDatagrams(stream uint64, ps [][]byte) bool {
	s := t.on.Load()
	if s == nil {
		return true // there is no way to it
	}
	if s.datagrams != nil {
		if !s.datagrams(t.token, stream, ps) {
			return false
		}
	} else {
		for _, p := range ps {
			wires, ok := t.x.cfg.datagramOf(s.link, t.token, stream, p)
			if !ok {
				return false
			}
			for _, w := range wires {
				s.send(w)
			}
		}
	}
	for _, p := range ps {
		t.up.Add(uint64(len(p)))
	}
	return true
}

// sendAll is rstream.Config.SendBatch. It may be called beside send.
func (t *talk) sendAll(path uint8, pkts [][]byte, filler []bool) error {
	s := t.on.Load()
	if s == nil {
		return ErrNoStreams
	}
	for _, p := range pkts {
		t.up.Add(uint64(len(p)))
	}
	if s.batch != nil {
		return s.batch(path, t.token, pkts, filler)
	}
	room := batchRoom.Get().(*[64][2048]byte)
	defer batchRoom.Put(room)
	var first error
	for i, p := range pkts {
		w, err := s.link.AppendStream(room[0][:0], path, t.token, p, filler[i], time.Now())
		if err != nil {
			first = errors.Join(first, err)
			continue
		}
		s.send(w)
	}
	return first
}

// said takes a stream packet that came from a node on a session with it.
func (x *Mesh) said(from mesh.ID, ev link.Event, on func() *nodeSession) {
	t := (*x.heardOn.Load())[talkKey{from, ev.Token}]
	if t == nil {
		if ev.Token&besideIt == 0 || on == nil || rstream.IsFarewell(ev.Data) {
			return // of a talk that is over, or whose name this end has yet to hear
		}
		if t = x.joins(from, ev.Token, on()); t == nil {
			return
		}
	}
	if ev.Token&besideIt != 0 && on != nil {
		if s := on(); t.on.Load() != s {
			t.goOn(s) // its maker is on another session now
		}
	}
	t.down.Add(uint64(len(ev.Data)))
	t.conn.ReceiveOn(ev.Path, ev.Data)
}

// saidDatagram takes a stream's datagram that came as a packet (datagramPacket). The first of a
// talk beside may be there before anything else of it.
func (x *Mesh) saidDatagram(from mesh.ID, token uint32, stream uint64, p []byte, on func() *nodeSession) {
	t := (*x.heardOn.Load())[talkKey{from, token}]
	if t == nil && token&besideIt != 0 && on != nil {
		t = x.joins(from, token, on())
	}
	if t != nil {
		t.down.Add(uint64(len(p)))
		t.conn.Datagram(stream, p)
	}
}

// joins takes up a talk that a node has begun beside the one the two have.
func (x *Mesh) joins(with mesh.ID, token uint32, s *nodeSession) *talk {
	x.mu.Lock()
	defer x.mu.Unlock()
	k := talkKey{with, token}
	if t := x.beside[k]; t != nil {
		return t
	}
	if x.leaving || !x.m.Knows(with) {
		return nil
	}
	t := x.newTalk(with, token, false, s)
	x.beside[k] = t
	x.index()
	return t
}

// closeTalks ends every talk, and returns once the other ends have been told. No other
// begins.
func (x *Mesh) closeTalks() {
	x.mu.Lock()
	x.leaving = true
	all := *x.heardOn.Load()
	x.mu.Unlock()
	for _, t := range all {
		t.conn.Close()
	}
	for _, t := range all {
		<-t.conn.Ended()
	}
}

// Open opens a stream to a node for something it has (asked.go). It waits, for as long
// as ctx lasts, for a session if there is none, and not for the answer: what is written
// goes with the request, and what cannot be had shows as a reset.
func (x *Mesh) Open(ctx context.Context, to mesh.ID, what string) (net.Conn, error) {
	for {
		told := x.talking.Next()
		x.mu.Lock()
		t, name := x.talks[to], x.m.Name(to)
		x.mu.Unlock()
		if t != nil && t.on.Load() != nil {
			if s, err := t.conn.Open(what); err == nil {
				return s, nil
			}
		}
		select {
		case <-told:
		case <-ctx.Done():
			return nil, fmt.Errorf("node %s: there is no way to it: %w", name, ctx.Err())
		}
	}
}

// reserve holds what goes to a node to this machine's MaxRate, on the line its other
// stream connections share.
func (x *Mesh) reserve(t *talk) func(int) time.Time {
	s := x.server
	if s == nil || s.cfg.MaxRate <= 0 {
		return nil
	}
	return func(n int) time.Time {
		if on := t.on.Load(); on != nil {
			_, over := on.link.StreamOverhead()
			n += over
		}
		return s.line().take(n)
	}
}
