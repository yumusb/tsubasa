// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	mrand "math/rand/v2"
	"net"
	"slices"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/link"
)

// Under the QUIC look a flow is a browser's connection, and lives as one does (Chrome 159's, 158
// of them):
//
//   - something open in it, a request not answered yet: it says something once nothing has
//     crossed it for 27 s;
//   - nothing open: it is over 29 s after the last packet, and nobody says so;
//   - the browser wants something of the site again: another flow, from a port of its own, with
//     a hello that offers the ticket the site gave it, and with the request behind the hello.
//
// The session goes on meanwhile at both ends, with all that was measured of its paths: only its
// flows end. A client may let them only if it knows what is open in the session (Config.Rests)
// and the server knows a flow that comes back (crypto.CapBack).

var ( // tests shorten them
	flowSays = 27 * time.Second // a flow with something open says something after so long a silence
	flowOver = 29 * time.Second // and one with nothing open is over
)

const (
	keptFor = 24 * time.Hour // the session of a client that comes back, after it was last heard from and where there is room (makeRoom)
	keysFor = 24 * time.Hour // how old a session gets before a hop makes a new one, and not new flows (hopLoop)
)

// movement is where a path's packets come from now against where they did.
type movement int

const (
	stayed    movement = iota
	movedNear          // another port
	movedFar           // another address
)

// resting reports whether the session's flows are over: nothing sent there gets to the client,
// which will be back by another. (A little past flowOver: its last packet was some time on its way.)
func (ss *serverSession) resting() bool {
	return ss.comesBack && time.Since(ss.heardAt()) > flowOver+flowOver/16
}

// cameBack notes that the flow from addr is one come back, of the path.
func (ss *serverSession) cameBack(path uint8, addr *net.UDPAddr) {
	if from := addr.AddrPort(); int(path) < len(ss.back) {
		ss.back[path].Store(&from)
	}
}

// has reports whether the session named is here, for a flow that comes back to it under the
// key at a place in the ring.
func (s *Server) has(key int, sid uint32) bool {
	return s.session(sid, worn{key: s.keys.list()[key], as: looking}) != nil
}

// forgetResting ends the half of the sessions at rest that have been for the longest, and says how
// many that was.
func (s *Server) forgetResting() int {
	s.mu.Lock()
	var all []*serverSession
	for _, ss := range s.sessions {
		if ss.resting() {
			all = append(all, ss)
		}
	}
	slices.SortFunc(all, func(a, b *serverSession) int { return a.heardAt().Compare(b.heardAt()) })
	all = all[:(len(all)+1)/2]
	for _, ss := range all {
		delete(s.sessions, ss.link.ID())
	}
	s.mu.Unlock()
	for _, ss := range all {
		s.closeSession(ss)
	}
	return len(all)
}

// packetsOpen is how long an exchange of datagrams that go as packets counts as open: as long as
// a translator at the far end lets an answer in.
const packetsOpen = 2 * time.Minute

func (c *Client) exchanging() bool {
	return time.Now().UnixNano()-c.packets.Load() < int64(packetsOpen)
}

// tcpSays is after how long a silence a browser's system asks whether a connection is there still. The
// browser itself says nothing on one at rest and does not end it either, as captured: the site does,
// after 240 s or more.
const tcpSays = 45 * time.Second

// beat is how long a silence the next keepalive ends.
func (c *Client) beat() time.Duration {
	switch own := c.keepalive >= 15*time.Second; { // the default, and not one a short-lived translator needs
	case own && c.cfg.lookQUIC():
		return flowSays
	case own && c.cfg.lookSegments():
		return tcpSays
	}
	return jittered(c.keepalive)
}

// streamBeat is the same for the pings of open streams, 0 for none: the session's keepalives do
// for a server that counts them.
func (c *Client) streamBeat() time.Duration {
	if l := c.currentLink(); c.keepalive > 0 && l != nil && l.PeerAnnounced(crypto.CapBack) {
		return 0
	}
	return time.Duration((0.7 + 0.3*mrand.Float64()) * float64(streamKeepalive))
}

// heardAt is when the server was last heard from.
func (c *Client) heardAt() (at time.Time) {
	if l := c.currentLink(); l != nil {
		at = l.HeardAt()
	}
	return at
}

// mayRest reports whether nothing is open in the session l, and its flows may end.
func (c *Client) mayRest(l *link.Link) bool {
	if l == nil || !c.cfg.Rests || len(c.flows()) == 0 || !l.Has(crypto.CapBack|crypto.CapStream) || c.exchanging() {
		return false
	}
	c.streamMu.Lock()
	cs := c.streams
	c.streamMu.Unlock()
	return cs == nil || cs.conn.Streams() == 0
}

// flows is the session's, if they are such as end and come back; nil if not.
func (c *Client) flows() []*lookFlow {
	if !c.cfg.lookQUIC() {
		return nil
	}
	c.mu.Lock()
	mw, _ := c.tun.(*multiWire)
	c.mu.Unlock()
	if mw == nil {
		return nil
	}
	return *mw.looks.Load()
}

// behindHello reports whether what goes out now goes behind a hello, where a packet has less
// room: all the flows are over, or one that has come back has no answer yet.
func (c *Client) behindHello() bool {
	all := c.flows()
	over := 0
	for _, f := range all {
		if f.waiting.Load() {
			return true
		}
		if f.over() {
			over++
		}
	}
	return over > 0 && over == len(all)
}

// enoughForAll is how much crosses a session, some of whose flows are over, before those come
// back as well: more than a page's requests and the beginnings of their answers.
const enoughForAll = 100 << 10

// tendFlows has the session's flows come back. After a rest that ended them all each does with the
// first that streams put there, and streams choose. Once one answers they go by those there are
// (link.FlowsEnd), and the others are left until there is something for them to carry.
func (c *Client) tendFlows(l *link.Link) {
	if l == nil || c.cfg.paths() == 1 {
		return
	}
	all := c.flows()
	var over []*lookFlow
	for _, f := range all {
		if f.over() {
			over = append(over, f)
		}
	}
	crossed := c.up.Load() + c.down.Load()
	switch {
	case len(over) == 0:
		c.ended.Store(0)
	case len(over) == len(all) || c.behindHello():
		c.ended.Store(crossed)
	case !c.ended.CompareAndSwap(0, crossed) && crossed-c.ended.Load() > enoughForAll:
		c.ended.Store(crossed)
		go func() {
			for _, f := range over {
				time.Sleep(mrand.N(furtherWithin))
				f.wake()
			}
		}()
	}
}

// resting reports whether the session's flows are over, and what goes out next comes back by
// another.
func (c *Client) resting() bool { return len(c.flows()) > 0 && c.restsIn() <= 0 }

// restsIn is how long until they are, if nothing crosses them.
func (c *Client) restsIn() (left time.Duration) {
	for _, f := range c.flows() {
		left = max(left, f.left())
	}
	return left
}

// endFlows has what goes out next open flows of its own, in a session that is not too old for
// that.
func (c *Client) endFlows() bool {
	c.mu.Lock()
	made := c.lastHS
	c.mu.Unlock()
	all := c.flows()
	if len(all) == 0 || time.Since(made) > keysFor {
		return false
	}
	for _, f := range all {
		f.end()
	}
	return true
}

// newFlow reports whether a flow of the session's was opened within d, or the next will be by
// what goes out next.
func (c *Client) newFlow(d time.Duration) bool {
	all := c.flows()
	return len(all) > 0 && (c.resting() || slices.ContainsFunc(all, func(f *lookFlow) bool { return time.Now().UnixNano()-f.born.Load() < int64(d) }))
}

// moveFlows has the session go on from the address this machine now sends from: by new flows, the
// first of them at once if anything is open.
func (c *Client) moveFlows() bool {
	l := c.currentLink()
	if !c.endFlows() {
		return false
	}
	for _, f := range c.flows() {
		l.PathElsewhere(f.path)
	}
	if !c.mayRest(l) {
		c.mu.Lock()
		tun := c.tun
		c.mu.Unlock()
		tellTo(tun, l.Keepalive())
		c.sendAgain()
	}
	return true
}

// restStreams ends the stream connection of a session at rest: what is asked for after it goes by
// another, which a server that has begun anew takes as well.
func (c *Client) restStreams() {
	c.streamMu.Lock()
	defer c.streamMu.Unlock()
	if cs := c.streams; cs != nil && cs.conn.Streams() == 0 {
		c.streams = nil
		cs.conn.Drop()
	}
}

// lost makes a new session in place of l, which the server does not have any more.
func (c *Client) lost(l *link.Link) {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	if c.currentLink() != l {
		return // there is another already
	}
	c.cfg.logf("the server has not kept session %d: a new one", l.ID())
	if err := c.handshake(); err != nil { // however new the one that is gone (reconnect)
		c.cfg.logf("reconnect: %v", err)
	}
	c.sendAgain()
}

// sendAgain has streams send again what is on its way.
func (c *Client) sendAgain() {
	c.streamMu.Lock()
	defer c.streamMu.Unlock()
	if c.streams != nil {
		c.streams.conn.Astray()
	}
}
