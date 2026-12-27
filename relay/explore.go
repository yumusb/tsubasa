// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/news"
)

// A client of a server that listens on several ports looks for better flows.
//
// A flow's way through the network is drawn by the routers on it from its addresses and both
// its ports, and drawn again, by other routers, for the way back. So how good it is, each way,
// is not known until it has been tried, and says nothing of its ports with other partners.
//
// The client asks the server for its ports, and with more than one to draw from keeps, beside
// the flows that carry traffic, one on trial: a new socket, to a port drawn. Both ends measure
// their own way of it (link.PathProbes), and each carries its traffic on the best few flows it
// has (link.Carry), which need not be those the other end uses. A trial that either end takes
// up is kept; one that neither does is drawn again, as is any flow that has come to carry
// nothing. A flow in use is never touched.
//
// The next draw is as likely to be the best of all as any before it was, so the wait before a
// trial grows with the trials made: first (trialPace), twice that, and so on up to most. When a
// flow in use dies the count begins again.
//
// Each further address of the server (Config.Also) has a flow from the start, kept measured
// whether it carries or not, for links of their own have queues of their own; and a trial draws
// from all the addresses and ports together.
type explorer struct {
	said atomic.Pointer[portsSaid] // the server's answer, from the loop that reads the wire
	told news.News                 // and word of it to exploreLoop

	trialPace // as the client started

	// The rest is exploreLoop's own.
	l *link.Link // the session it is about

	places  map[uint8]netip.AddrPort // where each drawn flow goes (placeOf)
	dead    map[netip.AddrPort]bool  // where a flow has died, and none since has been heard on
	kept    map[uint8]bool           // the flows held for the address they go to, and whether that is one's (Config.one)
	seen    time.Time                // the last look while traffic crossed: time without any does not count
	trial   uint8                    // the path on trial, 0 for none
	began   time.Time                // when its trial began
	judged  time.Time                // when both ends had measured it; zero until then
	next    time.Time                // when the next trial may begin
	inUse   int                      // flows in use at the last look
	draws   int                      // trials made since the count last began: what the wait goes by
	adopted int                      // trials taken up, for the log
	tried   int                      // trials made, for the log

	asked  uint8     // the path that is to go straight to a node, and is not answered yet; 0: none (goStraight)
	asking *asks     // since when that has been tried
	askAt  time.Time // and when it is next
}

// wait is how long after one trial the next begins.
func (e *explorer) wait() time.Duration {
	return min(time.Duration(e.draws+1)*e.first, e.most)
}

// trialPace is how a client tries flows. Each takes tryPace as it is when it
// starts: the tests, which cannot wait as a session can, set it for the clients
// they make, while one of the test before may still be stopping.
type trialPace struct {
	first  time.Duration // before the first trial; before the n-th, n times this
	most   time.Duration // and at most
	every  time.Duration // how often the flows are looked at, while something crosses
	settle time.Duration // how long a trial that both ends have measured is given to be taken up
	pick   func(int) int // which of so many places a trial draws
}

var tryPace = trialPace{first: 4 * time.Second, most: 10 * time.Minute, every: time.Second, settle: 3 * time.Second, pick: rand.IntN}

const (
	tryFor  = 40 * time.Second // a trial not judged by then, of time with traffic, is taken for not wanted
	leftFor = 30 * time.Second // and one it came on within this, one the peer has left and may come back to: not drawn again yet
)

// portsSaid is a server's ports as it gave them on a session.
type portsSaid struct {
	l     *link.Link
	ports []uint16
}

// heard takes the server's answer.
func (e *explorer) heard(l *link.Link, ports []uint16) {
	e.said.Store(&portsSaid{l: l, ports: ports})
	e.told.Tell()
}

// exploreLoop asks each session's server for its ports and, given several,
// tries flows on them for as long as the session lives.
func (c *Client) exploreLoop(ctx context.Context) {
	var on *link.Link
	for {
		changed := c.changed.Next()
		c.mu.Lock()
		l, tun := c.link, c.tun
		c.mu.Unlock()
		var news, told <-chan struct{}
		again := time.After(c.exp.every) // a session just made is given as long first
		mw, ok := tun.(*multiWire)
		if l == on || c.cfg.straight != nil {
			news, told = l.PathNews(), c.exp.told.Next()
		}
		if l == on {
			if ok {
				c.explore(l, mw)
			} else {
				c.askPorts(l, tun)
			}
			if !l.Busy() {
				again = nil // nothing is measured, and there is nothing new to see
			}
		}
		if ok && c.cfg.straight != nil {
			if at := c.goStraight(l, mw, time.Now()); !at.IsZero() && (again == nil || time.Until(at) < c.exp.every) {
				again = time.After(time.Until(at))
			}
		}
		on = l
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-told:
		case <-news:
		case <-again:
		}
	}
}

// askPorts asks for the server's ports on a session whose flows are not tried
// (a carried one's): the next handshake may need them (dialports.go).
func (c *Client) askPorts(l *link.Link, tun wireConn) {
	e := &c.exp
	if e.l != l {
		e.l = l
		e.places, e.dead = make(map[uint8]netip.AddrPort), make(map[netip.AddrPort]bool)
	}
	if said := e.said.Load(); said == nil || said.l != l {
		tellTo(tun, l.EncodePortsAsk(c.carryOf(tun))) // once: the link says it again until the server has it
	}
}

// carryOf is what the server is told of how many paths of tun may carry traffic: with
// flows that are tried, what tellCarry says.
func (c *Client) carryOf(tun wireConn) int {
	if _, ok := tun.(*multiWire); ok {
		return c.cfg.paths() | int(c.carryBits.Load())
	}
	return 1
}

// tellCarry tells the server how many paths may carry traffic, with what goes
// beside that number (link.CarryAlone, CarryFew), bit among it being on now or
// off. Once: the link says it again until the server has it.
func (c *Client) tellCarry(l *link.Link, mw *multiWire, bit int32, on bool) {
	if on {
		c.carryBits.Or(bit)
	} else {
		c.carryBits.And(^bit)
	}
	tellTo(mw, l.EncodePortsAsk(c.carryOf(mw)))
}

// explore is one look at a session's flows.
func (c *Client) explore(l *link.Link, mw *multiWire) {
	e := &c.exp
	now := time.Now()
	e.begin(l, now)
	said := e.said.Load()
	if said == nil || said.l != l {
		c.tellCarry(l, mw, 0, true)
		return
	}
	for p := range uint8(crypto.MaxPaths) {
		if to := mw.asks(p); to != nil {
			e.places[p] = placeAt(to)
		}
	}
	server := c.currentServer()
	places := c.cfg.places(server, said.ports)
	if len(places) < 2 && c.cfg.further == nil {
		if c.cfg.Transport == "faketcp" && !l.Silent() {
			for _, st := range l.Paths() {
				if st.Dead { // the server, or a translator, forgot its flow in a rest, and takes no more of it without a SYN
					l.PathAnew(st.ID)
					_ = c.drawFlow(l, mw, st.ID, places[0], true)
				}
			}
		}
		return // nothing to draw from but what Paths already has, nor will there be
	}
	if len(said.ports) < 2 {
		c.tellCarry(l, mw, link.CarryFew, true)
	}
	l.Carry(c.cfg.paths())
	if !l.Busy() || l.Silent() {
		return // nothing crossing: nothing is measured
	}
	if gap := now.Sub(e.seen); !e.seen.IsZero() && gap > 3*e.every {
		// Traffic again after a pause, in which nothing was measured: a trial
		// under way has had no more of its time than before it.
		e.next = e.next.Add(gap)
		e.began = e.began.Add(gap)
		if !e.judged.IsZero() {
			e.judged = e.judged.Add(gap)
		}
	}
	e.seen = now
	c.holdEach(l, mw, places)
	if e.asked != 0 {
		return // it looks for a way with none between
	}
	stats := slices.DeleteFunc(l.Paths(), func(st link.PathStat) bool { return l.IsApart(st.ID) }) // undertcp.go's
	used := func(st link.PathStat) bool {
		return st.CarriesOut() || st.CarriesIn()
	}
	inUse, dead := 0, false
	back, backOn := 1.0, 0.0 // the least loss on the way back among the flows the server sends on, and the packets it is of
	for _, st := range stats {
		dead = dead || used(st) && st.Dead
		if st.Active || st.CarriesIn() { // not what streams go by from here, which is another from one packet to the next
			inUse++
		}
		if st.CarriesIn() && st.InKnown && st.LossIn < back {
			back, backOn = st.LossIn, st.InOn
		}
	}
	if dead || inUse < e.inUse {
		e.draws, e.next = 0, now // a flow in use was lost: what there is to find has changed
	}
	e.inUse = inUse
	c.mu.Lock()
	began := c.began
	c.mu.Unlock()
	if moved := e.answering(stats, used, began); moved.IsValid() {
		c.dialOn(server, moved)
	}
	e.markDead(stats, used, began)

	if e.trial != 0 {
		var st link.PathStat
		for _, x := range stats {
			if x.ID == e.trial {
				st = x
			}
		}
		switch {
		case st.Dead:
			e.trial, e.next = 0, now.Add(e.wait())
			c.cfg.logf("path %d: its flow died on trial; the next in %v", st.ID, e.wait().Round(100*time.Millisecond))
		case used(st):
			e.adopted++
			c.cfg.logf("path %d: taken up after %v on trial (loss out %s, back %s); %d of %d trials have been", st.ID,
				now.Sub(e.began).Round(time.Second), pct(st.Loss, st.Known), pct(st.LossIn, st.InKnown), e.adopted, e.tried)
			e.trial, e.next = 0, now.Add(e.wait())
		case st.Judged && st.InJudged && e.judged.IsZero():
			// Measured each way, as far as this end can tell: its own way by
			// the server's reports, the way back by what arrived here. The
			// server judges that by this end's reports, which are a moment
			// behind what arrived: it is given that moment to take the flow up.
			e.judged = now
		case !e.judged.IsZero() && now.Sub(e.judged) >= e.settle && now.Sub(e.began) <= tryFor && st.InKnown &&
			(backOn == 0 || link.LessLoss(st.LossIn, st.InOn, back, backOn)):
			// By what arrives here it loses less on the way back than the flow
			// the server sends on, by the test the server takes a flow up by:
			// the server has not seen as much yet, and will. Not given up
			// while that is so.
		case (!e.judged.IsZero() && now.Sub(e.judged) >= e.settle) || now.Sub(e.began) > tryFor:
			e.trial, e.next = 0, now.Add(e.wait())
			c.cfg.logf("path %d: not taken up after %v on trial (loss out %s, back %s); the next in %v", st.ID,
				now.Sub(e.began).Round(time.Second), pct(st.Loss, st.Known), pct(st.LossIn, st.InKnown), e.wait().Round(100*time.Millisecond))
		}
		return
	}
	draw := slices.DeleteFunc(slices.Clone(places), c.cfg.one)
	if now.Before(e.next) || len(draw) == 0 {
		return
	}
	// A flow to draw again: one that carries nothing either way, the worst of
	// them. Failing that, one more flow, while there may be.
	path, found, worst := uint8(0), false, -1.0
	for _, st := range stats {
		one, kept := e.kept[st.ID]
		if st.ID == 0 || used(st) || (st.DataIn >= 0 && st.DataIn < leftFor) || kept && (!st.Dead || one) {
			continue
		}
		score := 2.0 // not measured: nothing is known in its favour
		if st.Known && st.InKnown {
			score = st.Loss + st.LossIn
		}
		if score > worst {
			path, found, worst = st.ID, true, score
		}
	}
	if found {
		l.PathAnew(path)
	} else {
		// As many flows as may carry traffic each way -- the two ends need
		// not use the same -- and the session's first, which is kept whether
		// it carries or not, and the one on trial.
		if len(stats) >= min(2*c.cfg.paths()+2+len(e.kept), crypto.MaxPaths) {
			return // every flow is in use, and there are as many as there may be
		}
		if path, found = l.SparePath(); !found {
			return
		}
	}
	to := e.draw(draw)
	if !c.tryFlow(l, mw, path, to, places) {
		e.next = now.Add(e.wait())
		return
	}
	e.trial, e.began, e.judged = path, now, time.Time{}
	e.draws++
	e.tried++
	c.cfg.logf("path %d: a flow to %v on trial", path, to)
}

// begin is for a session just made.
func (e *explorer) begin(l *link.Link, now time.Time) {
	if e.l == l {
		return
	}
	e.l, e.trial, e.inUse, e.draws, e.adopted, e.tried = l, 0, 0, 0, 0, 0
	e.places, e.dead, e.kept = make(map[uint8]netip.AddrPort), make(map[netip.AddrPort]bool), make(map[uint8]bool)
	e.next, e.seen = now.Add(e.wait()), time.Time{}
	e.asked, e.asking = 0, nil
}

// goStraight has a session between nodes that goes by way of others alone have a flow to
// where the other can be sent to by anyone, whether anything crosses or not: what comes next
// is to find the short way open. One that is not answered is followed by another as
// questions are (asknode.go). It says when that is; before, what is heard of a path says it.
func (c *Client) goStraight(l *link.Link, mw *multiWire, now time.Time) (again time.Time) {
	e := &c.exp
	e.begin(l, now)
	at := c.cfg.straight()
	_, there := l.Direct()
	if there && e.asked != 0 {
		go c.openFurther(l, mw, net.UDPAddrFromAddrPort(e.places[e.asked]), false)
	}
	if there || len(at) == 0 || l.Silent() {
		e.asked, e.asking = 0, nil
		return again
	}
	if e.asking == nil {
		e.asking, e.askAt = c.newAsks(l), now
		e.asking.anew()
	}
	path := e.asked
	if path != 0 && !slices.ContainsFunc(l.Paths(), func(st link.PathStat) bool { return st.ID == path && st.Dead }) {
		return again // it may be answered yet
	}
	if now.Before(e.askAt) {
		return e.askAt
	}
	if path != 0 {
		l.PathMoved(path)
	} else if spare, ok := l.SparePath(); ok {
		path = spare
	} else if path, ok = e.lost(l); ok {
		l.PathMoved(path)
	} else {
		return again
	}
	to := at[e.pick(len(at))]
	e.askAt = e.asking.again(now)
	if !c.tryFlow(l, mw, path, to, at) {
		e.asked = 0
		return e.askAt
	}
	e.asked, e.kept[path] = path, false
	c.cfg.logf("path %d: a flow to %v, with none between", path, to)
	return again
}

// tryFlow gives path a flow to to. An address this host has no way to takes no
// trial again.
func (c *Client) tryFlow(l *link.Link, mw *multiWire, path uint8, to netip.AddrPort, places []netip.AddrPort) bool {
	e := &c.exp
	if err := c.drawFlow(l, mw, path, to, false); err != nil {
		c.cfg.logf("path %d: a flow to %v: %v", path, to, err)
		for _, p := range places {
			e.dead[p] = e.dead[p] || p.Addr() == to.Addr()
		}
		return false
	}
	e.places[path] = to
	return true
}

// one says that every flow to a is the same: by way of a node, or from the door. It
// is held, and none is tried beside it.
func (c Config) one(a netip.AddrPort) bool { return isWay(a) || c.meets(a) }

// also is the ways to a server beside its address, and all there are to a node, as they
// stand.
func (c Config) also(server *net.UDPAddr) []netip.AddrPort {
	if c.further != nil {
		return c.further()
	}
	return slices.DeleteFunc(slices.Clone(c.Also), func(a netip.AddrPort) bool {
		return a.Addr() == placeAt(server).Addr() && (a.Port() == 0 || int(a.Port()) == server.Port)
	})
}

// holdEach opens a flow to each further way to the server that has none, unless
// one to it has died; and lets go those by nodes that are a way no longer.
func (c *Client) holdEach(l *link.Link, mw *multiWire, places []netip.AddrPort) {
	e := &c.exp
	c.mu.Lock()
	began := c.began
	c.mu.Unlock()
	also := slices.DeleteFunc(c.cfg.also(c.currentServer()), func(a netip.AddrPort) bool { return a == began })
	maps.DeleteFunc(e.kept, func(p uint8, one bool) bool { return one && !slices.Contains(also, e.places[p]) })
	for _, a := range also {
		at := slices.DeleteFunc(slices.Clone(places), func(p netip.AddrPort) bool {
			return p.Addr() != a.Addr() || a.Port() != 0 && p != a || e.dead[p]
		})
		if len(at) == 0 || slices.ContainsFunc(slices.Collect(maps.Keys(e.kept)), func(p uint8) bool { return e.places[p].Addr() == a.Addr() }) {
			continue
		}
		path, ok := l.SparePath()
		if !ok {
			if path, ok = e.lost(l); !ok {
				return
			}
			l.PathAnew(path)
		}
		if to := at[e.pick(len(at))]; c.tryFlow(l, mw, path, to, places) {
			e.kept[path] = c.cfg.one(to)
			c.cfg.logf("path %d: a flow to %v, held", path, to)
		}
	}
}

// lost is a flow that was let go and has died: its path is free for another.
func (e *explorer) lost(l *link.Link) (path uint8, ok bool) {
	for _, st := range l.Paths() {
		if _, kept := e.kept[st.ID]; st.Dead && !kept && st.ID != 0 && st.ID != e.trial && !l.IsApart(st.ID) {
			return st.ID, true
		}
	}
	return 0, false
}

// places is where a flow to server may go: any of its ports, at any of its
// addresses, and what forwards to it.
func (c Config) places(server *net.UDPAddr, ports []uint16) []netip.AddrPort {
	var out []netip.AddrPort
	at := c.also(server)
	if c.further == nil {
		at = append([]netip.AddrPort{netip.AddrPortFrom(placeAt(server).Addr(), 0)}, at...)
	}
	for _, a := range at {
		if a.Port() != 0 {
			out = append(out, a)
			if c.further == nil || c.one(a) {
				continue
			}
		}
		for _, p := range ports {
			if p != a.Port() {
				out = append(out, netip.AddrPortFrom(a.Addr(), p))
			}
		}
	}
	return out
}

// placeAt is a's address and port, an IPv4 one written as one.
func placeAt(a *net.UDPAddr) netip.AddrPort {
	p := a.AddrPort()
	return netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
}

// placeOf is where path's flow goes: what was drawn for it, or began, the
// session's own.
func (e *explorer) placeOf(path uint8, began netip.AddrPort) netip.AddrPort {
	if p, ok := e.places[path]; ok {
		return p
	}
	return began
}

// markDead notes where a flow has died, and forgets a place that a flow is
// heard on again, so that a closed port takes no trial (draw).
func (e *explorer) markDead(stats []link.PathStat, used func(link.PathStat) bool, began netip.AddrPort) {
	for _, st := range stats {
		switch at := e.placeOf(st.ID, began); {
		case st.Dead:
			e.dead[at] = true
		case used(st) || st.Known || st.InKnown:
			delete(e.dead, at)
		}
	}
}

// draw is where a trial goes: any of places that has not been seen to die, or,
// all of them having, any.
func (e *explorer) draw(places []netip.AddrPort) netip.AddrPort {
	live := make([]netip.AddrPort, 0, len(places))
	for _, p := range places {
		if !e.dead[p] {
			live = append(live, p)
		}
	}
	if len(live) == 0 {
		live = places
	}
	return live[e.pick(len(live))]
}

// answering is where a handshake should go now that the place the session was
// made on, began, has gone dead: one whose flow carries the traffic. The zero
// value while a flow to began lives, or none to another does.
func (e *explorer) answering(stats []link.PathStat, used func(link.PathStat) bool, began netip.AddrPort) (other netip.AddrPort) {
	for _, st := range stats {
		switch p := e.placeOf(st.ID, began); {
		case p == began && !st.Dead:
			return netip.AddrPort{}
		case p != began && used(st) && !st.Dead:
			other = p
		}
	}
	return other
}

func pct(loss float64, known bool) string {
	if !known {
		return "not measured"
	}
	return fmt.Sprintf("%.1f %%", 100*loss)
}

// drawFlow gives a path a new flow to one of the server's places, under TCP
// headers or, where the transport is auto, not. The server learns it from the
// first packet that authenticates on it.
func (c *Client) drawFlow(l *link.Link, mw *multiWire, path uint8, to netip.AddrPort, underTCP bool) error {
	w, err := c.cfg.on(underTCP).openFlow(net.UDPAddrFromAddrPort(to), l, path, c.obf)
	if err != nil {
		l.FreePath(path)
		return err
	}
	if !mw.set(path, w, nil) {
		return net.ErrClosed
	}
	l.OpenPath(path)
	_, err = mw.Write(l.KeepaliveOn(path))
	return err
}
