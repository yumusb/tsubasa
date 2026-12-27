// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/news"
)

// How a node comes to a session with another.
//
// It asks for one at every place where the other may be had (Config.further) -- where
// anybody can send to it, where it may be met, and by way of each node that has a way to
// it -- and at all of them at once. The first that answers has it, and the rest are paths
// of it (explore.go). Each is asked again after a quarter of the time that it has been
// asked for: what begins anew is found a moment after it is there, what is switched off
// for the night is asked every other minute, and nobody has to tell the one from the
// other. What is heard of the other node, or that this machine goes out to one of them from
// elsewhere, has all of them asked at once.
//
// So it goes while there is no session, and when the one there is will not do any more
// (wants). One that may have been out of reach for a moment only is asked with the rest,
// and stays if it is the first to answer.
const (
	askMost    = 2 * time.Minute
	askInvited = 10 * time.Second // somebody is about to start that one, and waits
	tcpAfter   = time.Second      // what nobody has answered over UDP by then is asked under TCP headers too
)

// asks is the asking of one node, wherever it is asked.
type asks struct {
	since atomic.Int64 // from when on the time is counted, as sinceBegan is
	soon  news.News    // and that has been begun anew
	least time.Duration
	most  time.Duration
}

// sinceBegan is a time that no setting of the clock changes.
func sinceBegan(t time.Time) time.Duration { return t.Sub(began) }

var began = time.Now()

func (a *asks) anew() {
	a.since.Store(int64(sinceBegan(time.Now())))
	a.soon.Tell()
}

// again is when what is asked now is asked again.
func (a *asks) again(now time.Time) time.Time {
	return now.Add(min(max((sinceBegan(now)-time.Duration(a.since.Load()))/4, a.least), a.most))
}

// ask is the asking at one place. Its handshake (handshakeOver) goes on until ctx ends.
type ask struct {
	*asks
	ctx  context.Context
	soon atomic.Bool
}

// wakes ends what is read of w when there is reason to look up: now has the next question
// go at once.
func (a *ask) wakes(w wireConn) (stop func()) {
	ctx, cancel := context.WithCancel(a.ctx)
	over := make(chan struct{})
	go func() {
		defer close(over)
		for {
			soon := a.asks.soon.Next()
			select {
			case <-ctx.Done():
			case <-soon:
				a.soon.Store(true)
			}
			_ = w.SetReadDeadline(time.Unix(1, 0))
			if ctx.Err() != nil {
				return
			}
		}
	}()
	return func() { cancel(); <-over } // whoever reads of w from then on is not to be ended by this
}

// now says that there is no waiting: the next question is due, or all of it is over.
func (a *ask) now() bool { return a.soon.Swap(false) || a.ctx.Err() != nil }

// rest waits until then, or until there is reason not to.
func (a *ask) rest(until time.Time) {
	t := time.NewTimer(time.Until(until))
	defer t.Stop()
	select {
	case <-t.C:
	case <-a.asks.soon.Next():
	case <-a.ctx.Done():
	}
}

// askedAt is a place that a node is asked at, and where this machine goes out to it from: from
// elsewhere it is asked anew. That its network has changed is no reason by itself: while a tunnel
// comes up the routes do ten times a second, and no handshake was ever over.
type askedAt struct {
	at   netip.AddrPort
	tcp  bool
	from netip.Addr
}

// askNode asks a node for a session until it gives one: ok. If the one there was, old,
// may stay, it ends as well when that one is heard on again.
func (c *Client) askNode(ctx context.Context, old *link.Link, tun wireConn, stays bool) (d dialed, ok bool) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	x := c.cfg.Mesh
	all := c.newAsks(old)
	all.anew()
	began, got := time.Now(), make(chan dialed)
	var heard <-chan struct{}
	if stays {
		go func() {
			a := &ask{asks: all, ctx: ctx}
			for ctx.Err() == nil {
				for _, q := range old.Ask() {
					_, _ = tun.Write(q)
				}
				a.rest(a.again(time.Now()))
			}
		}()
	}
	late := time.NewTimer(tcpAfter)
	defer late.Stop()
	tcp := false
	word, moves := x.wordOf(c.cfg.node), x.moves.Load()
	from := map[netip.AddrPort]netip.Addr{}
	goes := func(to netip.AddrPort) (ip netip.Addr) {
		if isWay(to) {
			return ip
		}
		ip, ok := from[to]
		if !ok {
			out, _, _ := c.cfg.wayOut(net.UDPAddrFromAddrPort(to)) // nowhere, without a network
			ip, _ = netip.AddrFromSlice(out)
			from[to] = ip
		}
		return ip
	}
	asked := map[askedAt]context.CancelFunc{}
	for {
		told := x.news.Next()
		if stays {
			heard = old.PathNews()
			if !old.Silent() && old.HeardAt().After(began) {
				return d, false
			}
		}
		anew := false
		if w := x.wordOf(c.cfg.node); w != word {
			word, anew = w, true
		}
		if m := x.moves.Load(); m != moves {
			moves = m
			was := maps.Clone(from)
			clear(from)
			for to, ip := range was {
				anew = goes(to) != ip || anew
			}
		}
		if anew {
			all.anew()
		}
		at := map[askedAt]bool{}
		for _, a := range c.cfg.further() {
			at[askedAt{a, false, goes(a)}] = true
		}
		if tcp && c.cfg.straight != nil {
			for _, a := range c.cfg.straight() {
				at[askedAt{a, true, goes(a)}] = true
			}
		}
		for a, end := range asked {
			if !at[a] {
				end()
				delete(asked, a)
			}
		}
		for a := range at {
			if asked[a] == nil {
				one, end := context.WithCancel(ctx)
				asked[a] = end
				go c.askAt(&ask{asks: all, ctx: one}, a, got)
			}
		}
		select {
		case <-ctx.Done():
			return d, false
		case d := <-got:
			return d, true
		case <-told:
		case <-heard:
		case <-late.C:
			tcp = c.cfg.Transport == "auto"
		}
	}
}

// newAsks is how the client's node is asked: again when an answer could be there, if how
// far it is is known by the session there was or by the map, and else as soon as in any
// handshake; and how seldom at the most.
func (c *Client) newAsks(old *link.Link) *asks {
	x := c.cfg.Mesh
	x.mu.Lock()
	way, _ := x.m.Way(x.m.Self(), c.cfg.node)
	invited := x.m.Node(c.cfg.node).Cert.Can&mesh.Invited != 0
	x.mu.Unlock()
	a, took := &asks{least: handshakeRetry, most: askMost}, way.RTT
	if old != nil {
		took = old.HandshakeRTT()
	}
	if took > 0 {
		a.least = askSoon(took)
	}
	if invited {
		a.most = askInvited
	}
	return a
}

// askSoon is how soon one is asked again whose answer takes so long.
func askSoon(took time.Duration) time.Duration {
	return min(max(2*took, 50*time.Millisecond), handshakeRetry)
}

// askAt asks at one place until it is answered, and gives what came of that to got.
func (c *Client) askAt(a *ask, at askedAt, got chan<- dialed) {
	addr := net.UDPAddrFromAddrPort(at.at)
	for a.ctx.Err() == nil {
		cfg := c.cfg.on(at.tcp)
		cfg.ask = a
		cfg.door = c.door.Load() && !at.tcp && !isWay(at.at)
		d := dialed{addr: addr, underTCP: at.tcp, door: cfg.door}
		if !isWay(at.at) {
			d.from, cfg.mtu, _ = cfg.wayOut(addr)
			d.mtu = cfg.mtu
		}
		if d.tun, d.link, d.err = dialHandshake(addr, cfg, c.obf); d.err != nil {
			a.rest(a.again(time.Now())) // it cannot be sent to from here, or left the keys half made
			continue
		}
		select {
		case got <- d:
		case <-a.ctx.Done():
			_ = d.tun.Close()
		}
		return
	}
}

// wants says why the client is to have another session with its node than l, "" if that
// one will do; and whether it would, if it were to answer.
func (c *Client) wants(l *link.Link) (why string, stays bool) {
	c.mu.Lock()
	began, atDoor, out := c.began, c.atDoor, c.wayOut
	c.mu.Unlock()
	switch {
	case l.Gone():
		return "the node has ended the session", false
	case l.Silent():
		return "the session answers nothing", true
	case c.refused.Load():
		return "nothing listens at the node", true
	case c.door.Load() && !atDoor && !isWay(began): // by another it has no need to
		return "it is to go from this node's door", false
	}
	if m := c.cfg.Mesh.moves.Load(); m != c.movedAt { // else what follows opens a socket for nothing
		if now, _, err := c.cfg.wayOut(net.UDPAddrFromAddrPort(began)); err == nil && out != nil && !isWay(began) && !now.Equal(out) {
			return "this machine goes out from elsewhere now", false
		}
		c.movedAt = m
	}
	return "", false
}

// keepNode sees to it that the client has a session with its node.
func (c *Client) keepNode(ctx context.Context) {
	for {
		changed := c.changed.Next()
		c.mu.Lock()
		l, tun := c.link, c.tun
		c.mu.Unlock()
		told := l.PathNews()
		if why, stays := c.wants(l); why != "" {
			c.cfg.logf("%s: asking for another", why)
			if c.askAndHave(ctx, l, tun, stays); ctx.Err() == nil {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-told:
		}
	}
}

// askAndHave asks for a session and has it be the client's.
func (c *Client) askAndHave(ctx context.Context, old *link.Link, tun wireConn, stays bool) {
	d, ok := c.askNode(ctx, old, tun, stays)
	c.refused.Store(false)
	if !ok {
		return
	}
	c.hsMu.Lock() // closeWireOnDone's
	defer c.hsMu.Unlock()
	if ctx.Err() != nil {
		_ = d.tun.Close()
		return
	}
	c.movedAt = c.cfg.Mesh.moves.Load()
	c.install(d)
}

// wordOf is which word of a node's is the last.
func (x *Mesh) wordOf(id mesh.ID) uint32 {
	x.mu.Lock()
	defer x.mu.Unlock()
	word := x.m.Node(id).Said.Version
	if m := x.missed[id]; m != nil {
		word += uint32(m.When.Unix()) // or of where it was found
	}
	return word
}
