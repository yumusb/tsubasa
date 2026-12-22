// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/link"
)

// A client of a server that listens on several ports looks for better flows.
//
// A flow's way through the network is drawn by the routers on it from its
// addresses and both its ports, and drawn again, by other routers, for the way
// back. So a flow is a lot: how good it is, each way, is not known until it
// has been tried, and has nothing to do with how good its ports are with
// other partners. (Sixteen and twenty-four pairs on a real path: the best
// four of the second lot were each in a row and a column of its own.)
//
// The client asks the server for its ports when a session is made, and with
// more than one to draw from keeps, beside the flows that carry traffic, one
// on trial: a new socket, to a port drawn from the server's. Both ends send
// it keepalives until each has measured its own way of it (link.PathProbes).
// Each end then carries its traffic on the best few flows it has, by its own
// measure (link.Carry: Config.Paths of them), which need not be the flows the
// other end uses: the best way out and the best way back are seldom one flow.
// A trial that either end takes up is kept; one that neither does is drawn
// again, as is any flow that has come to carry nothing. A flow in use is
// never touched: that is what holds a good one.
//
// Trying costs little and finds less the longer it goes on. The flows in use
// are the best of all that the session has drawn; the next draw is as likely
// to be the best of them as any before it was, one chance in as many as
// there have been. So the wait before a trial grows with the trials made:
// tryFirst before the first, twice that before the second, and so on up to
// tryMost. A flow in use that dies is a change in what there is to find, and
// the count begins again.
//
// A server with a single port says so: the client then goes on as before,
// with the flows its Paths gave it.
type explorer struct {
	said  atomic.Pointer[portsSaid] // the server's answer, from the loop that reads the wire
	paths chan struct{}             // closed when the first flow is tried: the client now has paths to keep measured
	once  sync.Once

	// The rest is exploreLoop's own.
	l *link.Link // the session it is about

	ports   map[uint8]uint16 // the port each drawn flow goes to (portOf)
	dead    map[uint16]bool  // ports a flow to which has died, and none since has been heard on
	seen    time.Time        // the last look while traffic crossed: time without any does not count
	trial   uint8            // the path on trial, 0 for none
	began   time.Time        // when its trial began
	judged  time.Time        // when both ends had measured it; zero until then
	next    time.Time        // when the next trial may begin
	inUse   int              // flows in use at the last look
	draws   int              // trials made since the count last began: what the wait goes by
	adopted int              // trials taken up, for the log
	tried   int              // trials made, for the log
}

// wait is how long after one trial the next begins.
func (e *explorer) wait() time.Duration {
	return min(time.Duration(e.draws+1)*tryFirst, tryMost)
}

// Variables for the tests, which cannot wait as a session can.
var (
	tryFirst  = 4 * time.Second  // before the first trial; before the n-th, n times this
	tryMost   = 10 * time.Minute // and at most
	tryEvery  = time.Second      // how often the flows are looked at
	trySettle = 3 * time.Second  // how long a trial that both ends have measured is given to be taken up
	pick      = rand.IntN        // which of so many ports a trial draws
)

const (
	tryFor  = 40 * time.Second // a trial not judged by then, of time with traffic, is taken for not wanted
	usedFor = 3 * time.Second  // a flow the peer's traffic came on this long before it last came at all is one the peer uses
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
}

// exploreLoop asks each session's server for its ports and, given several,
// tries flows on them for as long as the session lives.
func (c *Client) exploreLoop(ctx context.Context) {
	t := time.NewTicker(tryEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c.mu.Lock()
		l, tun := c.link, c.tun
		c.mu.Unlock()
		if l == nil {
			continue
		}
		if mw, ok := tun.(*multiWire); ok && !c.currentWireFakeTCP() {
			c.explore(l, mw)
		} else {
			c.askPorts(l, tun)
		}
	}
}

// askPorts asks for the server's ports on a session whose flows are not tried
// (fake-TCP's): the next handshake may need them (dialports.go).
func (c *Client) askPorts(l *link.Link, tun wireConn) {
	e := &c.exp
	if e.l != l {
		e.l = l
		e.ports, e.dead = make(map[uint8]uint16), make(map[uint16]bool)
	}
	if said := e.said.Load(); said == nil || said.l != l {
		tellTo(tun, l.EncodePortsAsk(1)) // once: the link says it again until the server has it
	}
}

// explore is one look at a session's flows.
func (c *Client) explore(l *link.Link, mw *multiWire) {
	e := &c.exp
	now := time.Now()
	if e.l != l {
		e.l, e.trial, e.inUse, e.draws, e.adopted, e.tried = l, 0, 0, 0, 0, 0
		e.ports, e.dead = make(map[uint8]uint16), make(map[uint16]bool)
		e.next, e.seen = now.Add(e.wait()), time.Time{}
	}
	said := e.said.Load()
	if said == nil || said.l != l {
		tellTo(mw, l.EncodePortsAsk(c.cfg.paths())) // once: the link says it again until the server has it
		return
	}
	ports := said.ports
	if len(ports) < 2 {
		return // one port: nothing to draw from but what Paths already has
	}
	l.Carry(c.cfg.paths())
	if !l.Busy() {
		return // nothing crossing: nothing is measured
	}
	if gap := now.Sub(e.seen); !e.seen.IsZero() && gap > 3*tryEvery {
		// Traffic again after a pause, in which nothing was measured: a trial
		// under way has had no more of its time than before it.
		e.next = e.next.Add(gap)
		e.began = e.began.Add(gap)
		if !e.judged.IsZero() {
			e.judged = e.judged.Add(gap)
		}
	}
	e.seen = now
	stats := l.Paths()
	used := func(st link.PathStat) bool {
		return st.Active || (st.DataIn >= 0 && st.DataIn < usedFor)
	}
	inUse, dead := 0, false
	back, backOn := 1.0, 0.0 // the least loss on the way back among the flows the server sends on, and the packets it is of
	for _, st := range stats {
		if used(st) {
			inUse++
			dead = dead || st.Dead
		}
		if st.DataIn >= 0 && st.DataIn < usedFor && st.InKnown && st.LossIn < back {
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
	if moved := e.answering(stats, used, began); moved != 0 {
		c.dialOn(c.currentServer(), moved)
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
		case !e.judged.IsZero() && now.Sub(e.judged) >= trySettle && now.Sub(e.began) <= tryFor && st.InKnown &&
			(backOn == 0 || link.LessLoss(st.LossIn, st.InOn, back, backOn)):
			// By what arrives here it loses less on the way back than the flow
			// the server sends on, by the test the server takes a flow up by:
			// the server has not seen as much yet, and will. Not given up
			// while that is so.
		case (!e.judged.IsZero() && now.Sub(e.judged) >= trySettle) || now.Sub(e.began) > tryFor:
			e.trial, e.next = 0, now.Add(e.wait())
			c.cfg.logf("path %d: not taken up after %v on trial (loss out %s, back %s); the next in %v", st.ID,
				now.Sub(e.began).Round(time.Second), pct(st.Loss, st.Known), pct(st.LossIn, st.InKnown), e.wait().Round(100*time.Millisecond))
		}
		return
	}
	if now.Before(e.next) {
		return
	}
	// A flow to draw again: one that carries nothing either way, the worst of
	// them. Failing that, one more flow, while there may be.
	path, found, worst := uint8(0), false, -1.0
	for _, st := range stats {
		if st.ID == 0 || used(st) || (st.DataIn >= 0 && st.DataIn < leftFor) {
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
		l.PathMoved(path)
	} else {
		// As many flows as may carry traffic each way -- the two ends need
		// not use the same -- and the session's first, which is kept whether
		// it carries or not, and the one on trial.
		if len(stats) >= min(2*c.cfg.paths()+2, crypto.MaxPaths) {
			return // every flow is in use, and there are as many as there may be
		}
		if path, found = l.OpenPath(); !found {
			return
		}
	}
	e.once.Do(func() { close(e.paths) })
	port := e.draw(ports)
	if err := c.drawFlow(l, mw, path, port); err != nil {
		c.cfg.logf("path %d: a flow to port %d: %v", path, port, err)
		e.next = now.Add(e.wait())
		return
	}
	e.ports[path] = port
	e.trial, e.began, e.judged = path, now, time.Time{}
	e.draws++
	e.tried++
	c.cfg.logf("path %d: a flow to port %d on trial", path, port)
}

// portOf is the port path's flow goes to: the one drawn for it, or began, the
// session's own.
func (e *explorer) portOf(path uint8, began uint16) uint16 {
	if p, ok := e.ports[path]; ok {
		return p
	}
	return began
}

// markDead notes the ports a flow to which has died, and forgets one that a
// flow is heard on again, so that a closed port takes no trial (draw).
func (e *explorer) markDead(stats []link.PathStat, used func(link.PathStat) bool, began uint16) {
	for _, st := range stats {
		switch port := e.portOf(st.ID, began); {
		case st.Dead:
			e.dead[port] = true
		case used(st) || st.Known || st.InKnown:
			delete(e.dead, port)
		}
	}
}

// draw is the port a trial goes to: any of the server's that has not been
// seen to die, or, all of them having, any.
func (e *explorer) draw(ports []uint16) uint16 {
	live := make([]uint16, 0, len(ports))
	for _, p := range ports {
		if !e.dead[p] {
			live = append(live, p)
		}
	}
	if len(live) == 0 {
		live = ports
	}
	return live[pick(len(live))]
}

// answering is the port a handshake should go to now that the one the
// session was made on, began, has gone dead: one whose flow carries the
// traffic. 0 while a flow to began lives, or none to another does.
func (e *explorer) answering(stats []link.PathStat, used func(link.PathStat) bool, began uint16) uint16 {
	var other uint16
	for _, st := range stats {
		switch p := e.portOf(st.ID, began); {
		case p == began && !st.Dead:
			return 0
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

// drawFlow gives a path a new flow: a socket of its own to one of the
// server's ports. The server learns it from the first packet that
// authenticates on it.
func (c *Client) drawFlow(l *link.Link, mw *multiWire, path uint8, port uint16) error {
	server := c.currentServer()
	cfg := c.cfg
	if cfg.Transport == "auto" {
		cfg.Transport = "udp"
	}
	cfg = cfg.linkConfig()
	udp, err := cfg.dialUDP(&net.UDPAddr{IP: server.IP, Port: int(port), Zone: server.Zone})
	if err != nil {
		return err
	}
	setUDPBuffers(udp)
	if cfg.lookQUIC() {
		// Under the look a flow opens with a handshake, as the connection it
		// looks like would (dialHandshake does the same for a session's
		// first paths). One that is not answered carries the path all the same.
		_, _, _ = lookHandshake(udp, cfg, &crypto.PathJoin{SID: l.ID(), Path: path}, 2*l.HandshakeRTT()+lookResend)
		_ = udp.SetReadDeadline(time.Time{})
	}
	if !mw.set(path, wrapWire(udp, cfg, c.obf)) {
		return net.ErrClosed
	}
	_, err = mw.Write(l.KeepaliveOn(path))
	return err
}
