// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	mrand "math/rand/v2"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
)

// Each session is tended by one goroutine at each end, which sleeps until
// something of it is due (link.Alarm): it sends what the link has to send
// (link.Round) and asks of the peer the repairs its loss calls for (asker).

func (s *Server) tend(ctx context.Context, ss *serverSession) {
	l := ss.link
	say := func(ws ...[]byte) {
		peer, _ := ss.snapshot()
		for _, w := range ws {
			_, _ = s.writeTo(ss, w, peer)
		}
	}
	say(ss.asker.begin(l, "", nil))
	var paths pathLog
	for {
		now := time.Now()
		if prev := ss.after.Swap(nil); prev != nil {
			say(ss.asker.begin(l, "", &prev.asker))
		}
		say(l.Round(now)...)
		say(ss.asker.round(l, now))
		if of, longest := l.Vanished(), l.Reached(); of > 0 || longest > 0 {
			if longest > 0 {
				s.cfg.logf("session %d: nothing longer than %d bytes arrives at the client", l.ID(), longest)
			} else {
				s.cfg.logf("session %d: nothing of about %d bytes arrives at the client, and other lengths do", l.ID(), of)
			}
			for range 3 { // one of them, so that the client looks for what else does not (calib)
				if w, err := l.EncodeProbe(0, 100+mrand.IntN(100)); err == nil {
					say(w)
				}
			}
		}
		if line := paths.news(l, now); line != "" {
			s.cfg.logf("session %d paths (* carries traffic): %s", l.ID(), line)
		}
		select {
		case <-ctx.Done():
			return
		case <-ss.done:
			return
		case <-l.Alarm():
		}
	}
}

// tend looks after the client's session, and after the one that takes its
// place when it has one.
func (c *Client) tend(ctx context.Context) {
	a := asker{cfg: c.cfg, who: "client"}
	var stand pathLog
	var on *link.Link
	for {
		changed := c.changed.Next()
		c.mu.Lock()
		l, tun, server := c.link, c.tun, c.sessionOf
		c.mu.Unlock()
		var due <-chan time.Time
		var paths <-chan struct{}
		if l != nil {
			now := time.Now()
			if l != on { // the session is told first what is asked of it
				on = l
				tellTo(tun, a.begin(l, server, &a))
			}
			for _, w := range l.Round(now) {
				_, _ = tun.Write(w)
			}
			tellTo(tun, a.round(l, now))
			if of, longest := l.Vanished(), l.Reached(); of > 0 || longest > 0 {
				if longest > 0 {
					c.cfg.logf("nothing longer than %d bytes arrives at the server", longest)
				} else {
					c.cfg.logf("nothing of about %d bytes arrives at the server, and other lengths do", of)
				}
				if c.cal != nil {
					c.cal.Look()
				}
			}
			if l.Silent() {
				c.tell()
				select {
				case c.silence <- l:
				default:
				}
			}
			if line := stand.news(l, now); line != "" {
				c.cfg.logf("paths (* carries traffic): %s", line)
			}
			due, paths = l.Alarm(), l.PathNews()
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-paths:
			c.tell()
		case <-due:
		}
	}
}

// asker tells an end's peer what repairs to send: on a new session at once;
// when a path that had earned fewer loses something (calm); and every
// AdaptInterval or so while the peer's sources and repairs come. With none come
// since it last did there is nothing to say that it did not say then, and
// saying it anyway was all that an idle session had on the wire. (Not that the
// peer's reports come: two ends would answer each other's for ever.)
type asker struct {
	cfg Config
	who string // for the log

	mu    sync.Mutex // a session that takes this one's place reads the next three
	with  string     // the server the session is with
	rest  calm
	asked fecAsk

	counted uint64    // the peer's symbols when it last asked for the count of them
	at      time.Time // and when that was
	next    time.Time // when it does again; zero: none has come since
	log     fecAdaptLog

	got, of     uint64    // the peer's packets by their numbers (link.Arrived) when it was last asked
	since, look time.Time // when that was; and from when on a missing one has them looked at (sooner)
}

// begin is what l's peer is told of a session just made. In place of one with the
// same peer (from's) it is asked what it was asked there: the path is the one
// that was counted, and the next count waits until there is something of this
// session to count.
func (a *asker) begin(l *link.Link, with string, from *asker) []byte {
	f := a.cfg.FEC
	if !f.Enabled || l.Along() {
		return l.TellNow() // no repairs, or as many as the peer sees fit; but a word goes behind the handshake all the same (lookSettings)
	}
	var rest calm
	var asked fecAsk
	if from != nil {
		from.mu.Lock()
		if from.with == with {
			rest, asked = from.rest, from.asked
		}
		from.mu.Unlock()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.with, a.rest, a.asked = with, rest, asked
	a.counted, a.at, a.next = 0, time.Now(), time.Time{}
	a.got, a.of, a.since, a.look = 0, 0, a.at, a.at
	switch {
	case asked.rest:
		return l.EncodeFecRest(f.minR())
	case asked.r == 0: // nothing has been: what this end answers and the least it wants
		return l.EncodeFecKeep(f.minR(), false)
	case asked.wide:
		return l.EncodeFecWide(asked.r, int(asked.loss*1e6))
	}
	return l.EncodeFecCfg(asked.r, int(asked.loss*1e6))
}

// round is what l's peer is to be told now, if anything. It sets l's alarm.
func (a *asker) round(l *link.Link, now time.Time) (w []byte) {
	f := a.cfg.FEC
	if !f.Enabled {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if l.Along() {
		a.log.along(a.cfg, l, a.who, now)
		return nil
	}
	k, missing := l.PeerGenerationSize(), l.Missing(now)
	sparse := k > 0 && k <= link.SparseGen
	if a.rest.judging || a.rest.level > 0 && missing {
		if f.stirred(l, &a.rest, now) { // the rest is over: repairs again, now
			w = a.ask(l, now)
		}
	} else if missing && sparse {
		w = a.sooner(l, k, now)
	}
	if n := l.SymbolsArrived(); a.next.IsZero() && n != a.counted {
		d := jittered(f.adaptInterval()) // drawn each time: a report every two seconds to the millisecond is a beat
		if a.next = a.at.Add(d); a.next.Before(now.Add(d / 2)) {
			a.next = now.Add(d / 2)
		}
	} else if !a.next.IsZero() && !now.Before(a.next) {
		w = a.ask(l, now)
		a.counted, a.at, a.next = n, now, time.Time{}
	}
	if !a.next.IsZero() {
		l.By(a.next)
	}
	if a.rest.judging {
		l.By(a.rest.due)
	}
	switch {
	case a.rest.level > 0:
		l.Watch(now)
	case sparse:
		l.Watch(a.look)
	default:
		l.Watch(time.Time{})
	}
	return w
}

// sooner asks a peer that sends little for more at once, when what has gone missing says that
// it was asked for too little. The count that ask goes by is of generations that are over, and
// is looked at every two seconds, a hundred datagrams of a call; the packets' numbers show a
// gap as it comes. They are looked at again once as much time has passed again.
func (a *asker) sooner(l *link.Link, k float64, now time.Time) []byte {
	a.look = now.Add(now.Sub(a.since))
	missing, n := a.missing(l)
	loss := float64(missing) / float64(n)
	// Three, and more than chance makes of the loss it was asked for.
	if a.asked.r > 0 && (missing < 3 || 1-wilsonUpper(1-loss, int(n), 2.6) <= a.asked.loss) {
		return nil
	}
	r := a.cfg.FEC.repairsFor(missing, n, int(k+0.5))
	if n == 0 || r <= a.asked.r {
		return nil
	}
	a.asked = fecAsk{r: r, loss: loss}
	return l.EncodeFecCfg(r, int(loss*1e6))
}

// missing is how many of the peer's packets are, of the n since it was last asked.
func (a *asker) missing(l *link.Link) (missing, n uint64) {
	got, of := l.Arrived()
	if of < a.of || got < a.got {
		a.got, a.of = 0, 0 // another count: with several paths it begins again
	}
	return of - a.of - (got - a.got), of - a.of
}

func (a *asker) ask(l *link.Link, now time.Time) []byte {
	missing, n := a.missing(l)
	a.got, a.of, a.since, a.look = a.got+n-missing, a.of+n, now, now
	w, r, loss, symbols, k := a.cfg.FEC.ask(l, &a.rest, now, missing, n)
	if r >= 0 { // else nothing was counted and nothing asked: what was asked before stands
		a.asked = fecAsk{rest: r == 0, wide: a.rest.level == calmWide, r: r, loss: loss}
		a.log.report(a.cfg, l, a.who, loss, symbols, k, r)
	}
	return w
}

// pathLog says how a session's paths stand, when that has changed and it has not
// for a while.
type pathLog struct {
	last string
	at   time.Time
}

const pathLogEvery = 10 * time.Second

func (p *pathLog) news(l *link.Link, now time.Time) string {
	if !l.Multipath() || now.Sub(p.at) < pathLogEvery {
		return ""
	}
	p.at = now
	line := describePaths(l.Paths())
	if line == p.last {
		return ""
	}
	p.last = line
	return line
}
