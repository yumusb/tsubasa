// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"slices"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
)

// Learned is what a connection found out, as it sent, of the tunnel's paths: how fast what follows
// a rest may go by each, how each loses, which is the main one and which add to it. That is the paths'
// and not the connection's, and the next in the same session goes by it from its first packet on
// (Config.Learned): a connection ends in a rest, and what comes after one is a page.
type Learned map[uint8]laneSense

type laneSense struct {
	path        *cc.Estimator
	pv          cc.View // as last looked at: what came before is counted
	loss        lossShare
	spells      spells
	haste       haste
	outs        [outsKept]outAt
	outN        int
	main, helps bool
	tryAt       time.Time
	tryIn       time.Duration
}

// Learned is what c has found out. It must have ended (Ended).
func (c *Conn) Learned() Learned {
	all := make(Learned, len(c.lanes))
	for _, l := range c.lanes {
		h := l.haste
		h = haste{rate: h.rate, held: h.held, after: h.after, well: h.well, ill: h.ill, again: h.again, past: h.past} // not the burst under way
		all[l.id] = laneSense{l.path, l.pv, l.loss, l.spells, h, l.outs, l.outN, l == c.main, l.helps, l.tryAt, l.tryIn}
	}
	return all
}

// told has the lane begin with what an earlier connection found out of its path.
func (l *lane) told(s laneSense) {
	l.path, l.pv, l.fated, l.lostSeen, l.loss, l.spells, l.haste = s.path, s.pv, s.pv.Fated, s.pv.Lost, s.loss, s.spells, s.haste
	l.outs, l.outN, l.helps, l.tryAt, l.tryIn = s.outs, s.outN, s.helps, s.tryAt, s.tryIn
	l.haste.past = slices.Clone(s.haste.past)
}
