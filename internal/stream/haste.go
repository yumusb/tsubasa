// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"slices"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
)

// haste is how fast a path is sent what follows a rest: a page, an answer. Too short to
// measure the path by, such a burst shows all the same how it fared. If it came through as
// it went the next goes faster, and if it did not, as fast as this one came through.
//
// (They went within a quarter of a round trip, over whatever path: over 200 ms an answer
// of 100 kB took 281 ms where the line needs 206, and behind a limiter of 100 Mbit/s that
// queues nothing every page went at 340, two packets of three to be dropped.)
//
// Weather takes its share too. What is sent too fast is lost every time, and what is sent
// in the rain now and then: it counts against the speed when it happens again.
type haste struct {
	rate  float64 // bytes a second that came through; 0: nothing is known
	held  bool    // more did not: it is tried again after so many bursts that came through at rate
	after int     // how many
	well  int     // and how many have
	ill   int     // running, how many have not
	again float64 // the speed that is tried a second time
	past  []fared // the last bursts

	// The burst under way.
	on, over bool // over: all of it has gone
	more     bool // it goes faster than is known to come through
	pace     float64
	at, last time.Time     // when its first packet went, and its last with data in it
	n, bytes int           // packets up to that one: the repairs that follow go in place of nothing
	trail    int           // and of those, how many there are so far
	behind   int           // and their bytes
	told     int           // of its packets, those whose fate is known
	gone     float64       // and of these, lost
	queue    time.Duration // what the first of them met, -1 before
}

// fared is a burst that is over: how fast it went, the share of it that was lost, and how much it was.
type fared struct {
	speed, lost float64
	bytes       int
}

const (
	firstBurst   = 256 << 10     // the first goes within a quarter of a round trip, if it is no longer than this
	hasteMore    = 1.25          // times as fast as is known to come through, that is tried
	hasteWhole   = 1 / hasteMore // a share that is all of it, but for chance
	hastePackets = 10            // a burst of which not so many came through, full ones, says nothing
	hasteBrief   = 32            // a burst that takes less of a round trip than one part in so many is there no sooner for going faster
	hasteBursts  = 16            // that are remembered
)

// begin begins a burst on a path whose account would send at rate. first is how fast one
// goes when nothing is known.
func (h *haste) begin(rate, first float64, now time.Time) {
	*h = haste{rate: h.rate, held: h.held, after: h.after, well: h.well, ill: h.ill, again: h.again, past: h.past, on: true, at: now, queue: -1}
	switch h.pace = h.rate; {
	case h.rate == 0:
		h.pace = max(rate, first)
	case h.again > 0:
		h.pace, h.more = h.again, true
	case !h.held:
		h.pace, h.more = max(rate, cc.StartGain*h.rate), true
	case h.well >= h.after:
		h.pace, h.more = hasteMore*h.rate, true
	}
}

// sent counts a packet of it.
func (h *haste) sent(size int, data bool, now time.Time) {
	if h.trail, h.behind = h.trail+1, h.behind+size; data {
		h.n, h.bytes, h.last = h.n+h.trail, h.bytes+h.behind, now
		h.trail, h.behind = 0, 0
	}
}

// fates takes what became of the next n packets that went by the path.
func (h *haste) fates(n, lost int, v *cc.View) {
	if !h.on || h.told == h.n {
		return // of a repair behind it
	}
	if h.queue < 0 {
		h.queue = v.Queue
	}
	of := min(n, h.n-h.told)
	h.told, h.gone = h.told+of, h.gone+float64(lost)*float64(of)/float64(n)
	h.judge(v)
}

// end says that all of the burst has gone.
func (h *haste) end(v *cc.View) {
	if h.on && !h.over {
		h.over = true
		h.judge(v)
	}
}

// judge learns from the burst once it is over and its fate known.
func (h *haste) judge(v *cc.View) {
	if !h.on || !h.over || h.told < h.n {
		return
	}
	h.on = false
	if came := float64(h.bytes) * (float64(h.n) - h.gone) / float64(max(h.n, 1)); came < float64(hastePackets*v.MSS) {
		return // it was short, or met with a path that was dead for a while
	}
	// It came through as much slower than it went as its queue grew while it passed, and as
	// more of it was lost than the path loses at any speed.
	took := max(h.last.Sub(h.at), time.Duration(float64(h.bytes)/h.pace*float64(time.Second)))
	went, share := float64(h.bytes)/took.Seconds(), h.gone/float64(h.n)
	own := h.own(went, share)
	if h.past = append(h.past, fared{went, share, h.bytes}); len(h.past) > hasteBursts {
		h.past = slices.Delete(h.past, 0, 1)
	}
	grew := v.Queue - h.queue
	if grew < max(time.Millisecond, took/4) {
		grew = 0
	}
	through := min((1-share)/(1-min(own, maxLoss)), 1) * float64(took) / float64(took+grew)
	came, whole, brief := went*through, through >= hasteWhole, took < v.SRTT/hasteBrief
	// Bad weather that lasts for two bursts looks as if they had been too fast. The path is no
	// slower for that than it was seen to be: held to what came of each such pair, answers over
	// one that lost a sixth took a third longer after ten minutes, and ever longer.
	came = max(came, v.Bandwidth)
	if whole && went < hasteWhole*h.pace {
		return // there was not enough of it to go as fast as it might
	}
	if h.ill++; whole {
		h.ill = 0
	}
	switch {
	case !h.held && whole:
		if h.again = 0; !brief {
			h.rate = came
		} else if h.rate == 0 {
			h.rate = came / cc.StartGain
		}
	case !h.held && h.ill < 2:
		h.again = h.pace
	case !h.held:
		h.held, h.after = true, 1
		h.set(came)
	case h.more && whole && came > h.rate*(1+hasteMore)/2:
		h.after = 1
		h.set(came)
	case h.more:
		h.after = min(2*h.after, 64)
		h.well, h.ill = 0, 0
	case h.ill > 2 || h.ill > 1 && h.well == 0:
		h.set(came)
	case whole && !brief:
		h.well++
	}
}

func (h *haste) set(rate float64) { h.rate, h.again, h.well, h.ill = rate, 0, 0, 0 }

// own is how much of a burst that went at speed and lost share the path would have lost at
// any: what was lost of one that went slower, or all of share if one that went faster lost no
// more, and was no smaller, for a limiter lets the first of a burst through at any speed.
// (The least that any of the last lost was taken for it. On a path whose every burst was too
// fast, that was what the speed cost.)
func (h *haste) own(speed, share float64) float64 {
	slower, faster := 1.0, 1.0
	for _, b := range h.past {
		if b.speed*hasteMore <= speed {
			slower = min(slower, b.lost)
		} else if b.speed >= speed*hasteMore && b.bytes >= h.bytes {
			faster = min(faster, b.lost)
		}
	}
	if faster < 1 && share >= hasteWhole*faster {
		return share
	}
	if slower < 1 {
		return slower
	}
	return 0
}

// worst is the share lost of the worst of the last bursts, but for those that went so much
// faster than this one that it was the speed.
func (h *haste) worst() (share float64) {
	for _, b := range h.past {
		if b.speed <= h.pace*cc.StartGain {
			share = max(share, b.lost)
		}
	}
	return share
}
