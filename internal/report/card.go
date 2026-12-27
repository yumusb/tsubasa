// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package report turns tsubasa's live measurements into a "test while running"
// scorecard: feed it a sample of each path's account once a second and, after a
// window, it renders what the session's own accounts measured -- each path's
// round trip split into the path's and this end's queue, its rate and whether
// the path was full when it was measured, what each way lost, what repair left
// of it, and how long nothing got through -- and the session's Score.
package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/sizing"
)

// PathSample is one path as the link's account has it (link.PathStat).
type PathSample struct {
	ID           uint8
	Active       bool          // carries this end's traffic
	CarriesIn    bool          // and the peer's
	MinRTT       time.Duration // the path's, with no queue of this end's on it
	SRTT, RTTVar time.Duration
	Queue        time.Duration // this end's own queue on the way out, by the last report
	Rate         float64       // bytes a second: measured with the path full when Pressed, else the most seen carried
	Pressed      bool
	LossOut      float64 // of what this end sent on it, before repair; when OutKnown
	OutKnown     bool
	LossIn       float64 // of what the peer sent on it, before repair; when InKnown
	InKnown      bool
	Came, Went   uint64 // bytes received on it, and this end's the peer counted, in all
}

// Sample is the session at one look.
type Sample struct {
	At                   time.Time
	Paths                []PathSample
	Silent               bool   // every way to the peer asked and not answered: nothing gets through
	Sent                 uint64 // datagrams the peer has sent, in all; streams resend what they lose and are not counted
	Delivered, Recovered uint64 // those of them that reached this end, and that repair rebuilt
	Window               sizing.Window
}

// HopSample is one chain segment's measured quality, fed to ObserveHops for the
// link-aware per-hop section. Hop is 0-based (0 = the client's own segment).
type HopSample struct {
	Hop    int
	MinRTT time.Duration
	Loss   float64 // 0..1
	BtlBw  float64 // bytes/sec
	Win    sizing.Window
}

// hopAcc accumulates one hop's quality across the reporting window.
type hopAcc struct {
	minRTT   time.Duration
	peakBw   float64
	lastLoss float64
	win      sizing.Window
}

// pathAcc accumulates one path's samples.
type pathAcc struct {
	n, active           int
	minRTT              time.Duration
	srtt, rttvar, queue time.Duration // sums
	pressed, seen       float64       // the most measured with the path full, and the most seen otherwise
	lossOut, lossIn     float64       // sums, over nOut and nIn samples
	nOut, nIn           int
	came, went          uint64    // the last sample's
	cameMax, wentMax    float64   // the most in a second
	cameAll, wentAll    uint64    // in all,
	since               time.Time // from the first sample on
}

// Card accumulates samples over a window and renders a scorecard.
type Card struct {
	start     time.Time
	n         int
	last      Sample
	tally     tally
	sent      int64 // datagrams the peer sent
	came      int64 // those that reached this end
	recovered int64 // and those of them repair rebuilt
	silences  int   // times nothing began to get through
	inSilent  bool
	paths     map[uint8]*pathAcc
	window    sizing.Window

	hops map[int]*hopAcc // link-aware per-hop accumulation (nil until ObserveHops)
}

// New starts a fresh card at now.
func New(now time.Time) *Card { return &Card{start: now, paths: map[uint8]*pathAcc{}} }

// Observe folds one sample in; they come a second apart at the least. The
// counts of the first are what the others' are counted from.
func (c *Card) Observe(s Sample) {
	held := s.At.Sub(c.last.At)
	if c.n > 0 {
		c.tally.add(stateOf(c.last), held)
		c.sent += counted(s.Sent, c.last.Sent)
		c.came += counted(s.Delivered, c.last.Delivered)
		c.recovered += counted(s.Recovered, c.last.Recovered)
	}
	c.last = s
	c.n++
	if s.Silent && !c.inSilent {
		c.silences++
	}
	c.inSilent = s.Silent
	for _, p := range s.Paths {
		a := c.paths[p.ID]
		if a == nil {
			a = &pathAcc{came: p.Came, went: p.Went, since: s.At}
			c.paths[p.ID] = a
		}
		a.n++
		came, went := counterDelta(p.Came, a.came), counterDelta(p.Went, a.went)
		a.came, a.went = p.Came, p.Went
		a.cameAll, a.wentAll = a.cameAll+came, a.wentAll+went
		if c.n > 1 {
			a.cameMax, a.wentMax = max(a.cameMax, float64(came)/held.Seconds()), max(a.wentMax, float64(went)/held.Seconds())
		}
		if p.MinRTT > 0 && (a.minRTT == 0 || p.MinRTT < a.minRTT) {
			a.minRTT = p.MinRTT
		}
		a.srtt += p.SRTT
		a.rttvar += p.RTTVar
		a.queue += p.Queue
		if p.Pressed {
			a.pressed = max(a.pressed, p.Rate)
		} else {
			a.seen = max(a.seen, p.Rate)
		}
		if p.OutKnown {
			a.lossOut += p.LossOut
			a.nOut++
		}
		if p.InKnown {
			a.lossIn += p.LossIn
			a.nIn++
		}
		if p.Active {
			a.active++
		}
	}
	c.window = s.Window
}

// ObserveHops folds a per-hop chain snapshot in (link-aware). Each hop tracks the
// minimum RTT and peak bandwidth seen, and the most recent loss and window.
func (c *Card) ObserveHops(hs []HopSample) {
	if len(hs) == 0 {
		return
	}
	if c.hops == nil {
		c.hops = make(map[int]*hopAcc)
	}
	for _, h := range hs {
		a := c.hops[h.Hop]
		if a == nil {
			a = &hopAcc{}
			c.hops[h.Hop] = a
		}
		if h.MinRTT > 0 && (a.minRTT == 0 || h.MinRTT < a.minRTT) {
			a.minRTT = h.MinRTT
		}
		if h.BtlBw > a.peakBw {
			a.peakBw = h.BtlBw
		}
		a.lastLoss = h.Loss
		a.win = h.Win
	}
}

// counted is how far a count has come from last: from nothing, in a new session.
func counted(now, last uint64) int64 {
	if now < last {
		return int64(now)
	}
	return int64(now - last)
}

func counterDelta(last, first uint64) uint64 {
	if last < first {
		return 0
	}
	return last - first
}

// Render produces the human-readable scorecard, up to now.
func (c *Card) Render(now time.Time) string {
	const ms = time.Millisecond
	ran := now.Sub(c.start).Round(time.Second)
	var b strings.Builder
	fmt.Fprintf(&b, "\n═══ tsubasa scorecard · ran %s ═══\n", ran)
	if c.n == 0 {
		fmt.Fprintf(&b, "  (nothing sampled in this window)\n")
		return b.String()
	}
	ids := make([]int, 0, len(c.paths))
	for id := range c.paths {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	for _, id := range ids {
		a := c.paths[uint8(id)]
		mark := " "
		if a.active > 0 {
			mark = "*"
		}
		n := time.Duration(max(a.n, 1))
		rate := "rate not yet measured"
		switch {
		case a.pressed > 0:
			rate = fmt.Sprintf("%.1f Mbit/s with the path full", a.pressed*8/1e6)
		case a.seen > 0:
			rate = fmt.Sprintf("at least %.1f Mbit/s (never full)", a.seen*8/1e6)
		}
		fmt.Fprintf(&b, "  path %d%s    own %v · this end's queue %v · varies ±%v · way out %s\n",
			id, mark, a.minRTT.Round(ms), (a.queue / n).Round(ms), (a.rttvar / n).Round(ms), rate)
		mbit := func(bytes, per float64) float64 { return bytes * 8 / 1e6 / per }
		secs := max(now.Sub(a.since).Seconds(), 1)
		fmt.Fprintf(&b, "             came %.1f Mbit/s at most in a second (%.1f on average) · went %.1f (%.1f)\n",
			mbit(a.cameMax, 1), mbit(float64(a.cameAll), secs), mbit(a.wentMax, 1), mbit(float64(a.wentAll), secs))
		out, in := "not yet known", "not yet known"
		if a.nOut > 0 {
			out = fmt.Sprintf("%.2f%%", a.lossOut/float64(a.nOut)*100)
		}
		if a.nIn > 0 {
			in = fmt.Sprintf("%.2f%%", a.lossIn/float64(a.nIn)*100)
		}
		fmt.Fprintf(&b, "             lost before repair: %s of what was sent, %s of what came\n", out, in)
	}
	if c.sent > 0 {
		lost := min(max(1-float64(c.came)/float64(c.sent), 0), 1)
		fmt.Fprintf(&b, "  datagrams  %d received · %d rebuilt by repair · %.2f%% lost after it (%.2f%% before)\n",
			c.came, c.recovered, lost*100, min(lost+float64(c.recovered)/float64(c.sent), 1)*100)
	} else {
		fmt.Fprintf(&b, "  datagrams  none received: streams resend what they lose\n")
	}
	t := c.tally
	t.add(stateOf(c.last), now.Sub(c.last.At))
	measured := time.Duration((t.up + t.down) * float64(time.Second)).Round(time.Second) // the first look finds nothing yet
	if t.down > 0 {
		fmt.Fprintf(&b, "  available  %.1f%% of %s measured (nothing got through %d time(s), %.0fs in all)\n",
			t.up/(t.up+t.down)*100, measured, c.silences, t.down)
	} else {
		fmt.Fprintf(&b, "  available  all of %s measured\n", measured)
	}
	win := "none detected"
	if c.window.Hi >= c.window.Lo && c.window.Hi > 0 {
		win = fmt.Sprintf("IP-total [%d,%d] (dodged)", c.window.Lo+28, c.window.Hi+28)
	}
	fmt.Fprintf(&b, "  window     %s\n", win)
	c.renderChain(&b)
	if score, ok := t.score(); ok {
		fmt.Fprintf(&b, "  SCORE      %d / 100\n", score)
	} else {
		fmt.Fprintf(&b, "  SCORE      none: no round trip was measured\n")
	}
	return b.String()
}

// renderChain prints the link-aware per-hop section, ordered from the client
// outward, if any per-hop status was observed.
func (c *Card) renderChain(b *strings.Builder) {
	if len(c.hops) == 0 {
		return
	}
	const ms = time.Millisecond
	maxHop := 0
	for h := range c.hops {
		if h > maxHop {
			maxHop = h
		}
	}
	fmt.Fprintf(b, "  chain      %d hops (client outward)\n", len(c.hops))
	for h := 0; h <= maxHop; h++ {
		a := c.hops[h]
		if a == nil {
			continue
		}
		win := "no window"
		if a.win.Hi >= a.win.Lo && a.win.Hi > 0 {
			win = fmt.Sprintf("IP-total [%d,%d]", a.win.Lo+28, a.win.Hi+28)
		}
		fmt.Fprintf(b, "    hop%-7d minRTT %v · loss %.2f%% · bw %.1f Mbit/s · %s\n",
			h+1, a.minRTT.Round(ms), a.lastLoss*100, a.peakBw*8/1e6, win)
	}
}
