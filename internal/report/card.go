// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package report turns tsubasa's live measurements into a "test while running"
// scorecard: feed it a sample of each path's account once a second and, after a
// window, it renders what the session's own accounts measured -- each path's
// round trip split into the path's and this end's queue, its rate and whether
// the path was full when it was measured, what each way lost, what repair left
// of it, and how long nothing got through -- and a 0-100 score with a
// plain-language verdict. The score is a transparent heuristic (printed beside
// the numbers) weighted toward what decides experience: what the application
// still loses after repair, the time nothing got through counted as all lost.
package report

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/sizing"
)

// PathSample is one path as the link's account has it (link.PathStat).
type PathSample struct {
	ID           uint8
	Active       bool          // carries this end's traffic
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

// Sample is the session once a second.
type Sample struct {
	Paths                []PathSample
	Silent               bool   // every way to the peer asked and not answered: nothing gets through
	Delivered, Recovered uint64 // datagrams that reached this end, and those of them repair rebuilt (cumulative); streams resend what they lose and are not counted
	Up, Down             uint64 // the application's bytes each way, in all: what keeps a path busy, not its keepalives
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
	came, went          uint64 // the last sample's
	cameMax, wentMax    uint64 // the most in a second
	cameAll, wentAll    uint64 // in all, over the window
}

// Card accumulates samples over a window and renders a scorecard.
type Card struct {
	start    time.Time
	n        int
	silent   int // samples nothing got through in
	silences int // times it began
	inSilent bool
	paths    map[uint8]*pathAcc
	excess   []time.Duration // per sample that carried something: the active paths' round trip over the path's own
	lossIn   []float64       // per sample: what came lost before repair, over the paths that know
	up, down uint64          // the last sample's

	firstSet                       bool
	firstDelivered, firstRecovered uint64
	lastDelivered, lastRecovered   uint64
	window                         sizing.Window

	hops map[int]*hopAcc // link-aware per-hop accumulation (nil until ObserveHops)
}

// New starts a fresh card.
func New() *Card { return &Card{start: time.Now(), paths: map[uint8]*pathAcc{}} }

// Observe folds one sample in.
func (c *Card) Observe(s Sample) {
	c.n++
	if s.Silent {
		c.silent++
		if !c.inSilent {
			c.silences++
		}
	}
	c.inSilent = s.Silent
	var excess time.Duration
	var lossIn float64
	var nIn int
	moved := c.n > 1 && s.Up+s.Down > c.up+c.down
	c.up, c.down = s.Up, s.Down
	for _, p := range s.Paths {
		a := c.paths[p.ID]
		if a == nil {
			a = &pathAcc{came: p.Came, went: p.Went}
			c.paths[p.ID] = a
		}
		a.n++
		came, went := counterDelta(p.Came, a.came), counterDelta(p.Went, a.went)
		a.came, a.went = p.Came, p.Went
		a.cameMax, a.wentMax = max(a.cameMax, came), max(a.wentMax, went)
		a.cameAll, a.wentAll = a.cameAll+came, a.wentAll+went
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
			lossIn += p.LossIn
			nIn++
		}
		if p.Active {
			a.active++
			if p.MinRTT > 0 && p.SRTT > p.MinRTT {
				excess = max(excess, p.SRTT-p.MinRTT)
			}
		}
	}
	if moved { // an idle session's round trip says little: few samples, and none of its traffic
		c.excess = append(c.excess, excess)
	}
	if nIn > 0 {
		c.lossIn = append(c.lossIn, lossIn/float64(nIn))
	}
	if !c.firstSet {
		c.firstDelivered, c.firstRecovered, c.firstSet = s.Delivered, s.Recovered, true
	}
	c.lastDelivered, c.lastRecovered = s.Delivered, s.Recovered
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

func counterDelta(last, first uint64) uint64 {
	if last < first {
		return 0
	}
	return last - first
}

func (c *Card) delivered() uint64 { return counterDelta(c.lastDelivered, c.firstDelivered) }
func (c *Card) recovered() uint64 { return counterDelta(c.lastRecovered, c.firstRecovered) }

// lossBefore is what came lost before repair, over the window.
func (c *Card) lossBefore() float64 {
	if len(c.lossIn) == 0 {
		return 0
	}
	var sum float64
	for _, l := range c.lossIn {
		sum += l
	}
	return sum / float64(len(c.lossIn))
}

// lossAfter estimates what the application still loses of the datagrams
// that come: what came lost less the share repair rebuilt, both of the same
// way. Streams resend what they lose: with no datagrams, nothing.
func (c *Card) lossAfter() float64 {
	d := c.delivered()
	if d == 0 {
		return 0
	}
	return max(c.lossBefore()-float64(c.recovered())/float64(d), 0)
}

// unavailable is the share of the window nothing got through in.
func (c *Card) unavailable() float64 {
	if c.n == 0 {
		return 0
	}
	return float64(c.silent) / float64(c.n)
}

// base is the shortest of the active paths' own round trips.
func (c *Card) base() time.Duration {
	var b time.Duration
	for _, a := range c.paths {
		if a.active > 0 && a.minRTT > 0 && (b == 0 || a.minRTT < b) {
			b = a.minRTT
		}
	}
	return b
}

// excessP95 is the 95th percentile of the round trip's excess over the path's own.
func (c *Card) excessP95() time.Duration {
	if len(c.excess) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), c.excess...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[min(95*len(s)/100, len(s)-1)]
}

// Score is a 0-100 quality score: full marks less what breaks experience --
// what is still lost after repair, the time nothing got through counted as
// all of it lost -- and the round trip's excess over the path's own.
func (c *Card) Score() int {
	score := 100.0
	score -= math.Min(60, (c.lossAfter()+c.unavailable())*100*12) // 5% -> -60
	if base := c.base(); base > 0 {
		jitter := float64(c.excessP95()) / float64(base)
		score -= math.Min(25, jitter*100*0.5) // 50% over the path's own -> -25
	}
	return int(max(score, 0) + 0.5)
}

func verdict(s int) string {
	switch {
	case s >= 90:
		return "A — healthy"
	case s >= 75:
		return "B — good"
	case s >= 60:
		return "C — usable, room to improve"
	case s >= 40:
		return "D — degraded"
	default:
		return "F — poor"
	}
}

// Render produces the human-readable scorecard.
func (c *Card) Render() string {
	const ms = time.Millisecond
	ran := time.Since(c.start).Round(time.Second)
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
		mbit := func(bytes uint64, per float64) float64 { return float64(bytes) * 8 / 1e6 / per }
		secs := float64(max(a.n-1, 1)) // the first sample is where the counts start
		fmt.Fprintf(&b, "             came %.1f Mbit/s at most in a second (%.1f on average) · went %.1f (%.1f)\n",
			mbit(a.cameMax, 1), mbit(a.cameAll, secs), mbit(a.wentMax, 1), mbit(a.wentAll, secs))
		out, in := "not yet known", "not yet known"
		if a.nOut > 0 {
			out = fmt.Sprintf("%.2f%%", a.lossOut/float64(a.nOut)*100)
		}
		if a.nIn > 0 {
			in = fmt.Sprintf("%.2f%%", a.lossIn/float64(a.nIn)*100)
		}
		fmt.Fprintf(&b, "             lost before repair: %s of what was sent, %s of what came\n", out, in)
	}
	if d := c.delivered(); d > 0 {
		fmt.Fprintf(&b, "  datagrams  %d received · %d rebuilt by repair · %.2f%% lost after it (%.2f%% before)\n",
			d, c.recovered(), c.lossAfter()*100, c.lossBefore()*100)
	} else {
		fmt.Fprintf(&b, "  datagrams  none received: streams resend what they lose\n")
	}
	if c.silent > 0 {
		fmt.Fprintf(&b, "  available  %.1f%% of %s (nothing got through %d time(s), %ds in all)\n",
			(1-c.unavailable())*100, ran, c.silences, c.silent)
	} else {
		fmt.Fprintf(&b, "  available  all of %s\n", ran)
	}
	win := "none detected"
	if c.window.Hi >= c.window.Lo && c.window.Hi > 0 {
		win = fmt.Sprintf("IP-total [%d,%d] (dodged)", c.window.Lo+28, c.window.Hi+28)
	}
	fmt.Fprintf(&b, "  window     %s\n", win)
	c.renderChain(&b)
	score := c.Score()
	fmt.Fprintf(&b, "  SCORE      %d / 100  (%s)\n", score, verdict(score))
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
