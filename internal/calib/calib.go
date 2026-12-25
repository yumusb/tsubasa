// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package calib is tsubasa's self-calibration brain: a qbreak-style size sweep
// running inside the data plane. The receiver asks its peer (via PROBEREQ) to
// send PROBE datagrams at a spread of wire sizes; sizes whose probes never
// arrive are inside the path's drop window. A coarse sweep locates the window,
// then a binary search pins each edge to the byte. The result is handed back so
// the relay can tell the peer to shape its egress accordingly -- no operator
// needs to run qbreak or hard-code -window.
//
// The Calibrator only measures and decides; sending probe requests and applying
// the result are injected by the relay, so this package has no socket or link
// dependency and is unit-testable against a synthetic path.
//
// A probe that does not arrive is evidence of a drop window only if its request
// arrived, and neither is acknowledged. So every request after the first also
// asks for a canary -- the smallest size already seen to pass. The canary back
// without the size under test means the size was dropped; neither back means the
// request, or everything, was lost, and the question is asked again. A run that
// cannot get an answer says so and changes nothing, rather than shaping the
// tunnel around a window that is not there.
package calib

import (
	"context"
	"log"
	"math"
	mrand "math/rand/v2"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// Settings tunes a Calibrator. Zero fields take sane defaults.
type Settings struct {
	Sizes        []int         // coarse sweep wire sizes (ascending); each run moves each a little (coarse)
	Repeat       int           // probes per size; >=1 arrival means "passes"
	RoundTimeout time.Duration // wait for arrivals per round
	Interval     time.Duration // gap between full re-calibrations, give or take intervalSpread
	MinWire      int           // smallest size the bisection will probe
	MaxWire      int           // largest legal wire size (PMTU cap / ceiling)
	DiscoverMTU  bool          // also probe for the largest non-fragmenting wire size
	Logger       *log.Logger
	// Watched, when set, says that somebody watches for sizes that do not arrive, and
	// would have a run made (Look). Without that runs are made unasked.
	Watched func() bool
}

const (
	maxProbeWire   = 0xFFFF
	maxProbeRepeat = 0xFF

	// askAttempts is how many requests running may come back empty before the
	// run gives up on a question as inconclusive. A request comes back empty
	// when it is lost, so a question on a path that is there fails with about
	// the eighth power of the loss rate: one in 15000 at 30 % loss, and a run
	// asks about thirty. askRounds bounds a question whatever comes back.
	askAttempts = 8
	askRounds   = 24

	// A size is taken for dropped when a size the path passes would have lost
	// that many probes running less often than once in dropDoubt, at the loss
	// the probes of a size known to pass showed beside them (dropped, below).
	// maxAsk is the most probes of one size asked for in one request.
	dropDoubt = 1e-6
	maxAsk    = 16
	// retryAfter is how soon an inconclusive run is tried again, doubling up to
	// the regular interval.
	retryAfter = 15 * time.Second

	// A run moves each coarse size by up to a quarter of the gap to its nearer
	// neighbour, and at most coarseJitter bytes; and runs come Interval apart give
	// or take intervalSpread of it. The same sizes at the same beat every few
	// minutes would be a signature of the flow; the edges are bisected to the
	// byte whatever sizes the coarse sweep started from.
	coarseJitter   = 16
	intervalSpread = 0.2
)

func (s Settings) withDefaults() Settings {
	if len(s.Sizes) == 0 {
		s.Sizes = []int{64, 128, 256, 320, 384, 448, 512, 576, 704, 896, 1152, 1400}
	} else {
		s.Sizes = append([]int(nil), s.Sizes...)
	}
	if s.Repeat <= 0 {
		s.Repeat = 3
	} else if s.Repeat > maxProbeRepeat {
		s.Repeat = maxProbeRepeat
	}
	if s.RoundTimeout <= 0 {
		s.RoundTimeout = 600 * time.Millisecond
	}
	if s.Interval <= 0 {
		s.Interval = 5 * time.Minute
	}
	if s.MinWire <= 0 {
		s.MinWire = 48
	} else if s.MinWire > maxProbeWire {
		s.MinWire = maxProbeWire
	}
	if s.MaxWire <= 0 {
		s.MaxWire = 1452
	} else if s.MaxWire > maxProbeWire {
		s.MaxWire = maxProbeWire
	}
	if s.MaxWire < s.MinWire {
		s.MaxWire = s.MinWire
	}
	clean := s.Sizes[:0]
	for _, sz := range s.Sizes {
		switch {
		case sz <= 0:
			continue
		case sz < s.MinWire:
			sz = s.MinWire
		case sz > s.MaxWire:
			sz = s.MaxWire
		}
		clean = append(clean, sz)
	}
	if len(clean) == 0 {
		clean = []int{s.MinWire}
	}
	sort.Ints(clean)
	dedup := clean[:0]
	for _, sz := range clean {
		if len(dedup) == 0 || dedup[len(dedup)-1] != sz {
			dedup = append(dedup, sz)
		}
	}
	s.Sizes = dedup
	return s
}

// Calibrator drives the sweep. sendReq emits a PROBEREQ; onResult is called with
// each discovered window (an inactive Window means "no shaping needed").
type Calibrator struct {
	s        Settings
	sendReq  func(gen uint32, specs []frame.ProbeSpec) error
	onResult func(win sizing.Window, maxWire int)
	look     chan struct{} // Look
	found    bool          // the last run found a window, or a path that takes less than MaxWire

	mu      sync.Mutex
	gen     uint32
	pending map[uint32]map[int]int // gen -> (probe size -> arrivals)

	canary int // a size known to pass, asked for beside every question (0: none yet)

	// rng draws the sizes' offsets and the order of a request. nil is the
	// process's own; a test sets one with a seed, so that a run on a lossy path
	// is the same run every time.
	rng *mrand.Rand
}

func (c *Calibrator) intN(n int) int {
	if c.rng != nil {
		return c.rng.IntN(n)
	}
	return mrand.IntN(n)
}

func (c *Calibrator) shuffle(n int, swap func(i, j int)) {
	if c.rng != nil {
		c.rng.Shuffle(n, swap)
		return
	}
	mrand.Shuffle(n, swap)
}

// New builds a Calibrator. sendReq must transmit a PROBEREQ to the peer;
// onResult receives each calibration outcome.
func New(s Settings, sendReq func(uint32, []frame.ProbeSpec) error, onResult func(sizing.Window, int)) *Calibrator {
	return &Calibrator{
		s:        s.withDefaults(),
		sendReq:  sendReq,
		onResult: onResult,
		look:     make(chan struct{}, 1),
		pending:  make(map[uint32]map[int]int),
	}
}

// Look has a run made as soon as one may be again: datagrams of some size do not arrive.
func (c *Calibrator) Look() {
	select {
	case c.look <- struct{}{}:
	default:
	}
}

func (c *Calibrator) logf(format string, a ...any) {
	if c.s.Logger != nil {
		c.s.Logger.Printf(format, a...)
	}
}

// OnProbe records that a probe of the given size arrived. The relay feeds every
// inbound EventProbe here.
func (c *Calibrator) OnProbe(gen uint32, size int) {
	c.mu.Lock()
	if m := c.pending[gen]; m != nil {
		m[size]++
	}
	c.mu.Unlock()
}

// Run calibrates when it is told to (Look) until ctx is done; and unasked every Interval
// where nobody watches (Settings.Watched), or while there is something to keep clear of,
// which may be gone. A run is a burst of datagrams of a dozen sizes, three of each,
// which nothing else sends, and it finds nothing on nearly every path: it is not made for
// nothing. One that finds nothing though it was told to look puts the next off, for longer
// each time; one that could not get its answers applies nothing and is tried again sooner.
func (c *Calibrator) Run(ctx context.Context) {
	if !c.watched() {
		c.Look()
	}
	var again <-chan time.Time
	var ready time.Time
	retry, rest := retryAfter, retryAfter
	for {
		select {
		case <-ctx.Done():
			return
		case <-again:
		case <-c.look:
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Until(ready)):
			}
		}
		again = nil
		done := c.runOnce(ctx)
		select {
		case <-c.look: // said while it was made: it has answered that
		default:
		}
		if !done {
			again = time.After(min(retry, c.nextInterval()))
			retry *= 2
			continue
		}
		retry = retryAfter
		if c.found {
			rest = retryAfter
		}
		ready = time.Now().Add(rest)
		if !c.found {
			rest = min(2*rest, c.s.Interval)
		}
		if c.found || !c.watched() {
			again = time.After(c.nextInterval())
		}
	}
}

func (c *Calibrator) watched() bool { return c.s.Watched != nil && c.s.Watched() }

// nextInterval draws the wait until the next regular run: Interval, give or
// take intervalSpread of it.
func (c *Calibrator) nextInterval() time.Duration {
	return time.Duration(float64(c.s.Interval) * (1 - intervalSpread + 2*intervalSpread*mrand.Float64()))
}

// runOnce measures the window and, if asked, the path MTU, and hands them on only
// when every question along the way was answered.
func (c *Calibrator) runOnce(ctx context.Context) bool {
	win, ok := c.Calibrate(ctx)
	if !ok {
		return false
	}
	maxWire := c.s.MaxWire
	if c.s.DiscoverMTU {
		if maxWire, ok = c.discoverMTU(ctx, win); !ok {
			c.logf("calibrate: path MTU probing got no answer; keeping the previous shaping")
			return false
		}
	}
	c.found = win.Hi >= win.Lo && win.Hi > 0 || maxWire < c.s.MaxWire
	c.onResult(win, maxWire)
	return true
}

// discoverMTU probes for the largest wire size that survives the path above the
// drop window. Oversized datagrams the path would have to fragment are dropped by
// the same length filters (and never IP-fragment cleanly anyway), so the largest
// size whose probes still arrive is the usable MTU. It returns the configured
// ceiling when the ceiling already passes or a passing floor can't be
// established (conservative: never raises above the ceiling, never reduces on an
// inconclusive probe). ok is false when a question went unanswered.
func (c *Calibrator) discoverMTU(ctx context.Context, win sizing.Window) (maxWire int, ok bool) {
	ceiling := c.s.MaxWire
	drop, ok := c.dropped(ctx, ceiling)
	if !ok {
		return 0, false
	}
	if !drop {
		return ceiling, true // the full configured MTU is usable
	}
	floor := c.s.MinWire
	if win.Hi >= win.Lo && win.Hi > 0 && win.Hi+1 > floor {
		floor = win.Hi + 1 // first size above the window that should pass
	}
	if floor >= ceiling {
		return ceiling, true
	}
	if drop, ok = c.dropped(ctx, floor); !ok {
		return 0, false
	} else if drop {
		return ceiling, true // no passing floor: keep the configured ceiling
	}
	lo, hi := floor, ceiling // invariant: lo passes, hi drops
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		if drop, ok = c.dropped(ctx, mid); !ok {
			return 0, false
		} else if drop {
			hi = mid
		} else {
			lo = mid
		}
	}
	c.logf("calibrate: PMTU wire %d (IP total %d); ceiling %d fragments", lo, lo+28, ceiling)
	return lo, true
}

// Calibrate runs one coarse sweep plus edge refinement. ok is false if the run
// was cancelled, the path is unusable (nothing passes), or a question went
// unanswered.
func (c *Calibrator) Calibrate(ctx context.Context) (sizing.Window, bool) {
	c.canary = 0 // every run finds its own: the window may have moved onto the last one
	sizes := c.coarse()
	passed := make(map[int]bool, len(sizes))
	anyPass := false
	for attempt := 0; attempt < askAttempts && !anyPass; attempt++ {
		counts, ok := c.round(ctx, sizes)
		if !ok {
			return sizing.Window{}, false
		}
		for _, sz := range sizes {
			if counts[sz] > 0 {
				passed[sz], anyPass = true, true
			}
		}
	}
	if !anyPass {
		c.logf("calibrate: no size passed; path unusable or peer not responding")
		return sizing.Window{}, false
	}
	for _, sz := range sizes { // ascending: the smallest that passed
		if passed[sz] {
			c.canary = sz
			break
		}
	}
	// A coarse size with no arrivals may only have lost its probes: ask again,
	// with the canary to show the request got through.
	for _, sz := range sizes {
		if passed[sz] {
			continue
		}
		drop, ok := c.dropped(ctx, sz)
		if !ok {
			c.logf("calibrate: no answer about size %d; keeping the previous shaping", sz)
			return sizing.Window{}, false
		}
		passed[sz] = !drop
	}

	win, found, ok := c.detect(ctx, sizes, passed)
	if !ok {
		c.logf("calibrate: window edges got no answer; keeping the previous shaping")
		return sizing.Window{}, false
	}
	if !found {
		c.logf("calibrate: no drop window detected (all probed sizes pass)")
		return sizing.Window{}, true // valid result: shape nothing
	}
	c.logf("calibrate: drop window wire [%d,%d] (IP total [%d,%d])",
		win.Lo, win.Hi, win.Lo+28, win.Hi+28)
	return win, true
}

// detect finds the window from coarse results and refines both edges to the byte.
// found is false when nothing is dropped; ok is false when a question went
// unanswered.
func (c *Calibrator) detect(ctx context.Context, sizes []int, passed map[int]bool) (win sizing.Window, found, ok bool) {
	n := len(sizes)

	loIdx := -1 // pass -> drop transition
	for i := 0; i+1 < n; i++ {
		if passed[sizes[i]] && !passed[sizes[i+1]] {
			loIdx = i
			break
		}
	}
	if loIdx == -1 {
		return sizing.Window{}, false, true
	}
	hiIdx := -1 // drop -> pass transition above loIdx
	for j := loIdx + 1; j+1 < n; j++ {
		if !passed[sizes[j]] && passed[sizes[j+1]] {
			hiIdx = j
			break
		}
	}

	loEdge, ok := c.lowerEdge(ctx, sizes[loIdx], sizes[loIdx+1]) // first dropped size
	if !ok {
		return sizing.Window{}, false, false
	}
	hiEdge := c.s.MaxWire // default: drop reaches the MTU
	if hiIdx != -1 {
		if hiEdge, ok = c.upperEdge(ctx, sizes[hiIdx], sizes[hiIdx+1]); !ok { // last dropped size
			return sizing.Window{}, false, false
		}
	}
	if hiEdge < loEdge {
		hiEdge = loEdge
	}
	return sizing.Window{Lo: loEdge, Hi: hiEdge}, true, true
}

// lowerEdge returns the smallest dropped size, given loPass passes and hiDrop drops.
func (c *Calibrator) lowerEdge(ctx context.Context, loPass, hiDrop int) (int, bool) {
	if loPass < c.s.MinWire {
		loPass = c.s.MinWire
	}
	for hiDrop-loPass > 1 {
		mid := (loPass + hiDrop) / 2
		drop, ok := c.dropped(ctx, mid)
		if !ok {
			return 0, false
		}
		if drop {
			hiDrop = mid
		} else {
			loPass = mid
		}
	}
	return hiDrop, true
}

// upperEdge returns the largest dropped size, given loDrop drops and hiPass passes.
func (c *Calibrator) upperEdge(ctx context.Context, loDrop, hiPass int) (int, bool) {
	for hiPass-loDrop > 1 {
		mid := (loDrop + hiPass) / 2
		drop, ok := c.dropped(ctx, mid)
		if !ok {
			return 0, false
		}
		if drop {
			loDrop = mid
		} else {
			hiPass = mid
		}
	}
	return loDrop, true
}

// dropped asks whether the path drops datagrams of size. One arrival says it does not. No arrival
// says it does only when a size known to pass (the canary) came back beside it, to show that the
// request arrived, and then only when chance no longer explains it. How many probes that takes
// depends on the loss, which is measured where it matters: the canary's probes go in the same
// flights, shuffled among the size's. The size is taken for dropped when, at that loss (drawn
// towards a half while little is known of it), a passing size would have lost all its probes less
// often than dropDoubt; until then it is asked again. (Two answers were believed once: wrong once
// in a hundred runs at 30 % loss, each time a window or a path MTU that is not there.)
//
// ok is false when the requests stopped being answered, or ctx is done.
func (c *Calibrator) dropped(ctx context.Context, size int) (drop, ok bool) {
	var lost, canarySent, canaryGot int // in the requests that arrived: the size's probes, all lost, and the canary's
	count := c.s.Repeat
	for empty, rounds := 0, 0; empty < askAttempts && rounds < askRounds; rounds++ {
		counts, live := c.ask(ctx, size, count)
		if !live {
			return false, false
		}
		switch {
		case counts[size] > 0:
			return false, true
		case size != c.canary && counts[c.canary] > 0:
			empty = 0
			lost += count
			canarySent += count
			canaryGot += min(counts[c.canary], count)
			// The loss the canary showed, with one probe lost and one arrived
			// added: three probes that all arrived do not say the path loses none.
			loss := float64(canarySent-canaryGot+1) / float64(canarySent+2)
			need := int(math.Ceil(math.Log(dropDoubt) / math.Log(loss)))
			if lost >= need {
				return true, true
			}
			count = min(max(need-lost, c.s.Repeat), maxAsk)
		default:
			empty++ // nothing came back: the request was lost, or the path is
		}
	}
	return false, false
}

// coarse is this run's coarse sweep: each configured size moved by up to a
// quarter of the gap to its nearer neighbour (and at most coarseJitter bytes),
// kept within [MinWire, MaxWire], ascending and without repeats. A quarter of
// the gap each way keeps every size between its neighbours' moved positions, so
// the sweep covers the range as evenly as the configured one does.
func (c *Calibrator) coarse() []int {
	base := c.s.Sizes
	out := make([]int, 0, len(base))
	for i, sz := range base {
		gap := coarseJitter * 4
		if i > 0 {
			gap = min(gap, sz-base[i-1])
		}
		if i+1 < len(base) {
			gap = min(gap, base[i+1]-sz)
		}
		if j := gap / 4; j > 0 {
			sz += c.intN(2*j+1) - j
		}
		out = append(out, max(c.s.MinWire, min(c.s.MaxWire, sz)))
	}
	sort.Ints(out)
	return slices.Compact(out)
}

// round sends one PROBEREQ for sizes (and the canary, once there is one) and
// tallies arrivals after RoundTimeout. ok is false if cancelled. The sizes go in
// a shuffled order, so that requests are not one staircase every time.
func (c *Calibrator) round(ctx context.Context, sizes []int) (map[int]int, bool) {
	specs := make([]frame.ProbeSpec, 0, len(sizes)+1)
	asked := false
	for _, sz := range sizes {
		specs = append(specs, frame.ProbeSpec{Size: uint16(sz), Count: uint8(c.s.Repeat)})
		asked = asked || sz == c.canary
	}
	if c.canary != 0 && !asked {
		specs = append(specs, frame.ProbeSpec{Size: uint16(c.canary), Count: uint8(c.s.Repeat)})
	}
	return c.request(ctx, specs)
}

// ask sends one PROBEREQ for count probes of size and as many of the canary.
func (c *Calibrator) ask(ctx context.Context, size, count int) (map[int]int, bool) {
	specs := []frame.ProbeSpec{{Size: uint16(size), Count: uint8(count)}}
	if c.canary != 0 && size != c.canary {
		specs = append(specs, frame.ProbeSpec{Size: uint16(c.canary), Count: uint8(count)})
	}
	return c.request(ctx, specs)
}

// request sends specs as one PROBEREQ and tallies what arrives.
func (c *Calibrator) request(ctx context.Context, specs []frame.ProbeSpec) (map[int]int, bool) {
	c.shuffle(len(specs), func(i, j int) { specs[i], specs[j] = specs[j], specs[i] })
	c.mu.Lock()
	c.gen++
	gen := c.gen
	c.pending[gen] = make(map[int]int)
	c.mu.Unlock()

	if err := c.sendReq(gen, specs); err != nil {
		c.logf("probe req: %v", err)
	}
	select {
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, gen)
		c.mu.Unlock()
		return nil, false
	case <-time.After(c.s.RoundTimeout):
	}
	c.mu.Lock()
	counts := c.pending[gen]
	delete(c.pending, gen)
	c.mu.Unlock()
	return counts, true
}
