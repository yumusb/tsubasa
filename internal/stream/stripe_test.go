// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"math"
	mrand "math/rand"
	"strconv"
	"testing"
	"time"
)

// pmf is the chance of exactly k of n, each with chance q, straight from the
// definition.
func pmf(n, k int, q float64) float64 {
	lg := func(x int) float64 { v, _ := math.Lgamma(float64(x) + 1); return v }
	return math.Exp(lg(n) - lg(k) - lg(n-k) + float64(k)*math.Log(q) + float64(n-k)*math.Log1p(-q))
}

// coveredSlow is covered by its definition: every count of the stripe's own
// packets lost, and for each every count of repairs arriving.
func coveredSlow(p float64, need, srcs, reps int) float64 {
	chance := 0.0
	for y := 0; y <= srcs; y++ {
		for a := 0; a <= reps; a++ {
			if a >= need+2*y {
				chance += pmf(srcs, y, p) * pmf(reps, a, 1-p)
			}
		}
	}
	return chance
}

// repairsToAdd is the fewest repairs that, added to those on their way, make
// covered at least conf: what a sender, which decides one repair at a time,
// comes to send.
func repairsToAdd(p float64, need, srcs, reps int, conf float64) int {
	if covered(p, need, srcs, reps) >= conf {
		return 0
	}
	// More repairs never make it less likely: the fewest are found by
	// doubling, then halving.
	hi := 1
	for covered(p, need, srcs, reps+hi) < conf {
		if hi >= 1<<12 {
			return hi
		}
		hi *= 2
	}
	lo := hi/2 + 1
	if hi == 1 {
		lo = 1
	}
	for lo < hi {
		mid := (lo + hi) / 2
		if covered(p, need, srcs, reps+mid) >= conf {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo
}

func TestBinomRowIsTheDistribution(t *testing.T) {
	for _, q := range []float64{0.0005, 0.01, 0.2, 0.5, 0.7, 0.9, 0.997, 0.99995} {
		for _, n := range []int{0, 1, 2, 7, 64, 200, 600} {
			row := binomRow(n, q)
			sum := 0.0
			for k, got := range row {
				sum += got
				if want := pmf(n, k, q); math.Abs(got-want) > 1e-9+1e-6*want {
					t.Fatalf("q %v n %d: the chance of %d is %v, by the definition %v", q, n, k, got, want)
				}
			}
			if math.Abs(sum-1) > 1e-9 {
				t.Fatalf("q %v n %d: the chances add up to %v", q, n, sum)
			}
		}
	}
}

func TestCoveredAgainstItsDefinition(t *testing.T) {
	for _, p := range []float64{0.003, 0.02, 0.1, 0.2, 0.3, 0.5, 0.8} {
		for _, srcs := range []int{0, 1, 5, 20, 64} {
			for _, need := range []int{-3, 0, 1, 2, 9, 40} {
				for _, reps := range []int{0, 1, 2, 3, 10, 41, 90, 160} {
					got, want := covered(p, need, srcs, reps), coveredSlow(p, need, srcs, reps)
					if math.Abs(got-want) > 1e-9 {
						t.Fatalf("p %v need %d, %d packets and %d repairs on their way: covered %v, by the definition %v", p, need, srcs, reps, got, want)
					}
				}
			}
		}
	}
	// With no loss measured, what is on its way arrives.
	if covered(0, 4, 10, 4) != 1 || covered(0, 4, 10, 3) != 0 || covered(0, 0, 10, 0) != 1 {
		t.Fatal("no loss: repairs to the count of what is missing cover it, fewer do not")
	}
}

// repairsToAdd is the fewest: that many make it sure, one fewer does not;
// and more missing, or more loss, never takes fewer.
func TestRepairsToAddIsTheFewestThatDo(t *testing.T) {
	for _, conf := range []float64{0.5, sure} {
		for _, p := range []float64{0, 0.003, 0.01, 0.05, 0.1, 0.2, 0.3, 0.4, 0.6, 0.8} {
			for _, srcs := range []int{0, 1, 8, 64} {
				prev := 0
				for need := 0; need <= 64; need += 1 + need/8 {
					for _, reps := range []int{0, 3, 30} {
						add := repairsToAdd(p, need, srcs, reps, conf)
						if covered(p, need, srcs, reps+add) < conf {
							t.Fatalf("p %v need %d srcs %d reps %d: %d more leave it at %v, under %v", p, need, srcs, reps, add, covered(p, need, srcs, reps+add), conf)
						}
						if add > 0 && covered(p, need, srcs, reps+add-1) >= conf {
							t.Fatalf("p %v need %d srcs %d reps %d: %d more, one fewer would do", p, need, srcs, reps, add)
						}
						if reps == 0 {
							if add < prev {
								t.Fatalf("p %v srcs %d: short of %d takes %d repairs, short of less took %d", p, srcs, need, add, prev)
							}
							prev = add
						}
					}
				}
			}
		}
	}
}

// What the rule comes to in the cases it is for. Ahead of loss, at the end
// of a burst: 52 packets on a path losing 3 % get what makes the response
// whole 97 times in 100. Behind loss: a stripe short of twenty symbols on a
// path losing three in ten is sent thirty-six.
func TestRepairsInTheCasesTheyAreFor(t *testing.T) {
	for _, c := range []struct {
		p                float64
		need, srcs, reps int
		conf             float64
		lo, hi           int
	}{
		{0.03, 0, 52, 0, sure, 8, 12}, // a 64 kB response, sure
		{0.075, 0, 52, 0, sure, 16, 24},
		{0.2, 0, 32, 0, sure, 24, 40},
		{0.01, 0, 1, 0, sure, 0, 0},   // one packet, lost one time in a hundred: sure enough as it is
		{0.05, 0, 1, 0, sure, 2, 2},   // one in twenty: a copy of it, in two halves
		{0.3, 0, 64, 0, 0.5, 50, 58},  // a full stripe mid-stream: what the path will take of it, as likely as not
		{0.001, 0, 64, 0, 0.5, 0, 0},  // and nothing where it takes nothing
		{0.3, 20, 0, 0, sure, 33, 38}, // short of twenty symbols
		{0.3, 20, 0, 30, sure, 3, 8},  // with thirty on their way
		{0.01, 2, 0, 0, sure, 2, 2},   // one packet lost on a clean path: its two halves
	} {
		if got := repairsToAdd(c.p, c.need, c.srcs, c.reps, c.conf); got < c.lo || got > c.hi {
			t.Errorf("loss %v, short of %d, %d packets and %d repairs on their way, to %v: %d repairs, want %d to %d", c.p, c.need, c.srcs, c.reps, c.conf, got, c.lo, c.hi)
		}
	}
}

// The tunnel's count goes back in a few bytes.
func TestTheCountThatGoesBackIsSmall(t *testing.T) {
	if got := appendSeen(nil, lossSpan, lossSpan); len(got) > seenRoom {
		t.Fatalf("the count goes back in %d bytes, %d at most", len(got), seenRoom)
	}
}

// An end that listens: it asks, the far end answers with far more than it was
// sent, and it acknowledges. On a path losing a fifth both ways its own count
// rests on its request, which arrived; the far end's, on every
// acknowledgement that did or did not -- as the tunnel counts them, for
// reports have no numbers of the connection's. Its next request goes with
// the repairs that loss calls for, where it went with none.
func TestAListenersNextRequestIsSizedByWhatTheFarEndCounted(t *testing.T) {
	h := newHand(t, true)
	rng := mrand.New(mrand.NewSource(11))
	lose := func(int, []byte) bool { return rng.Float64() < 0.2 }
	acks, acksLost := 0, 0
	h.b.cfg.Arrived = func() (uint64, uint64) { return uint64(acks - acksLost), uint64(acks) } // the tunnel under it
	s, _ := h.a.Open("x:1")
	s.sendQ.push(randomBytes(300))
	h.trip(nil, nil)
	answer := h.peer()
	for round := 0; round < 40; round++ {
		answer.sendQ.push(randomBytes(20_000))
		h.turn(h.b)
		h.wait(20 * time.Millisecond)
		for len(h.ba) > 0 { // the listener hears them two at a time and acknowledges each pair
			n := min(2, len(h.ba))
			pair := h.ba[:n]
			h.ba = h.ba[n:]
			for _, p := range pair {
				if !lose(0, p) {
					h.a.onPacket(append([]byte(nil), p...), h.now)
				}
			}
			h.a.ackNow = true
			h.turn(h.a)
		}
		taken(s)
		h.wait(20 * time.Millisecond)
		h.deliver(h.b, func(i int, p []byte) bool {
			acks++
			if lose(i, p) {
				acksLost++
				return true
			}
			return false
		})
	}
	lostShare := float64(acksLost) / float64(acks)
	if h.a.loss.seen > 16 {
		t.Fatalf("the listener's own count rests on %d packets: this is no listener", h.a.loss.seen)
	}
	if d := h.a.told.share - lostShare; h.a.told.seen < lossRecent || d > 0.06 || d < -0.06 {
		t.Fatalf("the listener was told %.3f over %d packets; %.3f of its %d packets were lost", h.a.told.share, h.a.told.seen, lostShare, acks)
	}
	// The next request, and the silence that closes its stripe.
	h.turn(h.a)
	h.ab = nil
	s.sendQ.push(randomBytes(300))
	h.turn(h.a)
	h.wait(stripeQuiet)
	h.turn(h.a)
	repairs := 0
	for _, p := range h.ab {
		if has(p, fRepair) {
			repairs++
		}
	}
	if repairs < 3 {
		t.Errorf("a request of 300 bytes on a path that loses %.0f %% of this end's packets went with %d repairs", 100*lostShare, repairs)
	}
	t.Logf("%d of the listener's %d packets lost (%.3f); it was told %.3f over %d; its request went with %d repairs",
		acksLost, acks, lostShare, h.a.told.share, h.a.told.seen, repairs)
}

// An end that is sending and has nothing to report still says what the
// tunnel counted of the far end's packets: with its data, once more have
// arrived.
func TestTheCountGoesBackWithDataWhenNoReportGoes(t *testing.T) {
	h := newHand(t, true)
	h.b.cfg.Arrived = func() (uint64, uint64) { return 900, 1000 }
	s, _ := h.a.Open("x:1")
	s.sendQ.push(randomBytes(300))
	h.trip(nil, nil)
	answer := h.peer()
	h.trip(nil, nil) // whatever the two still owe each other
	h.ba = nil
	sends := func() (seen, reports int) {
		answer.sendQ.push(randomBytes(3000))
		h.turn(h.b)
		for _, p := range h.ba {
			if has(p, fSeen) {
				seen++
			}
			if has(p, fTally) {
				reports++
			}
		}
		h.ba = nil
		return
	}
	if seen, reports := sends(); seen != 0 || reports != 0 {
		t.Fatalf("with nothing new arrived: %d packets with the count, %d with a report", seen, reports)
	}
	h.b.seenSaid = seenEvery // as many more of the far end's packets have arrived
	if seen, reports := sends(); seen != 1 || reports != 0 {
		t.Fatalf("after %d more packets arrived: %d packets with the count, %d with a report", seenEvery, seen, reports)
	}
	if seen, _ := sends(); seen != 0 {
		t.Fatalf("the count went again with nothing new to it")
	}
}

// A connection's first response, on a path the tunnel below has found to lose
// a fifth of what the far end sends: the asking end says so with its request,
// and the response is followed by the repairs that calls for. With nothing
// known of the path it is followed by none.
func TestAFirstResponseIsSizedByWhatTheTunnelCounted(t *testing.T) {
	repairs := func(arrived func() (uint64, uint64)) (n int, told lossShare) {
		h := newHand(t, true)
		h.a.cfg.Arrived = arrived
		s, _ := h.a.Open("x:1")
		s.sendQ.push(randomBytes(300))
		h.turn(h.a)
		if arrived != nil && (len(h.ab) == 0 || !has(h.ab[0], fSeen)) {
			t.Fatal("the request went without the tunnel's count")
		}
		h.wait(20 * time.Millisecond)
		h.deliver(h.b, nil)
		h.ba = nil
		h.peer().sendQ.push(randomBytes(64 << 10))
		h.turn(h.b)
		h.wait(stripeQuiet)
		h.turn(h.b)
		for _, p := range h.ba {
			if has(p, fRepair) {
				n++
			}
		}
		return n, h.b.told
	}
	if n, _ := repairs(nil); n != 0 {
		t.Fatalf("a first response on a path nothing is known of went with %d repairs", n)
	}
	n, told := repairs(func() (uint64, uint64) { return 320, 400 })
	if told.seen != 400 || told.share < 0.19 || told.share > 0.21 {
		t.Fatalf("the answering end was told %v over %d, the tunnel counted 80 lost of 400", told.share, told.seen)
	}
	// 64 kB is some 55 packets, a fifth of them 11, two repairs to a packet.
	if n < 22 {
		t.Errorf("a first response of 64 kB on a path losing a fifth went with %d repairs", n)
	}
	t.Logf("a first response of 64 kB, the far end having been told of a fifth lost: %d repairs behind it", n)
}

// A connection's first request: neither end has counted anything of the way
// it goes. Where the tunnel has found the way back to lose a fifth, that
// stands in, and the request goes with repairs; told nothing, or by a tunnel
// that has counted too little, it goes with none, as it did.
func TestAFirstRequestIsSizedByTheWayBackUntilItsOwnWayIsCounted(t *testing.T) {
	repairs := func(arrived func() (uint64, uint64)) (n int) {
		h := newHand(t, true)
		h.a.cfg.Arrived = arrived
		s, _ := h.a.Open("x:1")
		s.sendQ.push(randomBytes(300))
		h.turn(h.a)
		h.wait(stripeQuiet)
		h.turn(h.a)
		for _, p := range h.ab {
			if has(p, fRepair) {
				n++
			}
		}
		return n
	}
	if n := repairs(nil); n != 0 {
		t.Fatalf("with nothing known of the path: %d repairs", n)
	}
	if n := repairs(func() (uint64, uint64) { return 24, 30 }); n != 0 {
		t.Fatalf("with 30 packets counted by the tunnel, too few to go by: %d repairs", n)
	}
	if n := repairs(func() (uint64, uint64) { return 400, 400 }); n != 0 {
		t.Fatalf("with a way back that loses nothing: %d repairs", n)
	}
	n := repairs(func() (uint64, uint64) { return 320, 400 })
	if n < 3 {
		t.Errorf("a first request of 300 bytes, the way back losing a fifth: %d repairs", n)
	}
	t.Logf("a first request of 300 bytes, the way back losing a fifth: %d repairs behind it", n)
}

// hand joins two ends whose loops are not running. The test moves the
// clock, lets an end send, and decides which of its packets arrive: what the
// stripes do can then be told packet by packet.
type hand struct {
	t      *testing.T
	now    time.Time
	a, b   *Conn
	ab, ba [][]byte // sent, and not yet delivered or lost
	sent   [][]byte // every packet a sent
}

func newHand(t *testing.T, ahead bool) *hand {
	h := &hand{t: t, now: time.Now()}
	fits := func(p []byte) {
		if len(p) > 1300 {
			t.Errorf("a packet of %d bytes where 1300 is the most: %s", len(p), describePacket(p))
		}
	}
	h.a = newConn(Config{Client: true, TailRepair: ahead, Send: func(p []byte) error {
		fits(p)
		cp := append([]byte(nil), p...)
		h.ab = append(h.ab, cp)
		h.sent = append(h.sent, cp)
		return nil
	}})
	h.b = newConn(Config{TailRepair: ahead, Send: func(p []byte) error { fits(p); h.ba = append(h.ba, append([]byte(nil), p...)); return nil }})
	return h
}

// peer is the stream the far end has been opened, without waiting for one.
func (h *hand) peer() *Stream {
	h.t.Helper()
	select {
	case s := <-h.b.accept:
		return s
	default:
		h.t.Fatal("the far end has heard of no stream")
		return nil
	}
}

// turn is one turn of an end's loop, without its pacing or its window: the
// timers, then everything it has to send.
func (h *hand) turn(c *Conn) {
	c.onTimers(h.now)
	c.queueWindowUpdates(h.now)
	c.stripesReview(h.now)
	for i := 0; i < 4096; i++ {
		probe := c.probesDue > 0
		sent, eliciting := c.sendPacket(h.now, 1300, true)
		if !sent {
			break
		}
		if probe && eliciting {
			c.probesDue--
		}
	}
	c.wakeWriters()
	if !c.wantSend() {
		c.quiet(h.now, false)
	}
}

// deliver hands what one end sent to the other, but for the packets lose
// says are lost.
func (h *hand) deliver(to *Conn, lose func(i int, p []byte) bool) {
	q := &h.ab
	if to == h.a {
		q = &h.ba
	}
	pkts := *q
	*q = nil
	for i, p := range pkts {
		if lose == nil || !lose(i, p) {
			to.onPacket(append([]byte(nil), p...), h.now)
		}
	}
}

func (h *hand) wait(d time.Duration) { h.now = h.now.Add(d) }

// trip is a's turn, the way to b, b's turn once its ACK is due, and the way
// back.
func (h *hand) trip(loseAB, loseBA func(i int, p []byte) bool) {
	h.turn(h.a)
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, loseAB)
	h.wait(10 * time.Millisecond)
	h.turn(h.b)
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, loseBA)
}

// taken reads what a stream holds in order, without waiting for more.
func taken(s *Stream) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := make([]byte, s.readQ.len())
	n := s.readQ.read(b)
	s.consumed += uint64(n)
	return b[:n]
}

// has says whether a packet carries a frame of the given type.
// namesWhole says whether a packet's report names a stripe whole.
func namesWhole(p []byte) bool {
	_, _, fs, err := parsePacket(p)
	if err != nil {
		return false
	}
	for _, f := range fs {
		if f.typ != fTally {
			continue
		}
		for _, st := range f.tally.stripes {
			if st.whole {
				return true
			}
		}
	}
	return false
}

// retold is a packet with its report changed by change, and the packet's
// own content as it was.
func retold(p []byte, change func(*tally)) []byte {
	_, _, fs, _ := parsePacket(p)
	var said []byte
	for _, f := range fs {
		if f.typ == fTally {
			change(f.tally)
			said = appendTally(said, f.tally)
		}
	}
	return append(reportPart(nil, said), ownPart(p)...)
}

func has(p []byte, typ byte) bool {
	_, _, fs, err := parsePacket(p)
	if err != nil {
		return false
	}
	for _, f := range fs {
		if f.typ == typ {
			return true
		}
	}
	return false
}

// clean fails the test unless both ends have let go of everything: no stripe
// kept, no repairs held, no packet's bytes, nothing in flight.
func (h *hand) clean(what string) {
	h.t.Helper()
	for _, c := range []*Conn{h.a, h.b} {
		c.watermark(c.pn + 1) // lets go of the stripes that are done
		waiting := 0          // stripes with repairs here that are not whole
		for _, set := range c.sets {
			if !set.whole && len(set.repairs) > 0 {
				waiting++
			}
		}
		if len(c.stripes) != 0 || len(c.supply) != 0 || c.inflight != 0 || waiting != 0 || c.store.held != 0 {
			h.t.Fatalf("%s: an end still holds something:\n%s", what, c.dump(h.now))
		}
	}
}

// sentOnce fails the test if any byte of a stream went in two of the packets
// a sent.
func (h *hand) sentOnce() {
	h.t.Helper()
	type at struct{ id, off uint64 }
	seen := map[at]bool{}
	for _, p := range h.sent {
		_, _, fs, _ := parsePacket(p)
		for _, f := range fs {
			if f.typ == fStream && len(f.data) > 0 {
				if seen[at{f.id, f.off}] {
					h.t.Fatalf("the data of stream %d at %d went in two packets", f.id, f.off)
				}
				seen[at{f.id, f.off}] = true
			}
		}
	}
}

// Packets lost are rebuilt at the far end from repairs sent once their loss
// is found, and nothing is sent again; a repair lost with them is made up
// for; and when the stripe is whole both ends let go of it.
func TestALostPacketIsRebuiltFromRepairs(t *testing.T) {
	h := newHand(t, false)
	data := randomBytes(20000)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(data)
	n := 0
	h.trip(func(i int, p []byte) bool { // the 3rd and the 7th packet with data are lost
		if has(p, fStream) {
			n++
			return n == 3 || n == 7
		}
		return false
	}, nil)
	peer := h.peer()
	got := taken(peer)
	if len(got) >= len(data) || h.a.lostCount != 2 {
		t.Fatalf("after the first trip: %d of %d bytes in order, %d packets found lost, want 2", len(got), len(data), h.a.lostCount)
	}
	repairs := 0
	h.trip(func(i int, p []byte) bool { // a's repairs go: the first of them is lost
		if !has(p, fRepair) {
			t.Fatalf("a sent something other than repairs: %v", describePacket(p))
		}
		repairs++
		return repairs == 1
	}, nil)
	got = append(got, taken(peer)...)
	if string(got) != string(data) {
		t.Fatalf("after %d repairs, one of them lost: %d of %d bytes", repairs, len(got), len(data))
	}
	if repairs < 5 || h.b.rebuilt != 2 {
		t.Fatalf("%d repairs for two lost packets and a lost repair to allow for, %d packets rebuilt", repairs, h.b.rebuilt)
	}
	h.trip(nil, nil) // whatever acknowledgement is left
	h.wait(time.Second)
	h.trip(nil, nil)
	h.sentOnce()
	h.clean("after the stripe was whole")
}

// With repairs sent ahead of loss, what is lost of a burst is rebuilt on
// arrival: the far end has all of it from the one flight, whichever packets
// were lost, as long as enough arrive.
func TestRepairsAheadRebuildOnArrival(t *testing.T) {
	h := newHand(t, true)
	h.a.loss.share, h.a.loss.seen = 0.2, lossSpan
	data := randomBytes(30000)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(data)
	h.turn(h.a)
	before := len(h.ab)
	h.wait(stripeQuiet)
	h.turn(h.a) // the sender has been silent: the repairs follow
	repairs := len(h.ab) - before
	if before < 24 || repairs < 16 {
		t.Fatalf("%d packets, then %d repairs: want the data and repairs to make sure of it at a fifth lost", before, repairs)
	}
	n, r := 0, 0
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, func(i int, p []byte) bool {
		if has(p, fStream) {
			n++
			return n%5 == 1 // five data packets
		}
		r++
		return r%4 == 0 // and every fourth repair
	})
	peer := h.peer()
	if got := taken(peer); string(got) != string(data) {
		t.Fatalf("%d of %d bytes from the one flight; %d rebuilt", len(got), len(data), h.b.rebuilt)
	}
	h.wait(10 * time.Millisecond)
	h.turn(h.b)
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	h.wait(time.Second)
	h.trip(nil, nil)
	h.trip(nil, nil)
	h.sentOnce()
	h.clean("after the stripe was whole")
	if h.a.repairsSent != uint64(repairs) {
		t.Fatalf("%d repairs sent in all, %d went ahead: more were sent for a stripe that was whole", h.a.repairsSent, repairs)
	}
}

// The far end says what it holds of a stripe, and that it is whole when it
// is. Told that the far end holds enough to rebuild the stripe and not that
// it has -- repairs that were not all independent leave it so -- the sender,
// with nothing left on its way, sends one more repair, and goes on doing so
// until it hears; and a repair for a stripe that is whole is answered with
// a report.
func TestAStripeIsAskedAboutUntilItIsHeardWhole(t *testing.T) {
	h := newHand(t, false)
	data := randomBytes(9000)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(data)
	n := 0
	h.trip(func(i int, p []byte) bool { n++; return n == 2 }, nil)
	// The repairs arrive and the far end is whole. What it sends back is made
	// to say, seven times over, that it holds all but one packet and two
	// repairs, and not that it is whole.
	reports := 0
	stripReports := func(i int, p []byte) bool {
		if !namesWhole(p) || reports >= 7 {
			return false
		}
		reports++
		h.a.onPacket(retold(p, func(t *tally) {
			st := h.a.stripes[0]
			t.next = st.first + 1
			t.stripes = []heldStripe{{first: st.first, packets: st.k - 1, repairs: 2}}
		}), h.now)
		return true
	}
	h.trip(nil, stripReports)
	peer := h.peer()
	if got := taken(peer); string(got) != string(data) {
		t.Fatalf("%d of %d bytes", len(got), len(data))
	}
	first := h.a.repairsSent
	for i := 0; i < 12 && reports < 7; i++ {
		h.wait(5 * time.Millisecond)
		before := h.a.repairsSent
		h.trip(nil, stripReports)
		if h.a.repairsSent > before+1 {
			t.Fatalf("%d repairs sent in one round trip to ask about a stripe", h.a.repairsSent-before)
		}
		h.a.watermark(h.a.pn + 1)
		if len(h.a.stripes) != 1 {
			t.Fatalf("the sender let go of a stripe it had not heard to be whole (%d reports lost so far)", reports)
		}
	}
	if reports != 7 {
		t.Fatalf("%d reports went, want the seven that were to be lost", reports)
	}
	if asked := h.a.repairsSent - first; asked < 2 {
		t.Fatalf("%d repairs sent to ask about the stripe while %d reports were lost, three to each time it was told", asked, reports)
	}
	for i := 0; i < 4; i++ {
		h.wait(5 * time.Millisecond)
		h.trip(nil, nil)
	}
	h.wait(2 * time.Second)
	h.trip(nil, nil)
	h.clean("after a report arrived")
}

// A probe timeout, with nothing heard at all, sends repairs of the oldest
// stripe: enough that the packet is rebuilt though one of them is lost too.
func TestAProbeTimeoutSendsRepairs(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write([]byte("a request"))
	h.trip(func(int, []byte) bool { return true }, nil) // the request is lost: nothing comes back
	if h.a.ptoTotal != 0 {
		t.Fatal("a probe timeout before its time")
	}
	h.wait(h.a.pto())
	probes := 0
	h.trip(func(i int, p []byte) bool {
		if !has(p, fRepair) {
			t.Fatalf("the probe timeout sent %v, want repairs", describePacket(p))
		}
		probes++
		return probes == 2
	}, nil)
	if h.a.ptoTotal != 1 || probes < 4 {
		t.Fatalf("%d probe timeouts, %d repairs: want one timeout and four repairs at least", h.a.ptoTotal, probes)
	}
	peer := h.peer()
	if got := taken(peer); string(got) != "a request" {
		t.Fatalf("after the probes, one of them lost: %q", got)
	}
	h.trip(nil, nil)
	h.wait(time.Second)
	h.trip(nil, nil)
	h.sentOnce()
	h.clean("after the request was rebuilt")
}

// Below the watermark the receiver keeps nothing, and a packet from there
// that turns up late is acknowledged and otherwise left alone.
func TestTheWatermarkLetsTheReceiverForget(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(8000))
	h.turn(h.a)
	late := append([]byte(nil), h.ab[1]...)
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, nil)
	if h.b.store.held < 8000 || h.b.store.base != 1 {
		t.Fatalf("the receiver keeps %d bytes from packet %d on: want the 8000 that arrived, from 1", h.b.store.held, h.b.store.base)
	}
	h.wait(10 * time.Millisecond)
	h.turn(h.b)
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	h.wait(stripeQuiet)
	h.turn(h.a) // the stripe closes; all of it is acknowledged
	_, _ = s.Write(randomBytes(100))
	h.trip(nil, nil)
	if h.b.store.base < 8 || h.b.store.held > 200 {
		t.Fatalf("after a packet whose watermark is past the first stripe: the receiver keeps %d bytes from packet %d on", h.b.store.held, h.b.store.base)
	}
	peer := h.peer()
	read := len(taken(peer))
	h.b.onPacket(late, h.now)
	if more := len(taken(peer)); read != 8100 || more != 0 {
		t.Fatalf("%d bytes read, then %d more from a packet below the watermark", read, more)
	}
}

// Datagrams are not asked for again. A stripe of them gets its repairs ahead
// of loss, and one lost is rebuilt from those; lost with too many of the
// repairs, it stays lost, nothing more is sent for it, and the stripe is let
// go of.
func TestLostDatagramsAreRebuiltOrLeft(t *testing.T) {
	for _, loseRepairs := range []bool{false, true} {
		h := newHand(t, true)
		h.a.loss.share, h.a.loss.seen = 0.1, lossSpan
		s, _ := h.a.Open("udp:x:1")
		_, _ = s.Write([]byte{0})
		h.trip(nil, nil)
		h.wait(time.Second)
		h.trip(nil, nil)
		peer := h.peer()
		for i := 0; i < 5; i++ {
			if err := s.SendDatagram(append([]byte{byte(i)}, randomBytes(900)...)); err != nil {
				t.Fatal(err)
			}
		}
		h.turn(h.a)
		h.wait(stripeQuiet)
		h.turn(h.a)
		n := 0
		h.wait(20 * time.Millisecond)
		h.deliver(h.b, func(i int, p []byte) bool {
			if has(p, fDatagram) {
				n++
				return n == 3
			}
			return loseRepairs
		})
		var got []byte
		for {
			peer.mu.Lock()
			if len(peer.dgIn) == 0 {
				peer.mu.Unlock()
				break
			}
			got = append(got, peer.dgIn[0][0])
			peer.dgIn = peer.dgIn[1:]
			peer.mu.Unlock()
		}
		want := 5
		if loseRepairs {
			want = 4
		}
		if n != 5 || len(got) != want {
			t.Fatalf("repairs lost %v: %d datagrams sent, %d arrived (%v), want %d", loseRepairs, n, len(got), got, want)
		}
		before := h.a.repairsSent
		for i := 0; i < 4; i++ {
			h.wait(10 * time.Millisecond)
			h.turn(h.b)
			h.wait(20 * time.Millisecond)
			h.deliver(h.a, nil)
			h.wait(200 * time.Millisecond)
			h.trip(nil, nil)
		}
		if h.a.repairsSent != before {
			t.Fatalf("repairs lost %v: %d repairs sent after the first flight for datagrams", loseRepairs, h.a.repairsSent-before)
		}
		h.wait(time.Second)
		h.trip(nil, nil)
		h.clean("after the datagrams")
	}
}

// Whatever is lost, each way, every byte arrives once and both ends end up
// holding nothing: many streams both ways, loss up to four in ten, repairs
// ahead of loss or not.
func TestStripesUnderRandomLoss(t *testing.T) {
	for seed := int64(1); seed <= 12; seed++ {
		rng := mrand.New(mrand.NewSource(seed))
		loss := []float64{0.02, 0.1, 0.25, 0.4}[seed%4]
		h := newHand(t, seed%3 != 0)
		lose := func(int, []byte) bool { return rng.Float64() < loss }
		type flow struct {
			w, r     *Stream
			sent, in []byte
		}
		var flows []*flow
		open := func(from, to *Conn) {
			s, _ := from.Open("x:1")
			f := &flow{w: s}
			flows = append(flows, f)
			first := []byte{byte(len(flows))}
			_, _ = s.Write(first)
			f.sent = first
		}
		for i := 0; i < 3; i++ {
			open(h.a, h.b)
			open(h.b, h.a)
		}
		accepted := func(c *Conn) {
			for {
				select {
				case s := <-c.accept:
					for _, f := range flows {
						if f.w.id == s.id && f.w.c != c {
							f.r = s
						}
					}
				default:
					return
				}
			}
		}
		for round := 0; round < 400; round++ {
			if round < 120 {
				for _, f := range flows {
					if rng.Intn(3) == 0 {
						b := randomBytes(1 + rng.Intn(30000))
						_, _ = f.w.Write(b)
						f.sent = append(f.sent, b...)
					}
				}
			}
			if round == 300 {
				loss = 0 // the path mends: what is still missing is made up
			}
			h.turn(h.a)
			h.wait(15 * time.Millisecond)
			h.deliver(h.b, lose)
			h.turn(h.b)
			h.wait(15 * time.Millisecond)
			h.deliver(h.a, lose)
			accepted(h.a)
			accepted(h.b)
			for _, f := range flows {
				if f.r != nil {
					f.in = append(f.in, taken(f.r)...)
				}
			}
		}
		for i, f := range flows {
			if string(f.in) != string(f.sent) {
				t.Fatalf("seed %d, loss %v: stream %d read %d of %d bytes\n%s\n%s", seed, loss, i, len(f.in), len(f.sent), h.a.dump(h.now), h.b.dump(h.now))
			}
		}
		h.sentOnce()
		h.wait(2 * time.Second)
		h.trip(nil, nil)
		h.trip(nil, nil)
		h.clean("after the transfer")
		t.Logf("seed %d: loss %.2f both ways, %d packets from one end, %d repairs, %d rebuilt at the other", seed, []float64{0.02, 0.1, 0.25, 0.4}[seed%4], len(h.sent), h.a.repairsSent, h.b.rebuilt)
	}
}

// describePacket names a packet's frames, for a failure's message.
func describePacket(p []byte) string {
	pn, below, fs, err := parsePacket(p)
	if err != nil {
		return "unreadable"
	}
	s := "packet " + strconv.FormatUint(pn, 10) + " (watermark " + strconv.FormatUint(pn-below, 10) + "):"
	for _, f := range fs {
		s += " " + map[byte]string{fStream: "stream", fMaxData: "maxdata", fReset: "reset", fOpen: "open", fPing: "ping",
			fRepair: "repair", fTally: "tally", fAckFreq: "ackfreq", fDatagram: "datagram"}[f.typ]
	}
	return s
}

// A packet found lost that arrives after all counts: the stripe is whole by
// it, with no repair that arrived, and nothing more is sent for it.
func TestALatePacketCountsWhenItIsAcknowledged(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(9000))
	h.turn(h.a)
	held := h.ab[1]
	h.ab = append(h.ab[:1:1], h.ab[2:]...)
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, nil)
	h.wait(10 * time.Millisecond)
	h.turn(h.b)
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	h.turn(h.a) // the held packet is found lost, and repairs go for it: all lost
	if h.a.lostCount != 1 || h.a.repairsSent == 0 {
		t.Fatalf("%d packets found lost, %d repairs sent: want the held one found lost and repairs for it", h.a.lostCount, h.a.repairsSent)
	}
	h.ab = nil
	h.b.onPacket(held, h.now) // and then it arrives
	h.wait(10 * time.Millisecond)
	h.turn(h.b)
	if len(h.ba) == 0 || namesWhole(h.ba[0]) {
		t.Fatal("the far end, which saw no repair, named a stripe as rebuilt")
	}
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	sent := h.a.repairsSent
	for i := 0; i < 3; i++ {
		h.wait(50 * time.Millisecond)
		h.trip(nil, nil)
	}
	if h.a.repairsSent != sent || h.a.spurious != 1 {
		t.Fatalf("%d repairs sent after the late packet was acknowledged; %d packets counted as late, want 1", h.a.repairsSent-sent, h.a.spurious)
	}
	h.wait(2 * time.Second)
	h.trip(nil, nil)
	h.clean("after the late packet was acknowledged")
}

// What arrives from below the watermark is not read again: a datagram
// delivered once is not delivered twice by a copy of its packet that the
// path brings late.
func TestADuplicateFromBelowTheWatermarkIsNotReadAgain(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("udp:x:1")
	_, _ = s.Write([]byte{0})
	h.trip(nil, nil)
	peer := h.peer()
	if err := s.SendDatagram([]byte("once")); err != nil {
		t.Fatal(err)
	}
	h.turn(h.a)
	copyOf := append([]byte(nil), h.ab[len(h.ab)-1]...)
	if !has(copyOf, fDatagram) {
		t.Fatalf("the last packet is %s, want the datagram's", describePacket(copyOf))
	}
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, nil)
	for i := 0; i < 3; i++ {
		h.wait(300 * time.Millisecond)
		h.trip(nil, nil)
	}
	h.wait(2 * time.Second)
	h.trip(nil, nil) // the ping that carries the watermark past the datagram's packet
	pn, _, _, _ := parsePacket(copyOf)
	if h.b.store.base <= pn {
		t.Fatalf("the watermark the far end has is %d, the datagram went in packet %d", h.b.store.base, pn)
	}
	h.b.onPacket(copyOf, h.now)
	peer.mu.Lock()
	n := len(peer.dgIn)
	peer.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d datagrams delivered of one sent and one copy of its packet arriving late", n)
	}
}

// The ACK in a packet rebuilt from repairs is as old as the packet. Read, it
// acknowledged a packet as if the news had just arrived, and the round trip
// measured by it was the time the rebuilding took.
func TestAnAckInARebuiltPacketIsNotRead(t *testing.T) {
	h := newHand(t, true)
	h.b.loss.share, h.b.loss.seen = 0.3, lossSpan
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(900))
	h.turn(h.a)
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, nil)
	peer := h.peer()
	_, _ = peer.Write(randomBytes(900)) // goes with the ACK of what just arrived
	h.wait(10 * time.Millisecond)
	h.turn(h.b)
	h.wait(stripeQuiet)
	h.turn(h.b) // its repairs
	if len(h.ba) < 3 || !has(h.ba[0], fTally) || !has(h.ba[0], fStream) || !has(h.ba[1], fRepair) {
		t.Fatalf("the far end sent %d packets, the first %s: want data with the report, then repairs", len(h.ba), describePacket(h.ba[0]))
	}
	h.wait(700 * time.Millisecond) // the path is slow to bring the repairs, and loses the packet
	h.deliver(h.a, func(i int, p []byte) bool { return i == 0 })
	if h.a.rebuilt != 1 || len(taken(s)) != 900 {
		t.Fatalf("%d packets rebuilt, want the one with the data", h.a.rebuilt)
	}
	if h.a.latestRTT != 0 || h.a.far.bytes != 0 {
		t.Fatalf("a round trip of %v was measured from the report that went with a packet that was rebuilt", h.a.latestRTT)
	}
}

// A stream finished both ways, with everything it sent at the far end, is
// forgotten by both.
func TestAFinishedStreamIsForgotten(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(3000))
	_ = s.CloseWrite()
	n := 0
	h.trip(func(int, []byte) bool { n++; return n == 2 }, nil)
	peer := h.peer()
	_, _ = peer.Write(randomBytes(2000))
	_ = peer.CloseWrite()
	for i := 0; i < 6; i++ {
		h.wait(40 * time.Millisecond)
		h.trip(nil, nil)
		taken(peer)
		taken(s)
		h.a.reap()
		h.b.reap()
	}
	if len(h.a.streams) != 0 || len(h.b.streams) != 0 {
		t.Fatalf("streams kept after both ends finished: %d and %d\n%s", len(h.a.streams), len(h.b.streams), h.a.dump(h.now))
	}
}

// A stripe holds a round trip's packets, up to stripeMax: on a path whose
// round trip carries more, 256 packets are one stripe, named in a repair by
// its first packet, its span and its count, and thirty of them lost are
// rebuilt from its repairs. On a path whose round trip carries few, a stripe
// is still stripeMin.
func TestAStripeIsARoundTripsPackets(t *testing.T) {
	h := newHand(t, false)
	h.a.cc.minRTT = 100 * time.Millisecond
	h.a.cc.bw.update(1, 50e6) // 5 MB a round trip: thousands of packets
	if got := h.a.stripeSize(); got != stripeMax {
		t.Fatalf("a round trip of thousands of packets: stripes of %d, want %d", got, stripeMax)
	}
	data := randomBytes(400 << 10)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(data)
	h.turn(h.a)
	if len(h.a.stripes) < 2 || h.a.stripes[0].k != stripeMax || !h.a.stripes[0].closed {
		t.Fatalf("%d stripes for %d packets, the first of %d: want it closed at %d", len(h.a.stripes), len(h.ab), h.a.stripes[0].k, stripeMax)
	}
	n := 0
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, func(i int, p []byte) bool { // thirty of the first stripe's packets
		if has(p, fStream) {
			n++
			return n <= 240 && n%8 == 3
		}
		return false
	})
	h.wait(10 * time.Millisecond)
	h.turn(h.b)
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	h.turn(h.a)
	for _, p := range h.ab {
		_, _, fs, _ := parsePacket(p)
		if len(fs) != 1 || fs[0].typ != fRepair || fs[0].off != h.a.stripes[0].first || fs[0].id != stripeMax || fs[0].max != h.a.stripes[0].span {
			t.Fatalf("after thirty packets of the first stripe were lost a sent %s", describePacket(p))
		}
	}
	if len(h.ab) < 60 {
		t.Fatalf("%d repairs for thirty lost packets, two symbols each", len(h.ab))
	}
	h.wait(20 * time.Millisecond)
	h.deliver(h.b, nil)
	peer := h.peer()
	if got := taken(peer); string(got) != string(data) || h.b.rebuilt != 30 {
		t.Fatalf("%d of %d bytes, %d packets rebuilt", len(got), len(data), h.b.rebuilt)
	}
	for i := 0; i < 3; i++ {
		h.wait(40 * time.Millisecond)
		h.trip(nil, nil)
	}
	h.wait(2 * time.Second)
	h.trip(nil, nil)
	h.sentOnce()
	h.clean("after the stripe was whole")

	slow := newHand(t, false)
	slow.a.cc.minRTT = 100 * time.Millisecond
	slow.a.cc.bw.update(1, 100e3) // 10 kB a round trip: eight packets
	if got := slow.a.stripeSize(); got != stripeMin {
		t.Fatalf("a round trip of eight packets: stripes of %d, want %d", got, stripeMin)
	}
}

// The far end hears that everything is done with from a packet it
// acknowledges: one that was only sent may have been lost. Here the one
// packet that carried the last watermark, an ACK, is lost; a second later a
// ping carries it, and the far end lets go of what it kept.
func TestTheLastWatermarkArrivesThoughItsPacketIsLost(t *testing.T) {
	h := newHand(t, false)
	s, _ := h.a.Open("x:1")
	_, _ = s.Write(randomBytes(3000))
	h.trip(nil, nil)
	h.wait(stripeQuiet)
	h.turn(h.a) // the stripe closes, all of it acknowledged
	if h.b.store.held < 3000 {
		t.Fatalf("the far end keeps %d bytes, want the 3000 that arrived", h.b.store.held)
	}
	h.b.pingDue = true
	h.turn(h.b)
	h.wait(20 * time.Millisecond)
	h.deliver(h.a, nil)
	h.wait(10 * time.Millisecond)
	h.turn(h.a) // the ACK of the ping: the first packet whose watermark is past the stripe
	if len(h.ab) != 1 || !has(h.ab[0], fTally) || has(h.ab[0], fPing) {
		t.Fatalf("a sent %d packets, want the one report", len(h.ab))
	}
	h.ab = nil // lost
	h.wait(markDelay + 100*time.Millisecond)
	h.trip(nil, nil)
	if h.b.store.held != 0 {
		t.Fatalf("the far end still keeps %d bytes a second after everything was done with", h.b.store.held)
	}
	h.wait(time.Second)
	h.trip(nil, nil)
	h.clean("after the ping")
}

// A stripe the far end holds every packet of, behind a hole before it, is
// reported by its count, not as whole: the far end has not heard how many
// it has. What its packets carried is acknowledged on that report, whether
// the stripe has closed or not, and the stream it ends is let go; a count
// short of the stripe's acknowledges nothing. (Found by aborkun, pull request
// 16.)
func TestAStripeHeldByItsCountAcknowledgesWhatItCarried(t *testing.T) {
	for _, closed := range []bool{true, false} {
		h := newHand(t, false)
		s, err := h.a.Open("x:1")
		if err != nil {
			t.Fatal(err)
		}
		h.turn(h.a) // the open, in a stripe of its own, lost
		h.wait(stripeQuiet)
		h.turn(h.a)
		h.ab = nil
		data := randomBytes(2400)
		if _, err := s.Write(data); err != nil {
			t.Fatal(err)
		}
		_ = s.CloseWrite()
		h.turn(h.a)
		st := h.a.stripes[len(h.a.stripes)-1]
		if closed {
			h.wait(stripeQuiet)
			h.turn(h.a)
		}
		h.wait(20 * time.Millisecond)
		h.deliver(h.b, nil)
		h.wait(100 * time.Millisecond)
		h.turn(h.b)
		h.wait(20 * time.Millisecond)
		h.deliver(h.a, nil)
		s.mu.Lock()
		unacked, finAcked := s.unacked, s.finAcked
		s.mu.Unlock()
		if st.got != st.k || st.closed != closed || unacked != 0 || !finAcked {
			t.Fatalf("closed %v: held %d of %d, closed %v, %d bytes unacknowledged, end acknowledged %v",
				closed, st.got, st.k, st.closed, unacked, finAcked)
		}
		for i := 0; i < 4; i++ {
			h.wait(50 * time.Millisecond)
			h.trip(nil, nil)
		}
		peer := h.peer()
		if got := taken(peer); string(got) != string(data) {
			t.Fatalf("closed %v: the peer read %d of %d bytes", closed, len(got), len(data))
		}
		_ = peer.Close()
		_ = s.Close()
		for i := 0; i < 4; i++ {
			h.wait(50 * time.Millisecond)
			h.trip(nil, nil)
			h.a.reap()
		}
		h.a.mu.Lock()
		left := len(h.a.streams)
		h.a.mu.Unlock()
		if left != 0 {
			t.Fatalf("closed %v: %d streams kept after both ends closed", closed, left)
		}
	}
	h := newHand(t, false)
	p0, p1 := &sentPacket{pn: 1}, &sentPacket{pn: 2}
	h.a.stripeCount(&stripe{first: 1, k: 2, closed: true, members: []*sentPacket{p0, p1}}, 1, 0, 3)
	if p0.in || p1.in {
		t.Fatal("a count of one of two packets took a packet to be there")
	}
}
