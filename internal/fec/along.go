// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"cmp"
	"math"
	"slices"
	"time"
)

// Repairs among the packets. There are no generations: packets are numbered as they go, and a
// repair is of those that went last, as far back as its sender says. It is good for any one of
// them that is missing, and as many repairs as there are missing find all of them.
//
// At a high rate those are hundreds, and to read them all for each repair would take more of the
// processor than all else does. So a repair is of all of the newest, which are the likeliest to
// be missing, and of the others only of a part, by chance (howFor).

const (
	keepMost = 1 << 12                // how many packets either end keeps at most
	keepFor  = 400 * time.Millisecond // and no fewer than came in so long
	lackMost = 1 << 9                 // how many missing packets are waited for at once
	newest   = 32                     // so many are in every repair
)

// how says what a repair is of, counted back from its last packet, and with which coefficients:
// how far back (reach, six bits), how few of those (thin, three), and a seed (seven).
type how uint16

const seeds = 1 << 7

// reach is how many packets back the repair goes: 0 to 15, and from there eight steps to a
// doubling, up to 960.
func (h how) reach() int {
	v := int(h >> 10)
	if v < 16 {
		return v
	}
	return (8 + v&7) << (v>>3 - 1)
}

// thin says that but for the newest one in 2^thin of them is in.
func (h how) thin() int { return int(h >> 7 & 7) }

// picks is what a repair is of: how far back each packet is from the last, the newest first, and
// its coefficient.
type picks struct {
	back []uint64
	c    []byte
}

// pick has p be what h says of a repair up to number last: the newest, and of the others, by turns
// of 2^thin, one of each.
func (p *picks) pick(h how, last uint16) {
	near := min(h.reach(), newest)
	far := (h.reach() - near) >> h.thin()
	n := near + far
	p.c = slices.Grow(p.c[:0], n+far)[:n+far]
	fillCoeffsMixed(p.c, RepairSeed(uint32(last), int(h)))
	p.back = p.back[:0]
	for i := range near {
		p.back = append(p.back, uint64(i))
	}
	for i, which := range p.c[n:] {
		p.back = append(p.back, uint64(near+i<<h.thin())+uint64(which>>(8-h.thin())))
	}
	p.c = p.c[:n]
}

// howFor is a repair that goes back k packets or a few more, but no more than most. Where share
// repairs go to a packet none is in more than reads of them, or so, after it is one of the newest.
func howFor(k, most int, share, reads float64) (h how) {
	for h = 1 << 10; h>>10 < 63 && h.reach() < k && (h+1<<10).reach() <= most; h += 1 << 10 {
	}
	for in := share * float64(h.reach()-newest); h.thin() < 7 && in > reads; in /= 2 {
		h += 1 << 7
	}
	return h
}

// addSymbol adds c times the symbol of p to dst: p with its length before it.
func addSymbol(dst, p []byte, c byte) {
	row := &gfMul[c]
	dst[0] ^= row[byte(len(p)>>8)]
	dst[1] ^= row[byte(len(p))]
	addMul(dst[symLenHdr:symLenHdr+len(p)], p, c)
}

// combine adds coeffs[i] times the symbol of each src[i] to dst, which is of wideBuf's and as
// long as the longest. An empty one adds nothing.
func combine(dst []byte, src [][]byte, coeffs []byte) {
	var lens []int
	if best != nil && best.group > 0 {
		var rest bool
		lens, rest = lengths(src, len(dst))
		for _, l := range lens {
			sumBy([][]byte{dst}, src, [][]byte{coeffs}, wide(l+symLenHdr), l)
		}
		if !rest {
			return
		}
	}
	for i, s := range src {
		if len(s) > 0 && !slices.Contains(lens, len(s)) {
			addSymbol(dst, s, coeffs[i])
		}
	}
}

// place is where number n is in a ring, which is twice as long for every time that keeping what
// is there takes it: young says so of the one that n would take the place of.
func place[T any](ring *[]T, n uint64, young func(*T) bool) *T {
	x := &(*ring)[n%uint64(len(*ring))]
	if len(*ring) == keepMost || !young(x) {
		return x
	}
	long := make([]T, 2*len(*ring))
	for i := range uint64(len(*ring)) {
		long[(n-1-i)%uint64(len(long))] = (*ring)[(n-1-i)%uint64(len(*ring))]
	}
	*ring = long
	return place(ring, n, young)
}

// Sent is the packets that went last. Its zero value is ready for the first.
type Sent struct {
	first, next uint64 // the number of the oldest that may be there, and that the next one goes under
	ring        []sentPacket
	last        uint64 // up to which the last repair was,
	seed        int    // and how many there have been of that

	of  picks
	src [][]byte
}

type sentPacket struct {
	at time.Time
	b  []byte
}

// Add has p go at now, and returns its number. It keeps p, which is not to change any more.
func (s *Sent) Add(p []byte, now time.Time) uint64 {
	if s.ring == nil {
		s.first, s.ring = s.next, make([]sentPacket, 64)
	}
	x := place(&s.ring, s.next, func(x *sentPacket) bool { return now.Sub(x.at) < keepFor })
	x.at, x.b = now, p
	s.next++
	s.first = max(s.first, s.next-min(s.next, uint64(len(s.ring))))
	return s.next - 1
}

// Next is the number that the next packet goes under.
func (s *Sent) Next() uint64 { return s.next }

// Since is how many packets went after t. from is the caller's, for one t that only moves on:
// where it found the first of them.
func (s *Sent) Since(t time.Time, from *uint64) int {
	if s.ring == nil {
		return 0
	}
	for *from = max(*from, s.first); *from != s.next && !s.ring[*from%uint64(len(s.ring))].at.After(t); {
		*from++
	}
	return int(s.next - *from)
}

// Repair makes one of the k packets up to number last, share of which go to a packet, and says
// how: for reads of them each is read (howFor). It is nil if they are not kept any more.
func (s *Sent) Repair(last uint64, k int, share, reads float64) (_ uint16, coded []byte) {
	if s.ring == nil || last >= s.next || last < s.first || k < 1 {
		return 0, nil
	}
	if last != s.last {
		s.last, s.seed = last, 0
	}
	h := howFor(k, int(last-s.first)+1, share, reads) + how(s.seed%seeds)
	s.seed++
	s.of.pick(h, uint16(last))
	s.src = s.src[:0]
	for _, back := range s.of.back {
		s.src = append(s.src, s.ring[(last-back)%uint64(len(s.ring))].b)
	}
	coded = wideBuf(symbolSize(s.src))
	combine(coded, s.src, s.of.c)
	return uint16(h), coded
}

// Forget lets go of the packets, if none has gone after t.
func (s *Sent) Forget(t time.Time) {
	if s.ring != nil && !s.ring[(s.next-1)%uint64(len(s.ring))].at.After(t) {
		s.ring = nil
	}
}

// Came is the packets that came last, and what is known of those that are missing. Its zero
// value is ready for the first.
type Came struct {
	top  uint64 // the newest that is known to have gone
	low  uint64 // what is missing before this one is not waited for
	ring []camePacket
	lack []lacking  // what is missing and waited for, the oldest first
	rows []*unknown // what the repairs say of it

	of  picks
	src [][]byte
}

type camePacket struct {
	n   uint64
	at  time.Time
	has bool
	b   []byte
}

type lacking struct {
	n     uint64
	since time.Time
}

func (l lacking) is(n uint64) int { return cmp.Compare(l.n, n) }

// unknown is an equation: the packets of so many numbers, the lowest first, each times its
// coefficient, add up to b. No two have the same lowest.
type unknown struct {
	of []uint64
	c  []byte
	b  []byte
}

// begin makes room for the packets, if there is none. The first number is some way up, that there
// are some before it.
func (c *Came) begin() {
	if c.ring == nil {
		c.ring = make([]camePacket, 64)
		c.top = max(c.top, 1<<24-1)
	}
}

// near is the number that ends in the bits of n and is the nearest to the newest.
func (c *Came) near(n uint32, bits int) uint64 {
	by := int32((n-uint32(c.top))<<(32-bits)) >> (32 - bits)
	return c.top + uint64(int64(by))
}

func (c *Came) at(n uint64) *camePacket { return &c.ring[n%uint64(len(c.ring))] }

// next has number n be the newest, there or not.
func (c *Came) next(n uint64, now time.Time) {
	x := place(&c.ring, n, func(x *camePacket) bool { return now.Sub(x.at) < keepFor })
	x.n, x.at, x.has = n, now, false
	c.top = n
}

// upTo has every number up to n known to have gone, and those that are new missing.
func (c *Came) upTo(n uint64, now time.Time) {
	if n <= c.top {
		return
	}
	first := c.top + 1
	if n-first >= lackMost {
		first = n + 1 - lackMost
		c.settle(first)
	}
	for i := first; i <= n; i++ {
		c.next(i, now)
		c.lack = append(c.lack, lacking{i, now})
	}
	if over := len(c.lack) - lackMost; over > 0 {
		c.settle(c.lack[over].n)
	}
}

// settle gives up what is missing before number n.
func (c *Came) settle(n uint64) {
	c.low = max(c.low, n)
	c.lack = slices.DeleteFunc(c.lack, func(l lacking) bool { return l.n < n })
	c.rows = slices.DeleteFunc(c.rows, func(r *unknown) bool { return r.of[0] < n })
}

// GiveUp gives up what has been missing since t or longer.
func (c *Came) GiveUp(t time.Time) {
	for i := len(c.lack) - 1; i >= 0; i-- {
		if !c.lack[i].since.After(t) {
			c.settle(c.lack[i].n + 1)
			return
		}
	}
}

// Lacks is since when the first of what is missing is, and how many more repairs it all takes: 0
// where nothing is missing.
func (c *Came) Lacks() (since time.Time, short int) {
	if len(c.lack) > 0 {
		since = c.lack[0].since
	}
	return since, len(c.lack) - len(c.rows)
}

// Wanted is the first of the missing packets, as many as it is short of: with those the repairs
// that came find the rest. What has been asked for already is on its way, up to the number after;
// and what is missing only since a time later than until may come yet.
func (c *Came) Wanted(after uint64, until time.Time, most int) (ns []uint64) {
	i, _ := slices.BinarySearchFunc(c.lack, after+1, lacking.is)
	for _, l := range c.lack[i:] {
		if len(ns) >= min(most, len(c.lack)-len(c.rows)-i) || l.since.After(until) {
			break
		}
		ns = append(ns, l.n)
	}
	return ns
}

// Source takes the packet whose number ends in the 24 bits of n. first says whether it is new, late
// how long it has been missing if others came before it, and more is what it lets be found besides.
func (c *Came) Source(n uint32, p []byte, now time.Time) (first bool, late time.Duration, more [][]byte) {
	c.begin()
	at := c.near(n, 24)
	if at > c.top {
		c.upTo(at-1, now)
		c.next(at, now)
		c.keep(at, p)
		return true, 0, nil
	}
	if x := c.at(at); x.n != at {
		return true, 0, nil // so late that nothing is known of it any more
	} else if x.has {
		return false, 0, nil
	}
	c.keep(at, p)
	i, waited := slices.BinarySearchFunc(c.lack, at, lacking.is)
	if !waited {
		return true, 0, nil // it had been given up
	}
	late = now.Sub(c.lack[i].since)
	c.lack = slices.Delete(c.lack, i, i+1)
	var loose *unknown
	c.rows = slices.DeleteFunc(c.rows, func(r *unknown) bool {
		i, ok := slices.BinarySearch(r.of, at)
		if !ok {
			return false
		}
		r.b = longer(r.b, len(p)+symLenHdr)
		addSymbol(r.b, p, r.c[i])
		r.of, r.c = slices.Delete(r.of, i, i+1), slices.Delete(r.c, i, i+1)
		if i == 0 {
			loose = r // it has another lowest now
		}
		return i == 0
	})
	if loose != nil {
		c.put(loose)
	}
	return true, late, c.found()
}

// keep has packet p in the place of number n, if that is there.
func (c *Came) keep(n uint64, p []byte) {
	if x := c.at(n); x.n == n {
		x.has, x.b = true, append(x.b[:0], p...)
	}
}

// Repair takes one, made as (Sent.Repair) says, of packets up to the one whose number ends in the
// bits of last, and returns what it lets be found.
func (c *Came) Repair(last, made uint16, coded []byte, now time.Time) [][]byte {
	c.begin()
	h, end := how(made), c.near(uint32(last), 16)
	k := h.reach()
	if k < 1 || len(coded) < symLenHdr || end > c.top+lackMost {
		return nil
	}
	c.upTo(end, now)
	from := end + 1 - uint64(k)
	if i, _ := slices.BinarySearchFunc(c.lack, from, lacking.is); i == len(c.lack) || c.lack[i].n > end {
		return nil // none of them is missing
	}
	r, size := &unknown{}, len(coded)
	c.of.pick(h, last)
	c.src = c.src[:0]
	in := c.of.c[:0]
	for i, f := range c.of.c {
		n := end - c.of.back[i]
		x := c.at(n)
		switch {
		case x.n != n || !x.has && n < c.low:
			return nil // one is not kept any more, or has been given up
		case x.has:
			in, c.src = append(in, f), append(c.src, x.b)
			size = max(size, len(x.b)+symLenHdr)
		default:
			r.of, r.c = append(r.of, n), append(r.c, f)
		}
	}
	if len(r.of) == 0 {
		return nil
	}
	slices.Reverse(r.of)
	slices.Reverse(r.c)
	r.b = wideBuf(size)
	copy(r.b, coded)
	combine(r.b, c.src, in)
	c.put(r)
	return c.found()
}

func longer(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	w := wideBuf(n)
	copy(w, b)
	return w
}

// add adds f times o to r.
func (r *unknown) add(o *unknown, f byte) {
	of, c := make([]uint64, 0, len(r.of)+len(o.of)), make([]byte, 0, len(r.of)+len(o.of))
	i := 0
	for j, n := range o.of {
		for ; i < len(r.of) && r.of[i] < n; i++ {
			of, c = append(of, r.of[i]), append(c, r.c[i])
		}
		x := gmul(f, o.c[j])
		if i < len(r.of) && r.of[i] == n {
			x ^= r.c[i]
			i++
		}
		if x != 0 {
			of, c = append(of, n), append(c, x)
		}
	}
	r.of, r.c = append(of, r.of[i:]...), append(c, r.c[i:]...)
	r.b = longer(r.b, len(o.b))
	addMul(r.b[:len(o.b)], o.b, f)
}

// put takes r among the rows: what is the lowest of one is in no other.
func (c *Came) put(r *unknown) {
	for _, o := range c.rows {
		if i, ok := slices.BinarySearch(r.of, o.of[0]); ok {
			r.add(o, r.c[i])
		}
	}
	if len(r.of) == 0 {
		return // it says nothing new
	}
	if f := ginv(r.c[0]); f != 1 {
		scale(r.c, f)
		scale(r.b, f)
	}
	for _, o := range c.rows {
		if i, ok := slices.BinarySearch(o.of, r.of[0]); ok {
			o.add(r, o.c[i])
		}
	}
	c.rows = append(c.rows, r)
}

// found is the packets that the rows leave no doubt of, in the order they went.
func (c *Came) found() (out [][]byte) {
	var sure []*unknown
	c.rows = slices.DeleteFunc(c.rows, func(r *unknown) bool {
		if len(r.of) == 1 {
			sure = append(sure, r)
		}
		return len(r.of) == 1
	})
	slices.SortFunc(sure, func(a, b *unknown) int { return cmp.Compare(a.of[0], b.of[0]) })
	for _, r := range sure {
		n, l := r.of[0], int(r.b[0])<<8|int(r.b[1])
		if i, ok := slices.BinarySearchFunc(c.lack, n, lacking.is); ok {
			c.lack = slices.Delete(c.lack, i, i+1)
		}
		if l+symLenHdr <= len(r.b) { // else its sender's mistake
			c.keep(n, r.b[symLenHdr:symLenHdr+l])
			out = append(out, r.b[symLenHdr:symLenHdr+l])
		}
	}
	return out
}

// Forget lets go of the packets, if none is missing: those that come next are no repairs' of
// these.
func (c *Came) Forget() {
	if len(c.lack) == 0 {
		c.ring = nil
	}
}

// Enough is how many repairs k packets take so that as many arrive of all as there are packets,
// but for the share miss of the times: of a line that loses the share loss, and of which what it
// loses varies clump times as much as if each packet had its own luck. It takes hundreds more by
// the share that so many hundred take.
func Enough(loss, clump, k, miss float64) float64 {
	if loss <= 0 || k <= 0 {
		return 0
	}
	if k > lackMost {
		return Enough(loss, clump, lackMost, miss) / lackMost * k
	}
	// How many are lost before k have arrived is a negative binomial, of the same mean and so
	// many times the variance.
	q := 1 - (1-loss)/clump
	shape := k * loss / (clump - 1 + loss)
	r, p := 0.0, math.Pow(1-q, shape)
	for left := 1 - p; left > miss && r < keepMost; left -= p {
		p *= q * (shape + r) / (r + 1)
		r++
	}
	return r
}
