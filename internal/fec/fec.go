// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"encoding/binary"
	"math"
	"slices"
	"sync"
	"time"
)

// symLenHdr is the per-symbol length prefix used inside the coded representation
// so the decoder can strip padding after recovery.
const symLenHdr = 2

// SymOverhead is the bytes a repair symbol adds over the largest source it
// covers; callers use it to reserve MTU headroom so repairs never fragment.
const SymOverhead = symLenHdr

// Defensive bounds on the dimensions a decoder will accept from the wire. The
// real generation size (link maxGen) is tiny (default 8) and a coded symbol can
// never exceed a datagram, so these only ever reject malformed/hostile metadata
// that would otherwise index out of range or force a pathological solve.
const (
	// MaxGenK is the largest generation source count the decoder accepts.
	MaxGenK = 1024
	// MaxSymE is the largest coded-symbol byte length the decoder accepts.
	MaxSymE = 65535
)

// RepairMeta travels with every repair symbol so the decoder can reconstruct the
// generation's coefficients and dimensions without them being transmitted.
type RepairMeta struct {
	Gen  uint32
	K    uint16 // number of source symbols in the generation
	E    uint16 // coded symbol size (bytes)
	Seed uint32 // coefficient seed
	R    int    // which repair of the generation it is, that the seed is made from (RepairSeed); the encoder's to say
	// Mixed says the coefficients come from genCoeffsMixed, not genCoeffs:
	// not carried on the wire, so both ends must have agreed on it.
	Mixed bool
}

// Recovered is a source datagram emitted by the decoder. Reconstructed is true
// when it was rebuilt from repairs (i.e. it was lost on the wire), false when it
// arrived directly — letting callers measure how much loss FEC actually masked.
type Recovered struct {
	Gen           uint32
	Idx           int
	Payload       []byte
	Reconstructed bool
}

// ---- Encoder --------------------------------------------------------------

// Encoder groups source datagrams into generations and produces repair symbols.
// It is single-goroutine (one per send direction). With retention on it also keeps
// the sources of recently sealed generations, so a receiver still short of
// symbols can be answered with fresh repairs (MoreRepairs).
type Encoder struct {
	gen uint32
	cur [][]byte // source payloads in the open generation

	keepGens, keepBytes int           // retention bounds; keepGens 0 turns retention off
	keepAge             time.Duration // and how long a sealed generation stays of use (0: no limit)
	kept                []sealedGen   // kept generations, live from keptHead on, ids consecutive
	keptHead, keptBytes int
	now                 func() time.Time // clock; tests replace it
	// Mixed makes repairs with genCoeffsMixed coefficients, for peers that
	// decode them so (RepairMeta.Mixed).
	Mixed bool
}

// sealedGen is a closed generation kept to answer requests for more repairs.
type sealedGen struct {
	gen   uint32
	src   [][]byte
	e     int       // coded symbol size
	nextR int       // repair index the next fresh repair takes
	bytes int       // source payload bytes held
	at    time.Time // when it was sealed
}

func NewEncoder() *Encoder { return &Encoder{now: time.Now} }

// SetRetention keeps the sources of up to gens recently sealed generations, no
// more than maxBytes of their payload (<= 0: no byte limit), and none sealed more
// than maxAge ago (<= 0: no age limit), so MoreRepairs can answer for them. gens
// <= 0 turns retention off and drops what is kept.
func (e *Encoder) SetRetention(gens, maxBytes int, maxAge time.Duration) {
	if gens <= 0 {
		e.keepGens, e.keepBytes, e.keepAge, e.kept, e.keptHead, e.keptBytes = 0, 0, 0, nil, 0, 0
		return
	}
	e.keepGens, e.keepBytes, e.keepAge = gens, maxBytes, maxAge
	e.trimKept()
}

// Expire lets go of the kept generations past the age limit, even while nothing is
// sealed to prompt it, and says when all of those left will be past it: zero when
// none is left, or there is no limit.
func (e *Encoder) Expire() time.Time {
	e.trimKept()
	if e.keepAge <= 0 || len(e.kept) == e.keptHead {
		return time.Time{}
	}
	return e.kept[len(e.kept)-1].at.Add(e.keepAge + time.Millisecond)
}

// KeptBytes reports the source payload bytes held for kept generations.
func (e *Encoder) KeptBytes() int { return e.keptBytes }

func (e *Encoder) clock() time.Time {
	if e.now == nil {
		return time.Now()
	}
	return e.now()
}

// AddSource records a source datagram in the open generation and returns its
// (generation, index). The caller transmits the payload verbatim with this tag.
func (e *Encoder) AddSource(payload []byte) (gen uint32, idx int) {
	gen, idx = e.gen, len(e.cur)
	if idx < cap(e.cur) {
		e.cur = e.cur[:idx+1]
		e.cur[idx] = append(e.cur[idx][:0], payload...)
		return gen, idx
	}
	e.cur = append(e.cur, append([]byte(nil), payload...))
	return gen, idx
}

// Pending reports how many sources are buffered in the open generation.
func (e *Encoder) Pending() int { return len(e.cur) }

// Seal closes the open generation and returns n repair symbols for it, then
// advances to the next generation. Returns nil if the generation is empty.
func (e *Encoder) Seal(n int) (metas []RepairMeta, coded [][]byte) {
	k := len(e.cur)
	if k == 0 {
		return nil, nil
	}
	if n < 0 {
		n = 0
	}
	E := symbolSize(e.cur)
	if n > 0 {
		metas, coded = encodeRepairs(e.gen, 0, n, e.cur, E, e.Mixed)
	}
	if e.keepGens > 0 {
		sg := sealedGen{gen: e.gen, src: e.cur, e: E, nextR: n, at: e.clock()}
		for _, s := range e.cur {
			sg.bytes += len(s)
		}
		e.kept = append(e.kept, sg)
		e.keptBytes += sg.bytes
		e.cur = nil // the kept generation owns the old backing array now
		e.trimKept()
	} else {
		e.cur = e.cur[:0]
	}
	e.gen++
	return metas, coded
}

// MoreRepairs returns n fresh repair symbols for a sealed generation that is still
// kept, and nothing for one that is not. The repair index goes on from those already
// produced, so that no seed repeats one the receiver may hold; how many there have been
// says nothing of how many came.
func (e *Encoder) MoreRepairs(gen uint32, n int) (metas []RepairMeta, coded [][]byte) {
	e.trimKept()
	sg := e.keptGen(gen)
	if sg == nil {
		return nil, nil
	}
	metas, coded = encodeRepairs(sg.gen, sg.nextR, n, sg.src, sg.e, e.Mixed)
	sg.nextR += n
	return metas, coded
}

// Kept reports the source count of a sealed generation that is still kept.
func (e *Encoder) Kept(gen uint32) (k int, ok bool) {
	sg := e.keptGen(gen)
	if sg == nil {
		return 0, false
	}
	return len(sg.src), true
}

// keptGen finds a kept generation by id, if it is still of use. Kept ids are
// consecutive, so it is an offset from the oldest.
func (e *Encoder) keptGen(gen uint32) *sealedGen {
	live := len(e.kept) - e.keptHead
	if live <= 0 {
		return nil
	}
	off := gen - e.kept[e.keptHead].gen
	if off >= uint32(live) {
		return nil
	}
	sg := &e.kept[e.keptHead+int(off)]
	if e.keepAge > 0 && e.clock().Sub(sg.at) > e.keepAge {
		return nil // past the age limit: the receiver has given up on it
	}
	return sg
}

// trimKept drops the oldest kept generations beyond the retention bounds, and
// compacts the slice once the dropped prefix outgrows what is live.
func (e *Encoder) trimKept() {
	var now time.Time
	if e.keepAge > 0 {
		now = e.clock()
	}
	for live := len(e.kept) - e.keptHead; live > 0 && (live > e.keepGens || (e.keepBytes > 0 && e.keptBytes > e.keepBytes) ||
		(e.keepAge > 0 && now.Sub(e.kept[e.keptHead].at) > e.keepAge)); live-- {
		e.keptBytes -= e.kept[e.keptHead].bytes
		e.kept[e.keptHead] = sealedGen{}
		e.keptHead++
	}
	if e.keptHead > 0 && e.keptHead >= len(e.kept)-e.keptHead {
		e.kept = append(e.kept[:0], e.kept[e.keptHead:]...)
		e.keptHead = 0
	}
}

// symbolSize is the coded symbol size for a generation: its largest source plus
// the length prefix.
func symbolSize(src [][]byte) int {
	E := 0
	for _, s := range src {
		if l := len(s) + symLenHdr; l > E {
			E = l
		}
	}
	return E
}

// RepairSeed is the coefficient seed of repair r of a generation (a Block's is 0): a hash of
// the two, distinct for distinct r within a generation but in no arithmetic
// progression, whose members are far from independent over GF(2) -- what
// genCoeffs needs of its seeds (see there). The seed travels with the repair, or r does: a
// decoder is given the seed, and takes whatever an encoder chose.
func RepairSeed(gen uint32, r int) uint32 {
	z := uint64(gen)<<32 | uint64(uint32(r))
	z = (z ^ z>>33) * 0xff51afd7ed558ccd
	z = (z ^ z>>33) * 0xc4ceb9fe1a85ec53
	z ^= z >> 33
	return uint32(z)
}

// encodeRepairs builds n repairs of a generation starting at index startR: each
// is a random linear combination of its sources, length-prefixed and
// zero-extended to E bytes.
func encodeRepairs(gen uint32, startR, n int, src [][]byte, E int, mixed bool) ([]RepairMeta, [][]byte) {
	if n > 1 && E > symLenHdr && best != nil && best.group > 0 {
		full := 0
		for _, s := range src {
			if len(s)+symLenHdr == E {
				full++
			}
		}
		if full > 1 || best.lone && n >= best.group {
			return encodeTogether(gen, startR, n, src, E, mixed)
		}
	}
	k := len(src)
	metas := make([]RepairMeta, n)
	coded := make([][]byte, n)
	buf := make([]byte, n*E)
	var cbuf [64]byte
	var coeffs []byte
	if k <= len(cbuf) {
		coeffs = cbuf[:k]
	} else {
		coeffs = make([]byte, k)
	}
	for i := 0; i < n; i++ {
		seed := RepairSeed(gen, startR+i)
		fillCoeffs(coeffs, seed, mixed)
		c := buf[i*E : (i+1)*E : (i+1)*E]
		for j, s := range src {
			f := coeffs[j]
			row := &gfMul[f]
			c[0] ^= row[byte(len(s)>>8)]
			c[1] ^= row[byte(len(s))]
			addMul(c[symLenHdr:symLenHdr+len(s)], s, f)
		}
		metas[i] = RepairMeta{Gen: gen, K: uint16(k), E: uint16(E), Seed: seed, R: startR + i, Mixed: mixed}
		coded[i] = c
	}
	return metas, coded
}

// encodeTogether is encodeRepairs with a kernel that has sum: the sources as
// long as the longest, as those of a bulk transfer are, are added together,
// any other into as many repairs at once as the kernel takes, where that pays,
// and what that leaves one by one.
func encodeTogether(gen uint32, startR, n int, src [][]byte, E int, mixed bool) ([]RepairMeta, [][]byte) {
	k, stride, g := len(src), wide(E), best.group
	metas := make([]RepairMeta, n)
	rows := make([][]byte, 2*n)
	coded, coeffs := rows[:n:n], rows[n:]
	buf := wideBuf(n * (stride + k)) // the symbols, then their coefficients
	for i := range metas {
		seed := RepairSeed(gen, startR+i)
		coded[i], coeffs[i] = buf[i*stride:i*stride+E:(i+1)*stride], buf[n*stride+i*k:][:k]
		fillCoeffs(coeffs[i], seed, mixed)
		metas[i] = RepairMeta{Gen: gen, K: uint16(k), E: uint16(E), Seed: seed, R: startR + i, Mixed: mixed}
	}
	sumBy(coded, src, coeffs, stride, E-symLenHdr)
	for j, s := range src {
		l := len(s)
		if l == 0 || l+symLenHdr == E {
			continue
		}
		i := 0
		for ; best.lone && i+g <= n; i += g {
			var one [4][]byte
			for x := range g {
				one[x] = coeffs[i+x][j : j+1]
			}
			sumBy(coded[i:i+g], src[j:j+1], one[:g], wide(l+symLenHdr), l)
		}
		for ; i < n; i++ {
			c, f := coded[i], coeffs[i][j]
			c[0] ^= gfMul[f][byte(l>>8)]
			c[1] ^= gfMul[f][byte(l)]
			addMul(c[symLenHdr:symLenHdr+l], s, f)
		}
	}
	return metas, coded
}

// ---- Sizing protection for the tail ----------------------------------------

// ResidualLoss is the fraction of source symbols that a generation of k sources
// and r repairs fails to deliver when every symbol is erased independently with
// probability p, decoded as an MDS code would be. (Random linear coding over
// GF(256) decodes from exactly k symbols about 99.6% of the time, so this is a
// touch optimistic right at the margin and accurate elsewhere.) A source is lost
// only if its generation lost more than r symbols and that source was among them.
//
// Redundancy used to be sized to cover the *expected* number of losses. The
// failures that matter live in the binomial tail beyond it, which is why a path
// losing 8% still left several percent unrecovered.
func ResidualLoss(p float64, k, r int) float64 {
	if k <= 0 || p <= 0 {
		return 0
	}
	if r < 0 {
		r = 0
	}
	if p >= 1 {
		return 1
	}
	n := k + r
	lp, lq := math.Log(p), math.Log1p(-p)
	lgN, _ := math.Lgamma(float64(n + 1))
	s := 0.0
	for j := r + 1; j <= n; j++ {
		lgJ, _ := math.Lgamma(float64(j + 1))
		lgR, _ := math.Lgamma(float64(n - j + 1))
		s += math.Exp(lgN-lgJ-lgR+float64(j)*lp+float64(n-j)*lq) * float64(j)
	}
	// Each lost symbol is a source with probability k/n; per source, divide by k.
	return s / float64(n)
}

// RepairsFor returns the fewest repairs per generation of k sources that keep
// ResidualLoss at or below target when symbols are erased with probability p,
// never fewer than minR and never more than maxR.
func RepairsFor(p float64, k int, target float64, minR, maxR int) int {
	if maxR < 0 {
		maxR = 0
	}
	if minR > maxR {
		minR = maxR
	}
	if minR < 0 {
		minR = 0
	}
	// ResidualLoss never rises with r -- an extra repair can only turn a failed
	// generation into a decoded one -- so bisect: for generations of hundreds of
	// sources a linear scan would sum hundreds of tails on every adapt tick.
	lo, hi := minR, maxR
	for lo < hi {
		mid := lo + (hi-lo)/2
		if ResidualLoss(p, k, mid) <= target {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo
}

// ---- Decoder --------------------------------------------------------------

// Decoder reconstructs lost source datagrams from the repairs of each
// generation. It bounds memory by retiring generations: the oldest while too many
// are open and, when an age limit is set, any older than that. Retired ids are
// remembered for a while with the sources each handed up: a repair arriving after
// its generation was given up on is dropped rather than starting it over -- which
// would deliver a datagram a second time, and charge the generation to the loss
// estimate again -- but a source arriving late is real data and is delivered, once.
type Decoder struct {
	gens    map[uint32]*genState
	order   []uint32
	maxGens int
	maxAge  time.Duration    // retire generations older than this (0: no age limit)
	now     func() time.Time // clock; tests replace it

	retired     map[uint32]*retiredGen // recently retired generations
	retiredList []uint32               // their ids, oldest first, bounding the set
	newest      uint32                 // highest generation id seen
	seen        bool                   // whether any generation has been seen

	lmu              sync.Mutex // guards the loss counters and generation-size means (read on other goroutines)
	lossExp, lossRcv int
	avgK, avgK2      float64 // running means of the peer's generation size and of its square, learned from repairs

	rebuilt []*genState // rebuilt from repairs and not yet counted, oldest first
}

type genState struct {
	k, e      int
	known     bool                // k/e learned (from any repair)
	have      map[int][]byte      // received source payloads, by index
	repairs   []repairRow         // received repair equations
	repairIDs map[uint32]struct{} // seeds already accepted (deduplicates equations)
	delivered map[int]bool        // indices already emitted (dedup across recv/recover)
	solved    bool
	recovered bool // solving it needed a repair, i.e. the wire lost something
	counted   bool // already folded into loss stats
	// arrived counts the sources that came as themselves, and seen says which:
	// kept after the generation is solved and its symbols released, because a
	// source that arrives after its generation was rebuilt without it was not
	// lost -- it was late, behind a repair that took a quicker path.
	arrived  int
	seen     []uint64
	solvedAt time.Time // when it was rebuilt from repairs
	opened   time.Time // first symbol of this generation seen
	last     time.Time // latest symbol of this generation seen
}

// finalize folds a generation into the rolling loss estimate, once.
// arrive notes that source idx came as itself, once.
func (gs *genState) arrive(idx int) {
	w := idx / 64
	for len(gs.seen) <= w {
		gs.seen = append(gs.seen, 0)
	}
	if bit := uint64(1) << (idx % 64); gs.seen[w]&bit == 0 {
		gs.seen[w] |= bit
		gs.arrived++
	}
}

// lateGrace is how long after a generation was rebuilt its own sources may
// still arrive and count as arrived. It has to cover how far apart two packets
// sent together can land: the difference between the paths of a session that
// has several (at most 25 ms by the sender's choice), and the reordering of one
// path (some 20 ms was measured on a long one).
const lateGrace = 200 * time.Millisecond

// sweep counts the rebuilt generations whose grace has run out.
func (d *Decoder) sweep(now time.Time) {
	for len(d.rebuilt) > 0 && now.Sub(d.rebuilt[0].solvedAt) >= lateGrace {
		d.finalize(d.rebuilt[0])
		d.rebuilt[0] = nil
		d.rebuilt = d.rebuilt[1:]
	}
}

// finalize folds a generation into the loss estimate: its sources against
// those that arrived. That is done when nothing more is expected for it -- at
// once if every source arrived, a little after it was rebuilt if not, or when
// it is retired unsolved. Not at the moment it is rebuilt: on a path that
// reorders, or over several paths, a generation is often rebuilt from a repair
// while one of its sources is still on its way, and counting that source as
// lost made the estimate, and with it the repairs asked for, several times
// what the path lost.
func (d *Decoder) finalize(gs *genState) {
	if gs.counted {
		return
	}
	if !gs.known {
		// No repair for this generation ever arrived, so its dimensions were
		// never learned and it cannot be scored against k. Report it as its own
		// category rather than dropping it: a generation whose repair was itself
		// lost is invisible to any shortfall statistic, and on a bursty path
		// that is precisely the generation that failed.
		gs.counted = true
		// Charge it to the loss estimate at the recent generation size. Leaving it
		// out biased the estimate low on exactly the generations that fared worst
		// -- when loss comes in bursts, the repair goes down with the sources --
		// and the redundancy the peer is asked for is sized from that estimate.
		d.lmu.Lock()
		if k := int(d.avgK + 0.5); k > 0 {
			charge := k
			if gs.arrived > charge {
				charge = gs.arrived
			}
			d.lossExp += charge // lost-repair generation
			d.lossRcv += gs.arrived
			d.decayLocked()
		}
		d.lmu.Unlock()
		return
	}
	gs.counted = true
	d.lmu.Lock()
	d.lossExp += gs.k
	d.lossRcv += min(gs.arrived, gs.k)
	d.decayLocked()
	d.lmu.Unlock()
}

// Loss returns a rolling estimate (0..1) of the fraction of source datagrams
// that did not arrive directly (i.e. were lost on the wire).
func (d *Decoder) Loss() float64 {
	d.lmu.Lock()
	defer d.lmu.Unlock()
	if d.lossExp == 0 {
		return 0
	}
	l := 1 - float64(d.lossRcv)/float64(d.lossExp)
	if l < 0 {
		l = 0
	}
	return l
}

// LossSample is Loss together with how many source symbols the estimate rests on,
// so protection can be sized from a confidence bound instead of a thin sample.
func (d *Decoder) LossSample() (loss float64, symbols int) {
	d.lmu.Lock()
	defer d.lmu.Unlock()
	if d.lossExp == 0 {
		return 0, 0
	}
	l := 1 - float64(d.lossRcv)/float64(d.lossExp)
	if l < 0 {
		l = 0
	}
	return l, d.lossExp
}

// AvgK is the recent mean size of the generations the peer sends, learned from
// the dimensions its repairs carry (0 until a repair has arrived).
func (d *Decoder) AvgK() float64 {
	d.lmu.Lock()
	defer d.lmu.Unlock()
	return d.avgK
}

// SourceK is the size of the generation a typical source travels in -- the mean
// of k weighted by k over recent generations (0 until a repair has arrived) --
// which is what the residual loss per source depends on. It parts from AvgK
// whenever generation sizes are mixed: a flush timer that closes a two-source
// remnant after every three full generations of 16 leaves 96% of sources in full
// generations, yet pulls the plain mean down to 12.5. Weighting by sources also
// keeps it near the bulk size through idle spells of tiny generations.
func (d *Decoder) SourceK() float64 {
	d.lmu.Lock()
	defer d.lmu.Unlock()
	if d.avgK == 0 {
		return 0
	}
	return d.avgK2 / d.avgK
}

// decayLocked halves the loss counters once they span enough symbols, so the
// estimate tracks recent conditions. Caller holds lmu.
func (d *Decoder) decayLocked() {
	if d.lossExp > 4096 {
		d.lossExp /= 2
		d.lossRcv /= 2
	}
}

// observeK folds one generation's size into the running means. They span about
// 64 generations: enough that a moment of flush-timer remnants does not stand in
// for the traffic, few enough to follow a change within a second at bulk rates.
func (d *Decoder) observeK(k int) {
	kf := float64(k)
	d.lmu.Lock()
	if d.avgK == 0 {
		d.avgK, d.avgK2 = kf, kf*kf
	} else {
		d.avgK += (kf - d.avgK) / 64
		d.avgK2 += (kf*kf - d.avgK2) / 64
	}
	d.lmu.Unlock()
}

type repairRow struct {
	seed  uint32
	coded []byte
	mixed bool
}

// NewDecoder bounds the decoder to maxGens concurrent generations (<=0 -> 64).
func NewDecoder(maxGens int) *Decoder {
	if maxGens <= 0 {
		maxGens = 64
	}
	return &Decoder{
		gens: make(map[uint32]*genState), maxGens: maxGens,
		retired: make(map[uint32]*retiredGen), now: time.Now,
	}
}

// SetRetention bounds the open generations to maxGens (<=0 -> 64) and, when
// maxAge > 0, retires any older than maxAge. Waiting for retransmitted repairs
// needs generations to outlive a round trip whatever the packet rate, which a
// count alone cannot promise.
func (d *Decoder) SetRetention(maxGens int, maxAge time.Duration) {
	if maxGens <= 0 {
		maxGens = 64
	}
	d.maxGens, d.maxAge = maxGens, maxAge
	d.retireOld(d.now())
}

// Expire retires the generations past the age limit even while no new symbol
// arrives to prompt it, and says when all of those left will be: zero when
// none is left, or there is no limit.
func (d *Decoder) Expire() time.Time {
	now := d.now()
	d.sweep(now)
	d.retireOld(now)
	if d.maxAge <= 0 || len(d.order) == 0 {
		return time.Time{}
	}
	at := now
	if gs := d.gens[d.order[len(d.order)-1]]; gs != nil {
		at = gs.opened
	}
	return at.Add(d.maxAge + time.Millisecond)
}

// Begun is when the first symbol came of generation g, or, of g none having come,
// of the next that has one.
func (d *Decoder) Begun(g uint32) (time.Time, bool) {
	for n := 0; d.seen && g <= d.newest && n < 4*d.maxGens; g, n = g+1, n+1 {
		if gs := d.gens[g]; gs != nil {
			return gs.opened, true
		}
	}
	return time.Time{}, false
}

// Short reports whether generation g cannot be decoded yet, no symbol of it
// having come included.
func (d *Decoder) Short(g uint32) bool {
	if gs := d.gens[g]; gs != nil {
		return !gs.solved
	}
	_, gone := d.retired[g]
	return !gone
}

// Newest reports the highest generation id seen, and whether any has been.
func (d *Decoder) Newest() (uint32, bool) { return d.newest, d.seen }

// gen returns the state of generation g, opening it if new, or nil if g was
// already retired.
func (d *Decoder) gen(g uint32) *genState {
	if gs := d.gens[g]; gs != nil {
		return gs
	}
	if _, gone := d.retired[g]; gone {
		return nil
	}
	now := d.now()
	gs := &genState{
		have: make(map[int][]byte), repairIDs: make(map[uint32]struct{}),
		delivered: make(map[int]bool), opened: now, last: now,
	}
	d.gens[g] = gs
	d.order = append(d.order, g)
	if !d.seen || g > d.newest {
		d.newest, d.seen = g, true
	}
	d.retireOld(now)
	return gs
}

// retireOld retires generations from the oldest: while too many are open, and
// while the oldest is past the age limit.
func (d *Decoder) retireOld(now time.Time) {
	for len(d.order) > 0 {
		old := d.order[0]
		gs := d.gens[old]
		stale := d.maxAge > 0 && gs != nil && now.Sub(gs.opened) > d.maxAge
		if len(d.order) <= d.maxGens && !stale {
			return
		}
		d.order = d.order[1:]
		if gs != nil {
			d.finalize(gs)
			delete(d.gens, old)
		}
		d.retired[old] = retire(gs)
		d.retiredList = append(d.retiredList, old)
		if len(d.retiredList) > 4*d.maxGens {
			delete(d.retired, d.retiredList[0])
			d.retiredList = d.retiredList[1:]
		}
	}
}

// Shortfall is a generation the decoder cannot decode yet.
type Shortfall struct {
	Gen  uint32
	Have int           // symbols held: distinct sources plus repairs
	K    int           // source count; 0 while no repair has shown it
	Age  time.Duration // since the generation's first symbol
	Idle time.Duration // since its latest symbol
	// Unseen marks a generation no symbol of which has arrived, known only from the
	// ids on either side of it; Have, K, Age and Idle are then zero.
	Unseen bool
}

// Shortfalls lists up to max generations that cannot be decoded yet, in id order:
// open generations still short of symbols, and ids never seen at all between the
// lowest open generation and the newest seen.
func (d *Decoder) Shortfalls(max int) []Shortfall {
	if max <= 0 || len(d.order) == 0 {
		return nil
	}
	now := d.now()
	low := d.newest
	for _, g := range d.order {
		if g < low {
			low = g
		}
	}
	if span := uint32(4 * d.maxGens); d.newest-low > span {
		low = d.newest - span // a wild id must not make the walk unbounded
	}
	var out []Shortfall
	for g := low; len(out) < max; g++ {
		if gs := d.gens[g]; gs != nil {
			if !gs.solved {
				out = append(out, Shortfall{Gen: g, Have: len(gs.have) + len(gs.repairs), K: gs.k,
					Age: now.Sub(gs.opened), Idle: now.Sub(gs.last)})
			}
		} else if _, gone := d.retired[g]; !gone {
			out = append(out, Shortfall{Gen: g, Unseen: true})
		}
		if g == d.newest {
			break
		}
	}
	return out
}

// AddSource records a received source datagram and returns the datagrams to
// deliver now: this source (unless a repair already reconstructed it) plus any
// others its arrival lets the decoder solve. The decoder is the single delivery
// authority, so each source is emitted exactly once regardless of ordering.
func (d *Decoder) AddSource(gen uint32, idx int, payload []byte) []Recovered {
	if idx < 0 || idx >= MaxGenK {
		return nil // index outside any plausible generation (malformed/hostile peer)
	}
	d.sweep(d.now())
	gs := d.gen(gen)
	if gs == nil {
		// Retired. Its repairs are dropped, but a source still arriving -- the rest of a
		// generation that a stalled receiver finds waiting in its socket after the age
		// limit retired it -- is delivered unless it already was.
		if rg := d.retired[gen]; rg != nil && rg.take(idx) {
			return []Recovered{{Gen: gen, Idx: idx, Payload: append([]byte(nil), payload...)}}
		}
		return nil
	}
	if gs.known && idx >= gs.k {
		return nil // index beyond this generation's declared source count
	}
	if gs.solved {
		gs.arrive(idx) // everything in it is delivered already; this one was late, not lost
		return nil
	}
	gs.last = d.now()
	var out []Recovered
	if !gs.delivered[idx] {
		gs.arrive(idx)
		gs.have[idx] = append([]byte(nil), payload...)
		gs.delivered[idx] = true
		out = append(out, Recovered{Gen: gen, Idx: idx, Payload: append([]byte(nil), payload...)})
	}
	return append(out, d.trySolve(gen, gs)...)
}

// AddRepair records a received repair symbol and returns any source datagrams it
// lets the decoder reconstruct (only those not already received).
func (d *Decoder) AddRepair(m RepairMeta, coded []byte) []Recovered {
	k, e := int(m.K), int(m.E)
	if k <= 0 || k > MaxGenK || e <= 0 || e > MaxSymE || len(coded) != e {
		return nil // implausible dimensions or coded size mismatch (malformed/hostile peer)
	}
	d.sweep(d.now())
	gs := d.gen(m.Gen) // only once it is valid: opening a generation can retire a live one
	if gs == nil || gs.solved {
		return nil
	}
	if gs.known && (k != gs.k || e != gs.e) {
		return nil // inconsistent with the generation's established dimensions
	}
	if _, duplicate := gs.repairIDs[m.Seed]; duplicate {
		return nil // the same equation cannot add rank; do not grow/solve repeatedly
	}
	// A well-behaved encoder emits at most k repairs. Permit a small amount of
	// rank-recovery headroom, but keep a hostile peer from growing one generation
	// without bound with unique, linearly-dependent equations.
	if len(gs.repairs) >= k+8 {
		return nil
	}
	if !gs.known {
		d.observeK(k)
	}
	gs.known, gs.k, gs.e = true, k, e
	for i := range gs.have { // drop any earlier sources tagged beyond the now-known k
		if i >= gs.k {
			delete(gs.have, i)
		}
	}
	gs.repairIDs[m.Seed] = struct{}{}
	gs.repairs = append(gs.repairs, repairRow{seed: m.Seed, coded: append([]byte(nil), coded...), mixed: m.Mixed})
	gs.last = d.now()
	return d.trySolve(m.Gen, gs)
}

func (d *Decoder) trySolve(gen uint32, gs *genState) []Recovered {
	if !gs.known || gs.solved {
		return nil
	}
	if len(gs.have) >= gs.k { // nothing lost in this generation
		gs.solved = true
		d.finalize(gs)
		gs.release()
		return nil
	}
	if len(gs.have)+len(gs.repairs) < gs.k {
		return nil // not enough symbols to solve yet
	}

	var haveBuf [64][]byte
	var have [][]byte
	if gs.k <= len(haveBuf) {
		have = haveBuf[:gs.k]
	} else {
		have = make([][]byte, gs.k)
	}
	for idx, payload := range gs.have {
		if idx < gs.k {
			have[idx] = payload
		}
	}
	var out []Recovered
	ok := rebuild(have, len(gs.repairs), func(i int) (uint32, []byte, bool) {
		r := gs.repairs[i]
		return r.seed, r.coded, r.mixed
	}, gs.e, func(idx int, p []byte) {
		if gs.delivered[idx] {
			return
		}
		gs.delivered[idx] = true
		out = append(out, Recovered{Gen: gen, Idx: idx, Reconstructed: true, Payload: append([]byte(nil), p...)})
	})
	if !ok {
		return nil // not full rank yet
	}
	gs.solved, gs.recovered = true, true
	gs.solvedAt = d.now()
	d.rebuilt = append(d.rebuilt, gs) // counted after lateGrace: its other sources may yet arrive
	gs.release()
	return out
}

// release drops a solved generation's symbols: nothing more can be delivered from
// it, and any later symbol for it is dropped on arrival.
func (gs *genState) release() {
	gs.have, gs.repairs, gs.repairIDs, gs.delivered = nil, nil, nil, nil
}

// retiredGen is what a retired generation leaves behind: which of its sources were
// handed up, so that a source turning up after retirement is delivered exactly once.
type retiredGen struct {
	k         int      // source count, if a repair showed it (0: unknown)
	all       bool     // every source was handed up: the generation was solved
	delivered []uint64 // otherwise, a bitset of the indices handed up
}

// retiredSolved stands for every solved generation; take never writes to it.
var retiredSolved = &retiredGen{all: true}

// retire records what generation state gs had handed up, as it is retired.
func retire(gs *genState) *retiredGen {
	if gs == nil {
		return &retiredGen{}
	}
	if gs.solved {
		return retiredSolved
	}
	rg := &retiredGen{}
	if gs.known {
		rg.k = gs.k
	}
	for idx, done := range gs.delivered {
		if done {
			rg.take(idx)
		}
	}
	return rg
}

// take marks source idx handed up and reports whether it had not been yet.
func (rg *retiredGen) take(idx int) bool {
	if rg.all || idx < 0 || (rg.k > 0 && idx >= rg.k) {
		return false
	}
	w := idx / 64
	for len(rg.delivered) <= w {
		rg.delivered = append(rg.delivered, 0)
	}
	bit := uint64(1) << (idx % 64)
	if rg.delivered[w]&bit != 0 {
		return false
	}
	rg.delivered[w] |= bit
	return true
}

// inverse finishes the row operations started when the independent repairs
// were picked, and puts the result in inv in missing-column order. basis has unit
// pivots at lead; ops is the same operations applied to the identity so far.
func inverse(inv, basis, ops [][]byte, lead []int) {
	for i := len(lead) - 1; i >= 0; i-- {
		for j := i + 1; j < len(lead); j++ {
			if v := basis[i][lead[j]]; v != 0 {
				addMul(ops[i], ops[j], v)
			}
		}
		inv[lead[i]] = ops[i]
	}
}

// rebuild reconstructs the sources missing from have (nil where missing) from
// nReps repairs provided by repAt, calling emit(idx, sym) in ascending index
// order once all missing sources are recovered and returning true. If the
// repairs do not determine the missing sources, emit is not called and rebuild
// returns false. sym aliases pooled scratch memory valid only during emit.
func rebuild(have [][]byte, nReps int, repAt func(int) (seed uint32, coded []byte, mixed bool), e int, emit func(idx int, sym []byte)) bool {
	var missBuf [512]int
	missing := missBuf[:0]
	for i, p := range have {
		if p == nil {
			missing = append(missing, i)
		}
	}
	m := len(missing)
	if m == 0 || nReps < m {
		return false
	}
	var eachBuf [7 * 32][]byte
	var each [][]byte
	if 7*m <= len(eachBuf) {
		each = eachBuf[:7*m]
	} else {
		each = make([][]byte, 7*m)
	}
	rows := each[0:0:m]            // their coefficients
	a := each[m : m : 2*m]         // row operations
	basis := each[2*m : 2*m : 3*m] // missing columns in echelon form
	picked := each[3*m : 3*m : 4*m]
	rhs := each[4*m : 5*m : 5*m]
	b := each[5*m : 6*m : 6*m]
	inv := each[6*m : 7*m : 7*m]
	var leadBuf [256]int
	var lead []int
	if m <= len(leadBuf) {
		lead = leadBuf[:0]
	} else {
		lead = make([]int, 0, m)
	}
	k := len(have)
	work := scratch(m * (k + 2*m))
	defer work.release()
	room := work.b
	for i := range nReps {
		seed, coded, mixed := repAt(i)
		if len(coded) != e {
			continue
		}
		c, row, red := room[:k:k], room[k:k+m:k+m], room[k+m:k+2*m:k+2*m] // the next repair's, if this one is not picked
		fillCoeffs(c, seed, mixed)
		for t, idx := range missing {
			red[t] = c[idx]
		}
		// Start with a row of the identity. A rejected repair reuses this slot.
		clear(row)
		row[len(basis)] = 1
		for j, br := range basis {
			if f := red[lead[j]]; f != 0 {
				addMul(red, br, f)
				// Row j has no terms beyond its own repair.
				addMul(row[:j+1], a[j][:j+1], f)
			}
		}
		col := -1
		for t, v := range red {
			if v != 0 {
				col = t
				break
			}
		}
		if col < 0 {
			continue // dependent on those picked
		}
		unit := ginv(red[col])
		scale(red, unit)
		scale(row[:len(basis)+1], unit)
		basis, lead = append(basis, red), append(lead, col)
		picked, rows, a = append(picked, coded), append(rows, c), append(a, row)
		room = room[k+2*m:]
		if len(picked) == m {
			break
		}
	}
	if len(picked) < m {
		return false
	}
	inverse(inv, basis, a, lead)
	out := scratch(m * wide(e))
	defer out.release()
	if best != nil && best.group > 0 {
		solveWide(have, picked, rows, inv, e, rhs, out.b, b)
	} else {
		solveEach(have, picked, rows, inv, e, rhs, out.b, b)
	}
	for t := range missing {
		if len(b[t]) < symLenHdr {
			return false
		}
		n := int(binary.BigEndian.Uint16(b[t][:symLenHdr]))
		if symLenHdr+n > len(b[t]) {
			return false // corrupt (cannot happen with consistent peers)
		}
	}
	for t, idx := range missing {
		n := int(binary.BigEndian.Uint16(b[t][:symLenHdr]))
		emit(idx, b[t][symLenHdr:symLenHdr+n])
	}
	return true
}

// solveWide solves for the missing sources with a kernel that adds many
// sources at once (rebuild): the arrived sources taken out of every picked
// repair at once, and inv applied to what is left, writing the missing symbols
// into out/b in missing-column order. rows are the repairs' coefficients.
//
// The sources of the lengths the kernel is given (lengths4) are taken out
// where they are, a length at a time; any others are laid out first.
func solveWide(have, picked, rows, inv [][]byte, e int, rhs [][]byte, out []byte, b [][]byte) {
	m := len(picked)
	stride := wide(e)
	left := scratch(m * stride)
	defer left.release()
	for j, coded := range picked {
		rhs[j] = left.b[j*stride:][:e:stride]
		copy(rhs[j], coded)
	}
	seen, nLens, rest := lengths4(have, e)
	lens := seen[:nLens]
	for _, l := range lens {
		sumBy(rhs, have, rows, wide(l+symLenHdr), l)
	}
	if rest {
		var arrived [][]byte
		for i, p := range have {
			if l := len(p); l == 0 || l <= e-symLenHdr && slices.Contains(lens, l) {
				continue
			}
			// sumBy is done with the full rows. Compact them in place:
			// len(arrived) never exceeds i, so no unread entry is overwritten.
			for _, row := range rows {
				row[len(arrived)] = row[i]
			}
			arrived = append(arrived, p)
		}
		pad := scratch(len(arrived) * stride)
		defer pad.release()
		addSum(rhs, layOut(pad.b, arrived, e), rows)
	}
	clear(out[:m*stride])
	for t := range b {
		b[t] = out[t*stride:][:e:stride]
	}
	addSum(b, rhs, inv)
}

// lengths4 returns the first four distinct source lengths (<= e-symLenHdr) on
// the stack, plus whether any non-empty source falls outside them.
func lengths4(src [][]byte, e int) (seen [4]int, n int, rest bool) {
	for _, p := range src {
		l := len(p)
		if l == 0 || l > e-symLenHdr {
			rest = rest || l > 0
			continue
		}
		t := 0
		for t < n && seen[t] != l {
			t++
		}
		if t == n {
			if n == len(seen) {
				rest = true
				continue
			}
			seen[n] = l
			n++
		}
	}
	return seen, n, rest
}

// lengths is the first four lengths of the sources, of symbols of e bytes,
// for the kernel to add a length at a time where they are (sumBy), and
// whether any source is of none of them. Empty sources add nothing and count
// for neither.
func lengths(src [][]byte, e int) (lens []int, rest bool) {
	seen, n, rest := lengths4(src, e)
	return append([]int(nil), seen[:n]...), rest
}

// solveEach is solveWide a source at a time, with the arrived sources where
// they are: each repair with each of them taken out, then inv applied to what is
// left.
func solveEach(have, picked, rows, inv [][]byte, e int, rhs [][]byte, out []byte, b [][]byte) {
	left := scratch(len(picked) * e)
	defer left.release()
	var hdr [symLenHdr]byte
	for j, coded := range picked {
		c, r := rows[j], left.b[j*e:][:e:e]
		copy(r, coded)
		for i, p := range have {
			f := c[i]
			if p == nil || f == 0 {
				continue
			}
			binary.BigEndian.PutUint16(hdr[:], uint16(len(p)))
			addMul(r[:symLenHdr], hdr[:], f)
			if n := min(len(p), e-symLenHdr); n > 0 {
				addMul(r[symLenHdr:symLenHdr+n], p[:n], f)
			}
		}
		rhs[j] = r
	}
	clear(out)
	for t := range b {
		b[t] = out[t*wide(e):][:e:wide(e)]
		for j, f := range inv[t] {
			if f != 0 {
				addMul(b[t], rhs[j], f)
			}
		}
	}
}
