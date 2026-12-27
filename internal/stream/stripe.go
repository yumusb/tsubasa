// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"math"
	"math/bits"
	mrand "math/rand/v2"
	"slices"
	"sort"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
	"github.com/AFK-in-RL/tsubasa/internal/fec"
)

// Stripes: how what is lost gets to the far end.
//
// Nothing is sent a second time. The packets that carry something are gathered, as they go
// out, into stripes of 64 to 256, and a stripe is whole at the far end once it holds as many
// symbols of it as it has packets: the packets themselves, or repairs, random linear
// combinations of them (internal/fec), each as good as any other. A packet sent again is lost
// as often as it was the first time, and the stream, read in order, waits for the unluckiest:
// 43 Mbit/s of a path of 100 that lost three in ten. A repair is lost as often, but is not one
// packet's: a stripe short of twenty symbols is sent thirty.
//
// One rule supplies a stripe: it is sent repairs, as many as the loss measured then takes,
// whenever those on their way no longer make it likely to be whole.
//
//   - When it closes, ahead of any loss (Config.TailRepair). With the sender falling silent, or
//     sending less than the path carries, to the chance sure: they cost it nothing it had to
//     send, and a loss would cost a round trip. With more to send than that, to the chance bulk:
//     each goes in place of data, and the stripes that fall short are found out soon.
//   - When packets of it are found lost and the repairs on their way have become unlikely
//     (doubt) to cover them: to the chance sure.
//   - When a probe timeout finds nothing coming back: a few, to the oldest.
//
// A stripe closes when the next packet number falls outside its span, when the sender has
// stopped for stripeQuiet, and when it needs repairs. Its packets are coded as two halves
// each, so that a repair and its header fit a packet however full those were, or whole.
//
// The receiver counts what arrived, repairs included, and reports that and what it holds of
// each stripe (tally.go), until the sender's watermark, the first packet of the oldest stripe
// not yet whole, has passed it. Below that neither end keeps anything. A stripe not heard to
// be whole, with nothing on its way, is sent one more repair, which draws a report.

const (
	// A stripe is as many packets as go in a round trip, stripeMin at least
	// and stripeMax at most. What a stripe is sent beyond its need is the
	// margin that makes it sure, and the margin is by the count: of 64
	// packets on a path losing a fifth it is 3 % of the bytes at best, of
	// 256 half that, of 1024 a fifth -- and making and solving for the
	// repairs costs by the count as well, for each byte: a stripe of 256
	// packets a third lost takes 3 ms to make repairs for and 7 ms to
	// rebuild, for each megabyte, on a processor that does the field
	// arithmetic 64 bytes at a time, and ten times that on one that does 16.
	// A round trip's worth, so that a stripe is closed, and its repairs on
	// their way, before the loss of its first packets is known anyway.
	stripeMin = 64
	stripeMax = 256
	// maxStripeSpan: packet numbers a stripe may spread over (repairs of
	// others go between its packets); the receiver looks through as
	// many to gather it.
	maxStripeSpan = 4 * stripeMax
	stripeQuiet   = 2 * time.Millisecond // the silence that closes the open stripe
	sure          = 0.97                 // the chance that the repairs on their way suffice, when it is made sure
	doubt         = 1 - sure             // the chance below which they are taken not to
	// A stripe of no more than small bytes -- a request, a keystroke -- is
	// made certain instead: the repairs that take it from sure to certain
	// are a few dozen bytes, and what a request lost costs is a timeout
	// before its response begins. (Made sure only, on a path losing a
	// fifth, one request in fifty was lost with its repairs, and waited
	// 350 ms and more for a probe timeout: half of the responses that took
	// a second trip.) So is a message of a few packets beside a download, and what
	// there is at the end of all there is to send, once the rest has gone (certainty).
	small   = 512
	certain = 0.999
	// wholeFrom is the loss above which stripes are coded whole. The room their packets leave
	// for that is a sixtieth of them.
	wholeFrom = 0.005
	maxLoss   = 0.8 // the share of packets lost that repairs are sized for, at most
	// repairHeader is the most a repair takes besides its symbol: frame
	// type, first packet, span, count, seed, length.
	repairHeader = 1 + 10 + 2 + 2 + 4 + 3
	reportRepeat = 3  // reports that go, by themselves if need be, when a stripe becomes whole
	reportMost   = 16 // and the most that go for anything a report says
	// A client with every stripe whole and nothing sent since to say so sends a
	// ping after markDelay or twice that, for the watermark in it: a server keeps
	// the last packets of an upload until it hears they are done with, which on a
	// connection that then falls idle would be never. Not for fewer than
	// markLeast. And what a client keeps of a server's is one stripe at the most,
	// of one connection: that waits for what comes next.
	markDelay   = time.Second
	markLeast   = 32
	maxRecvSpan = 1 << 18 // packet numbers above the watermark a receiver keeps track of
	maxRecvSets = 1 << 12 // stripes it holds repairs of at once
)

// bulk is the chance to which a stripe is supplied ahead of loss while the
// sender has more to send than the path carries: as likely as not, the
// repairs the path's loss will have made necessary anyway. Measured on a
// path of 100 Mbit/s and 160 ms losing one to three packets in ten
// (TestLossGrid, which is what varies it): the rate read is what it is with
// no repairs ahead at all, 91 to 96 Mbit/s, and the far end holds half as
// much behind holes, 2 to 3 MB for 4 to 5. At nine chances in ten it holds
// half as much again and reads 5 Mbit/s less.
var bulk = 0.5

// lossShare is the share of packets lost lately, whatever lost them, by which repairs are
// sized: over all of them until there have been lossSpan, then over about the last lossSpan.
// The mean of what has been seen is the estimate while that is little, for a first response of
// fifty packets says what a path loses, and one that moved a 512th of the way with each did not.
//
// And it follows a path that changes, which such a share by itself takes 512 packets to do: the
// last 64 are counted by themselves, and when the long share makes as many lost as theirs, or
// a count further from it, less likely than cc.LossAlarm, it starts again from theirs, and once
// more 64 packets on, when all 64 are of the path as it has become. The question is asked after
// every packet, so the chance has to be small: at three standard errors it was answered yes
// several times a second on a path losing 2 %. At one window in two thousand a path that begins
// to lose a fifth after losing nothing is seen at its third loss.
type lossShare struct {
	share  float64
	seen   int    // packets it rests on, up to lossSpan
	recent uint64 // the last 64 packets, a bit set for each lost
	filled int    // how many of those bits are of packets, up to 64
	settle int    // packets until the share starts again from the last 64, after a change was seen
	uneven uneven
}

// uneven is how much the share lost of one run of 64 packets differs from that of the
// next, beyond what chance makes of it. Paths lose in spells: of one losing a sixth a page
// may meet with twice that, or nothing, and repairs for a sixth left every second page a
// round trip short. It is taken of what the path itself loses (cc.View.OwnLost).
type uneven struct {
	n, lost float64 // of the run under way
	runs    float64
	mean, v float64
}

const unevenRuns = 64 // that it is taken over

func (u *uneven) fates(n, lost float64) {
	for n > 0 {
		part := min((lossRecent-u.n)/n, 1)
		u.n, u.lost, n, lost = u.n+n*part, u.lost+lost*part, n*(1-part), lost*(1-part)
		if part == 1 && u.n < lossRecent {
			return
		}
		u.runs = min(u.runs+1, unevenRuns)
		x, a := u.lost/lossRecent-u.mean, 1/u.runs
		u.mean += a * x
		u.v = (1 - a) * (u.v + a*x*x)
		u.n, u.lost = 0, 0
	}
}

// by is one standard deviation of it.
func (u *uneven) by() float64 {
	if u.runs < 4 {
		return 0
	}
	return math.Sqrt(max(u.v-u.mean*(1-u.mean)/lossRecent, 0))
}

const (
	lossSpan   = 512 // packets the share is taken over
	lossRecent = 64  // the last packets, counted by themselves to see the path change
	lossHint   = 64  // packets a remembered loss counts for
)

// fates counts n packets of which so many were lost: a report settles them
// together, and says how many are missing, not which.
func (l *lossShare) fates(n, lost int) {
	for i := 0; i < n; i++ {
		// spread through the others, as a path's losses are
		l.fate(lost > 0 && (i+1)*lost/n > i*lost/n)
	}
}

func (l *lossShare) fate(lost bool) {
	x := 0.0
	if lost {
		x = 1
	}
	if l.seen < lossSpan {
		l.seen++
	}
	l.share += (x - l.share) / float64(l.seen)
	l.recent <<= 1
	if lost {
		l.recent |= 1
	}
	if l.filled < lossRecent {
		l.filled++
	}
	if l.filled < lossRecent {
		return
	}
	k := bits.OnesCount64(l.recent)
	if l.settle > 0 {
		if l.settle--; l.settle == 0 {
			l.share, l.seen = float64(k)/lossRecent, lossRecent
		}
		return
	}
	if l.seen <= lossRecent {
		return
	}
	// How likely the long share makes this many lost, or a count further
	// from it, of 64. A share of none or all would make any other count
	// impossible: it is held a packet in the span from either.
	p := min(max(l.share, 1.0/lossSpan), 1-1.0/lossSpan)
	if cc.TooFew(lossRecent, k, p) || cc.TooMany(lossRecent, k, p) {
		l.share, l.seen, l.settle = float64(k)/lossRecent, lossRecent, lossRecent
	}
}

// remember starts the share from what an earlier connection over the path
// saw, as much as lossHint packets of this one's would say: its first
// response is then protected as the path calls for, and what this connection
// sees takes over within a response or two.
func (l *lossShare) remember(loss float64) {
	if loss > 0 && l.seen == 0 {
		l.share, l.seen = min(loss, 1), lossHint
	}
}

// sized is the share repairs are sized for: the share as measured, and with
// margin what its measurement may be off by, one standard error of a share
// taken over that many packets.
//
// The share over 512 packets of a path losing a fifth reads 18 % as often
// as 22 %. Sized for 18 %, the repairs of a response that are to suffice 97
// times in 100 suffice 92 times: measured so, one response in fourteen
// waited a round trip for more. The margin is for where that wait is a
// response's: the stripes supplied because the sender stopped, and the small
// ones. Behind more data a stripe that falls short is supplied again within
// the round trip, and the margin on every one of them is bytes that go in
// place of data.
//
// What is made certain (surely) has more: twice what the loss of one run of packets
// differs by from the next's (uneven). A round trip more is what somebody would wait, and
// these are bytes.
func (l *lossShare) sized(margin, surely bool) float64 {
	p := l.share
	if margin && l.seen > 0 && p > 0 && p < 1 {
		p += math.Sqrt(p * (1 - p) / float64(l.seen))
	}
	if surely {
		p += 2 * l.uneven.by()
	}
	return min(p, maxLoss)
}

// sizing is the loss repairs are sized by: the path's, as its account has
// counted what became of this end's datagrams. Until it has counted any, the
// way back's, as this end has counted the peer's packets: a way never
// counted loses as the other does.
//
// An end that listens says little, and what it says is how far its reader
// has read, which the peer waits on. Its account, which had counted nothing,
// sized those for a path that loses nothing: on one losing 60 % each went
// alone, the first five were all lost one time in thirteen, and the peer
// stood at the end of its first window until a probe timeout said so.
func (c *Conn) sizing(l *lane) *lossShare {
	if a := &c.arr; l.loss.seen == 0 && a.passed > 0 {
		c.back = lossShare{share: float64(a.gone) / float64(a.passed), seen: int(min(a.passed, lossSpan))}
		return &c.back
	}
	return &l.loss
}

// ---- the sender ----

// stripe is the sender's record of one. The connection's goroutine owns it.
type stripe struct {
	first   uint64        // its first packet's number
	on      *lane         // the path its packets go on, one behind another
	span    uint64        // its last packet's number, less that
	k       int           // how many packets it has
	members []*sentPacket // its packets, in order: a packet's place here is its index
	size    int           // their bytes
	reps    []*sentPacket // its repairs, in order
	heard   int           // how many of its packets, from the first, are known to be at the far end
	closed  bool          // no more packets join it
	done    bool          // whole at the far end, or nothing more to be done for it
	touched bool          // something about it changed since it was last reviewed

	block *fec.Block   // its packets laid out for coding, once a repair is wanted
	nextR int          // the next repair's index
	ready []fec.Repair // repairs made ahead of their sending, the next first

	fly    int // packets of it on their way: numbered at or above the settled mark of the report that last spoke of it
	must   int // packets of it with something that has to arrive
	repFly int // repairs on their way, likewise
	// What the far end last said it holds of it (stripeCount): so many of
	// its packets, so many repairs. The sender does not ask which packets:
	// the stripe is short of symbols, whichever are missing.
	got    int
	repGot int

	// What it is being supplied to: repairs go until those on their way make
	// it whole with chance aim -- counting, with ahead, the packets of it
	// still on their way as lost as often as the path loses packets -- by
	// the loss measured when each repair goes, not when the need was seen.
	// (Counted out when the need was seen, the repairs for what a start
	// through a limiter had lost -- thousands of packets, at a measured loss
	// of three in four -- were still going seconds later at four to each
	// symbol missing, on a path that by then lost one packet in twenty.)
	aim    float64
	mBytes int  // sum of members' packet sizes, including reports but not Overhead
	poke   int  // repairs to go whatever the chances: to prompt the peer, or as probes
	queued bool // in the connection's queue of stripes to supply
	tail   bool // supplied when the sender stopped: its repairs are not held to the window
	ahead  bool
	uncut  bool // its packets are coded whole, not in halves: a repair has room for the longest

	brief   bool      // holds datagrams (brief.go), and the rest is for those
	began   time.Time // when its first packet, its sop, went
	longest int       // its longest packet
	rBytes  int       // sum of the sizes charged to repairs, without Overhead
	rideBy  time.Time // until then its repairs go in a download's packets, if there is one
	crowded bool      // the path has no room to make certain of it
	sooner  bool      // holds data of a stream let go before one that had sent more lately (Conn.fill)
	beside  bool      // and nothing of the download's (Conn.waited). It is of one kind with those of datagrams, and may hold some: the far end takes two open stripes on a path, one of each kind

	burst bool // of what follows a rest: its repairs go as fast as that does
}

// settled says nothing more is to be done for a stripe: all that has to
// arrive has, and of the rest -- datagrams, which are not asked for again --
// what was lost has no repairs coming that might still rebuild it.
func (s *stripe) settled() bool {
	if !s.closed || s.fly > 0 {
		return false
	}
	if s.missing() == 0 {
		return true
	}
	return s.must == 0 && s.repFly == 0 && s.aim == 0 && s.poke == 0
}

// missing is how many of a stripe's packets are neither at the far end nor
// on their way.
func (s *stripe) missing() int { return max(s.k-s.fly-s.got, 0) }

// need is how many symbols a stripe is short of, if what is on its way of
// its packets arrives: two for each packet missing, less the repairs there.
func (s *stripe) need() int {
	return s.cut()*s.missing() - s.repGot
}

// cut is how many symbols each of its packets is coded as, and so how many a
// lost one takes to rebuild.
func (s *stripe) cut() int {
	if s.uncut {
		return 1
	}
	return 2
}

// watermark is the number of the first packet of the oldest stripe still to
// be kept, or pn, the packet being built, when there is none.
func (c *Conn) watermark(pn uint64) uint64 {
	i := 0
	for i < len(c.stripes) && c.stripes[i].done {
		c.stripes[i] = nil
		i++
	}
	c.stripes = c.stripes[i:]
	w := pn
	if len(c.stripes) > 0 {
		w = c.stripes[0].first
	}
	return w
}

// markHeard notes that a packet carrying the watermark w has arrived: the
// far end has heard it. (That a packet carrying it was sent is not enough:
// it may have been lost.)
func (c *Conn) markHeard(w uint64) {
	c.peerMark = max(c.peerMark, w)
}

// markTimer sends the ping that tells the far end all is done with, when
// nothing it has acknowledged has.
func (c *Conn) markTimer(now time.Time) {
	if c.markDue.IsZero() || now.Before(c.markDue) {
		return
	}
	c.markDue = time.Time{}
	c.pingDue = c.pingDue || c.unmarked()
}

// unmarked says that the far end keeps packets that nothing more is to be done for, and
// enough of them to be told.
func (c *Conn) unmarked() bool {
	return c.cfg.Client && c.live == 0 && c.lastMember >= c.peerMark+markLeast
}

// stripeFor is the stripe the packet about to be built, if it carries
// anything, will be of, and its index there: the open stripe, or a new one.
func (c *Conn) stripeFor(pn uint64, brief bool, now time.Time) (*stripe, int) {
	s := c.open
	if brief || c.beside {
		s = c.openBrief
	}
	if s != nil && (pn-s.first >= maxStripeSpan || len(s.members) >= stripeMax || s.on != c.lane) {
		c.openClose(s, now)
		s = nil
	}
	if s == nil {
		return nil, 0
	}
	return s, len(s.members)
}

// member says whether a packet with these frames is of a stripe, and whether
// something in it has to arrive: one that carries nothing but a ping is of
// none, and datagrams need not arrive.
func member(frames []sentFrame) (is, must bool) {
	for _, f := range frames {
		if f.typ != fPing && f.typ != fRepair {
			is = true
			must = must || f.typ != fDatagram
		}
	}
	return is, must
}

// stripeAdd puts a packet just built, b from own on, in the stripe stripeFor
// gave for it, opening one if there was none.
func (c *Conn) stripeAdd(s *stripe, p *sentPacket, b []byte, own int, must, brief bool) {
	if s == nil {
		s = &stripe{first: p.pn, on: c.lane, brief: brief, began: p.at}
		c.stripes = append(c.stripes, s)
		if brief {
			c.briefs = append(c.briefs, s)
		}
		if brief || c.beside {
			c.openBrief = s
		} else {
			c.open = s
		}
		c.live++
	}
	c.lastMember = p.pn
	s.sooner = s.sooner || c.sooner
	s.brief, s.beside = s.brief || brief, s.beside || c.beside
	p.st, p.b, p.own, p.must = s, b, own, must
	s.members = append(s.members, p)
	s.mBytes += p.size
	s.k = len(s.members)
	s.span = p.pn - s.first
	s.size += len(b) - own
	s.fly++
	if must {
		s.must++
	}
	s.burst = s.burst || c.haste.on && !c.haste.over
	if brief {
		c.briefDue = c.briefEnd(s, p.at)
		c.briefOut += p.size + c.cfg.Overhead
		return
	}
	if s.beside {
		// It closes when the sender has no more of it, and is open for an eighth of a
		// round trip at most: with more to go, what is lost does not wait for the last.
		due := s.began.Add(c.pv.SRTT / 8)
		if quiet := p.at.Add(stripeQuiet); quiet.Before(due) {
			due = quiet
		}
		if !s.brief || due.Before(c.briefDue) {
			c.briefDue = due
		}
	}
	c.quietDue, c.quietDone = time.Time{}, false // the sender is not silent
}

// stripeSize is how many packets a stripe is closed at: those of a round
// trip at the rate the path carries, within stripeMin and stripeMax.
func (c *Conn) stripeSize() int {
	return min(max(c.pv.BDP/c.pv.MSS, stripeMin), stripeMax)
}

// stripeFull closes the open stripe when it has its count of packets, or
// the next packet's number falls outside its span, so that its repairs
// follow its last packet.
func (c *Conn) stripeFull(now time.Time) {
	for _, s := range [...]*stripe{c.open, c.openBrief} {
		if s == nil {
			continue
		}
		most := c.stripeSize()
		if s.brief {
			most = stripeMax
		}
		if len(s.members) >= most || c.pn+1-s.first >= maxStripeSpan {
			c.openClose(s, now)
		}
	}
}

// openClose closes an open stripe, and has it supplied as one of its kind is.
func (c *Conn) openClose(s *stripe, now time.Time) {
	switch {
	case s.brief:
		c.briefClose(now)
	case s.beside:
		if s.size <= len(s.members)*c.cfg.MaxPacket()/4 {
			s.rideBy = now.Add(briefSpan)
		}
		s.tail = true
		c.stripeClose(s, now, s.sure())
	default:
		c.stripeClose(s, now, c.aheadConf(s))
	}
}

// aheadConf is the chance to which a stripe closing now is supplied ahead of
// loss: sure when the sender has less to send than the path carries, and when
// it holds what somebody waits for by itself (sooner): a download has the next
// stripe to go on with while what is lost of this one is asked for, and a page
// has not.
func (c *Conn) aheadConf(s *stripe) float64 {
	if c.limited || s.sooner {
		return sure
	}
	return bulk
}

// whole says whether packets are to leave room for the header of a repair that is as long as
// they are, so that their stripes can be coded whole. Coded in halves a repair is half a
// packet: twice as many packets and equations for the same bytes. On one processor a
// download went a fifth faster whole at 5 % lost, and two fifths at 20 %. But where a path
// lets nothing so long through, halves of what it lost still get there: whole is for a path
// that is known to pass it; and the room is not given away where next to nothing is lost.
func (c *Conn) whole(l *lane) bool {
	most := c.cfg.MaxPacket()
	return l.loss.share > wholeFrom && (l.pv.Drops == 0 || most+c.cfg.Overhead < l.pv.Drops) && l.pv.Passes >= most*15/16 && c.reads312()
}

// fits says whether a repair of a stripe coded whole can go, and may get there, by any
// path: with two probe timeouts in a row, for all that is known nothing so long does.
func (c *Conn) fits(s *stripe) bool {
	n := c.headLen + repairHead(s.first, c.shorts) + s.longest
	for _, l := range c.lanes {
		if l.here && l.pv.Drops != 0 && n+c.cfg.Overhead >= l.pv.Drops {
			return false
		}
	}
	return n <= c.cfg.MaxPacket() && c.ptoCount < 2
}

// halve has a stripe that was coded whole coded in halves from here on: the path takes
// packets as long as its repairs no longer. Those the far end has it lets go of when the
// first of the others comes.
func (c *Conn) halve(s *stripe) {
	if s.block != nil && s.block.Copied() {
		for i, p := range s.members {
			p.b, p.own = s.block.Source(i), 0
		}
	}
	s.uncut, s.block, s.ready, s.repGot = false, nil, nil, 0
	s.reps, s.repFly, s.rBytes = nil, 0, 0
}

// stripeClose closes a stripe and, with conf above zero, supplies it ahead
// of loss.
func (c *Conn) stripeClose(s *stripe, now time.Time, conf float64) {
	if s.closed {
		return
	}
	s.closed = true
	if !s.brief {
		for _, p := range s.members {
			s.longest = max(s.longest, len(p.b)-p.own)
		}
		if !s.beside { // else in halves: the far end takes no change of that for them (halve)
			s.uncut = s.longest > c.cfg.MaxPacket()/2 && c.whole(s.on) && c.fits(s)
			c.lastWhole = s.uncut
		}
	}
	c.stripesClosed++
	c.stripePackets += uint64(len(s.members))
	if s.on.open == s {
		s.on.open = nil
	}
	if c.openBrief == s {
		c.openBrief, c.briefDue = nil, time.Time{}
	}
	if conf > 0 {
		c.stripeAhead(s, conf)
	}
	c.touch(s)
}

// stripeAhead has a stripe supplied ahead of loss: with the repairs that make
// it whole with chance conf when the packets of it still on their way are
// lost as often as the path loses packets.
func (c *Conn) stripeAhead(s *stripe, conf float64) {
	if !c.cfg.TailRepair || s.done || s.got == s.k {
		return
	}
	c.stripeAim(s, conf, true)
}

// stripeAim has a stripe supplied to the chance conf, if it is not being
// supplied to as much already.
func (c *Conn) stripeAim(s *stripe, conf float64, ahead bool) {
	if conf > s.aim {
		s.aim = conf
		s.ahead = s.ahead || ahead
	} else if !ahead || s.ahead {
		return
	} else {
		s.ahead = true
	}
	c.stripeQueue(s)
}

// stripeQueue puts a stripe among those to supply. Those of datagrams come first,
// then those that hold what somebody waits for, and in each kind the oldest: the far
// end waits behind that.
func (c *Conn) stripeQueue(s *stripe) {
	if s.queued || s.done {
		return
	}
	s.queued = true
	i := sort.Search(len(c.supply), func(i int) bool {
		o := c.supply[i]
		if o.brief != s.brief {
			return s.brief
		}
		if o.waited() != s.waited() {
			return s.waited()
		}
		return o.first > s.first
	})
	c.supply = append(c.supply, nil)
	copy(c.supply[i+1:], c.supply[i:])
	c.supply[i] = s
}

// waited says that somebody waits for what a stripe holds, by itself.
func (s *stripe) waited() bool { return s.brief || s.sooner || s.size <= small }

// stripeWants says whether a stripe is to be sent a repair now: by the loss
// as it is measured now, never more on their way than four to each of its
// packets, twice what rebuilds all of them.
func (c *Conn) stripeWants(s *stripe) bool {
	if s.done {
		return false
	}
	if s.brief && s.uncut && s.longest+2*repairHeader > c.cfg.MaxPacket() {
		c.giveUp(s) // packets have become smaller since: no repair of it fits one
		return false
	}
	if !s.brief && s.uncut && !c.fits(s) {
		c.halve(s)
	}
	if c.stripeGrants(s, s.poke, s.repFly) {
		return true
	}
	s.aim, s.ahead = 0, false
	return false
}

// stripeGrants says whether a stripe with poke repairs to go whatever the
// chances and fly on their way is to be sent one more (stripeWants).
func (c *Conn) stripeGrants(s *stripe, poke, fly int) bool {
	if poke > 0 {
		return true
	}
	if s.aim > 0 && fly < 2*s.cut()*len(s.members)+8 {
		srcs := 0
		if s.ahead {
			srcs = s.fly
		}
		p := c.sizing(s.on).sized(s.tail || s.size <= small, s.aim >= certain)
		if s.burst && s.aim >= certain {
			// All of a burst may meet with one spell: it is made certain for the worst
			// that any lately did.
			p = min(max(p, s.on.haste.worst()), maxLoss)
		}
		if s.aim < sure && s.on.pv.LossKnown {
			// As likely as not, the repairs the path's loss will make
			// necessary: the loss the path has whatever is sent, as the rate
			// control tells it from what its own probing overflows. Sized by
			// all that is lost, a path that loses nothing of itself got a
			// repair or two behind every stripe for the packets its queue
			// drops once in each cycle of probing, 1.3 % of the rate.
			p = min(p, s.on.pv.LossBelow)
		}
		if s.brief {
			p = max(p, s.on.spells.share())
			return c.odds.coveredSpells(p, max(p, min(c.lostAgain, maxLoss)), s.cut(), s.need(), srcs, fly) < s.aim
		}
		if c.odds.coveredCut(p, s.cut(), s.need(), srcs, fly) < s.aim {
			return true
		}
	}
	return false
}

// stripeDue is how many repairs in a row a stripe is to be sent as things
// stand, each counted on its way as it goes: at least one, and no more than
// are best made at once (fec.Together).
func (c *Conn) stripeDue(s *stripe) int {
	n := 1
	for n < fec.Together() && c.stripeGrants(s, s.poke-n, s.repFly+n) {
		n++
	}
	return n
}

func (c *Conn) touch(s *stripe) {
	if !s.touched && !s.done {
		s.touched = true
		c.touched = append(c.touched, s)
	}
}

// stripesReview supplies the stripes that what just arrived, or a timer, has
// left in doubt, and lets go of those that are whole.
func (c *Conn) stripesReview(now time.Time) {
	for i := 0; i < len(c.touched); i++ { // a review may touch others
		s := c.touched[i]
		s.touched = false
		c.stripeReview(s, now)
	}
	c.touched = c.touched[:0]
}

func (c *Conn) stripeReview(s *stripe, now time.Time) {
	if s.done {
		return
	}
	if s.settled() {
		c.stripeDone(s)
		if c.unmarked() {
			c.markDue = now.Add(markDelay + mrand.N(markDelay))
		}
		return
	}
	if s.must == 0 || s.missing() == 0 {
		return // nothing that has to arrive is known missing
	}
	if !s.closed {
		c.stripeClose(s, now, 0) // it needs repairs: they are made of a stripe that is closed
	}
	need := s.need()
	if need <= 0 {
		// The peer has acknowledged repairs enough to rebuild what is
		// missing, and has not said that it did: its reports were lost, or
		// the repairs were not all independent. With nothing more on its way
		// to prompt it, one more repair does.
		if s.repFly == 0 && s.fly == 0 && s.aim == 0 && s.poke == 0 {
			s.poke = 1
			c.stripeQueue(s)
		}
		return
	}
	if conf := s.sure(); s.aim < conf && c.odds.covered(c.sizing(s.on).sized(false, false), need, 0, s.repFly) < 1-conf {
		c.stripeAim(s, conf, false)
	}
}

// sure is the chance to which a stripe is supplied when it is made sure of.
func (s *stripe) sure() float64 {
	if (s.brief || s.beside || s.size <= small || s.sooner && len(s.members) <= atOnce) && !s.crowded {
		return certain
	}
	return sure
}

// stripeDone lets go of a stripe. Repairs of it still on their way no longer
// matter, arrive or not: they leave the count of what is in flight now.
// Left there, one lost behind everything else -- the last packet of a
// response, one time in five on a path losing a fifth -- stayed in flight
// with nothing after it to show it lost, until a probe timeout sent a ping
// to find out; and a response that began meanwhile was not taken for a burst
// after a pause.
func (c *Conn) stripeDone(s *stripe) {
	s.done = true
	c.live--
	s.aim, s.poke = 0, 0
	c.stripeFree(s)
	s.members, s.reps, s.block, s.ready = nil, nil, nil, nil
}

// stripeFree lets go of a stripe's packets: it is done with, or its block has
// their bytes. The last of them may still wait for the turn's batch.
func (c *Conn) stripeFree(s *stripe) {
	for _, p := range s.members {
		if p.b != nil {
			c.out.freed = append(c.out.freed, p.b)
			p.b = nil
		}
	}
}

// stripeOwing is the first stripe in line to be sent a repair now, if any: with a path,
// of those whose packets went by it, or by one that is gone.
func (c *Conn) stripeOwing(l *lane) *stripe {
	for i := 0; i < len(c.supply); {
		s := c.supply[i]
		if l != nil && s.on != l && s.on.here {
			i++
			continue
		}
		if c.stripeWants(s) {
			return s
		}
		s.queued = false
		c.behindTail = c.behindTail || s.tail
		c.supply = slices.Delete(c.supply, i, i+1)
		c.touch(s) // supplied: it may have nothing more to wait for
	}
	return nil
}

// stripeProbe is the oldest stripe with something that has to arrive still
// out, for a probe timeout to send repairs of: where a probe used to repeat
// the oldest data, it now carries what would rebuild that and its neighbours
// alike.
//
// Nothing has come back, so nothing is known lost: the stripe is sent what
// makes sure of one packet -- its two symbols twice over, as the two probes
// that each repeated the data were, and more where the path's loss calls for
// more. The probes the timeout sends at once are the first of them. (One
// repair to a probe, two probes: a request of one packet, lost, was rebuilt
// only if both arrived, and on a path losing a tenth waited a second timeout
// one time in five -- a second and more for a response that takes 280 ms.)
func (c *Conn) stripeProbe(now time.Time) *stripe {
	for _, s := range c.stripes {
		if s.done || s.must == 0 || s.got == s.k {
			continue
		}
		if !s.closed {
			c.stripeClose(s, now, 0)
		}
		if s.uncut && !s.brief && !c.fits(s) {
			c.halve(s)
		}
		if s.poke == 0 {
			s.poke = 2 * s.cut()
			for p := c.sizing(s.on).sized(true, s.sure() >= certain); s.poke < 16 && c.odds.covered(p, s.cut(), 0, s.poke) < s.sure(); {
				s.poke++
			}
		}
		c.stripeQueue(s)
		return s
	}
	return nil
}

// stripeRepair makes the next repair of a stripe, the nth.
func (c *Conn) stripeRepair(s *stripe) (nth int, sym []byte) {
	if s.block == nil {
		src := make([][]byte, 0, 2*len(s.members))
		for _, p := range s.members {
			b := p.b[p.own:]
			if s.uncut {
				src = append(src, b)
				continue
			}
			h := (len(b) + 1) / 2
			src = append(src, b[:h], b[h:])
		}
		s.block = fec.NewBlock(src)
		if s.block.Copied() {
			c.stripeFree(s)
		}
		c.repaired++
	}
	if len(s.ready) == 0 {
		s.ready = s.block.Repairs(s.nextR, c.stripeDue(s))
	}
	nth, sym = s.nextR, s.ready[0].Coded
	s.ready = s.ready[1:]
	s.nextR++
	return nth, sym
}

// quiet notes that the sender has stopped: it has nothing more to send for
// now, or, with held, the window holds back what it has.
func (c *Conn) quiet(now time.Time, held bool) {
	if c.quietDone || len(c.stripes) == 0 {
		return
	}
	if c.quietDue.IsZero() {
		c.quietDue, c.quietHeld = now.Add(stripeQuiet), held
	} else if !held {
		c.quietHeld = false
	}
}

// quietTimer acts on a stop that has lasted: the open stripe closes, and
// what closes it decides what is sent behind it.
//
// With nothing more to send, every stripe not yet whole is made sure of:
// while data flowed, what a stripe fell short by would have been found out
// behind more data; now it would be the end of a response waiting a round
// trip.
//
// With the window holding the sender back, the stripe just closed gets what
// any stripe gets at closing. The sender will wait for acknowledgements
// either way, and with nothing behind its last packets their loss shows only
// when the next flight is acknowledged: of a first flight of ten on a path
// losing a tenth, the last one or two lost cost a response its third round
// trip, one time in five.
func (c *Conn) quietTimer(now time.Time) {
	c.each(func() { c.quietLane(now) })
}

func (c *Conn) quietLane(now time.Time) {
	if c.quietDue.IsZero() || now.Before(c.quietDue) {
		return
	}
	c.quietDue, c.quietDone = time.Time{}, true
	open := c.open
	if open != nil {
		c.stripeClose(open, now, 0)
	}
	if !c.quietHeld {
		c.haste.end(&c.pv)
	}
	if c.quietHeld {
		if open != nil {
			c.stripeAhead(open, c.aheadConf(open))
			open.tail = true
		}
		return
	}
	c.certify = true
	for _, s := range c.stripes {
		if !s.done && s.closed && s.on == c.lane {
			c.stripeAhead(s, s.sure())
			s.tail = true
			c.touch(s)
		}
	}
}

// certainty has the stripes that were made sure of at the end of what there was to send
// made certain, once all of that has gone and still nothing follows: the repairs go in
// place of nothing, and for want of one a response in fifty came a round trip late. (Made
// certain one by one, the oldest's last repairs, needed one time in thirty, went before
// those that the latest was not whole without.)
func (c *Conn) certainty() (any bool) {
	if !c.certify {
		return false
	}
	c.certify = false
	for _, s := range c.stripes {
		if s.tail && !s.done && !s.crowded {
			c.stripeAhead(s, certain)
			any = true
		}
	}
	return any
}

// ---- how many repairs ----

// odds is room for the rows covered works with, once a packet on a path that
// loses.
type odds struct{ reps, srcs []float64 }

// covered is the chance that a stripe short of need symbols gets them from
// what is on its way: reps repairs, a symbol each, and srcs of its own
// packets, each of which leaves it two symbols shorter if it is lost. Each is
// lost with chance p.
func (o *odds) covered(p float64, need, srcs, reps int) float64 {
	return o.coveredCut(p, 2, need, srcs, reps)
}

// coveredCut is covered where each packet is cut symbols.
func (o *odds) coveredCut(p float64, cut, need, srcs, reps int) float64 {
	if cut == 1 { // a packet that arrives is worth what a repair that does is: they are counted as one
		need, srcs, reps = need+srcs, 0, reps+srcs
	}
	if p <= 0 {
		if reps >= need {
			return 1
		}
		return 0
	}
	if srcs == 0 {
		return cc.AtLeast(reps, need, 1-p)
	}
	if reps < need {
		return 0
	}
	// atLeast[m]: the chance that m or more of the repairs arrive.
	o.reps = cc.BinomRow(o.reps, reps, 1-p)
	atLeast := o.reps
	sum := 0.0
	for m := reps; m >= 0; m-- {
		sum += atLeast[m]
		atLeast[m] = sum
	}
	at := func(m int) float64 {
		if m <= 0 {
			return 1
		}
		if m > reps {
			return 0
		}
		return atLeast[m]
	}
	chance := 0.0
	o.srcs = cc.BinomRow(o.srcs, srcs, p)
	for y, py := range o.srcs { // y of the packets on their way lost
		if need+cut*y > reps {
			break // more than the repairs can make up
		}
		chance += py * at(need+cut*y)
	}
	return chance
}

// ---- the receiver ----

// recvStore is what a receiver knows of the packets at and above the
// watermark: which have reached it, and the bytes of those a stripe may yet
// be rebuilt with.
type recvStore struct {
	base  uint64 // the watermark
	slots []recvSlot
	held  int // bytes kept
}

type recvSlot struct {
	got   bool
	b     []byte // the packet as it came, while its stripe may want it
	first uint64 // the first packet of the stripe it is of, if it is of one (packets are numbered from 1)
	index int    // and its index there
}

// advance moves the watermark to w and forgets what is below it: the packets
// kept there go to spare.
func (r *recvStore) advance(w uint64, spare *buffers) {
	if w <= r.base {
		return
	}
	n := min(w-r.base, uint64(len(r.slots)))
	for i := range r.slots[:n] {
		r.free(&r.slots[i], spare)
		r.slots[i] = recvSlot{}
	}
	r.slots = r.slots[n:]
	r.base = w
}

// free lets go of the packet a slot keeps.
func (r *recvStore) free(sl *recvSlot, spare *buffers) {
	if sl.b != nil {
		r.held -= len(sl.b)
		spare.put(sl.b)
		sl.b = nil
	}
}

// got says whether packet pn has reached the receiver, arrived or rebuilt.
// Below the watermark every packet that mattered has.
func (r *recvStore) got(pn uint64) bool {
	return pn < r.base || (pn-r.base < uint64(len(r.slots)) && r.slots[pn-r.base].got)
}

// put records packet pn: with first not zero, as packet index of the stripe
// beginning at first, and with its bytes if they are to be kept. It refuses
// one too far above the watermark to keep track of.
func (r *recvStore) put(pn uint64, b []byte, first uint64, index int) bool {
	if pn < r.base {
		return true
	}
	i := pn - r.base
	if i >= maxRecvSpan {
		return false
	}
	for uint64(len(r.slots)) <= i {
		r.slots = append(r.slots, recvSlot{})
	}
	if !r.slots[i].got {
		r.slots[i] = recvSlot{true, b, first, index}
		r.held += len(b)
	}
	return true
}

// slot is what is known of packet pn, or nil: below the watermark, or not
// heard of.
func (r *recvStore) slot(pn uint64) *recvSlot {
	if pn < r.base || pn-r.base >= uint64(len(r.slots)) {
		return nil
	}
	return &r.slots[pn-r.base]
}

// recvSet is the repairs a receiver holds of a stripe not yet whole.
// recvSet is what the receiver knows of one stripe that it has something
// of: how many of its packets, and its repairs. How many packets it has in
// all, and how far it spans, the repairs say: until one has come they are
// not known (k is 0).
type recvSet struct {
	brief       bool
	uncut       bool // its packets are coded whole
	first, span uint64
	k, e        int
	got         int   // packets of it that arrived
	next        int   // the index after the highest of them
	path        uint8 // which they came by
	whole       bool  // every packet of it is here: arrived or rebuilt
	repairs     []recvRepair
}

type recvRepair struct {
	seed  uint32
	coded []byte
}

// recvAdvance takes a watermark the peer sent.
func (c *Conn) recvAdvance(w uint64) {
	if w <= c.store.base {
		return
	}
	c.store.advance(w, &c.spare)
	i := 0
	for i < len(c.sets) && c.sets[i].first < w {
		c.sets[i] = nil
		i++
	}
	c.sets = c.sets[i:]
}

// setsBelow forgets the stripes that are whole for having no packet
// missing: a stripe's packets are all numbered below the first of the
// stripe after it on the same path, so once every number below that is here,
// it is whole, and the report says so by its next alone.
func (c *Conn) setsBelow(next uint64) {
	var after [2]uint32 // the paths by which a later stripe of the kind has begun by next, a bit each
	n := sort.Search(len(c.sets), func(i int) bool { return c.sets[i].first > next })
	w := n
	for i := n - 1; i >= 0; i-- {
		s := c.sets[i]
		k := 0
		if s.brief {
			k = 1
		}
		if s.next == 0 || after[k]&(1<<s.path) == 0 {
			w--
			c.sets[w] = s
		} else {
			c.setFree(s, next-1)
		}
		if s.next > 0 {
			after[k] |= 1 << s.path
		}
	}
	clear(c.sets[:w])
	c.sets = c.sets[w:]
}

// setFits says whether a packet of the stripe beginning at first, or a
// repair of it, can be taken, last being the packet's number or the
// stripe's last: one that cannot is dropped, unacknowledged, so that the
// sender does not count on it.
func (c *Conn) setFits(first, last uint64) bool {
	if last >= c.store.base+maxRecvSpan {
		return false
	}
	if _, ok := c.findSet(first); ok {
		return true
	}
	return len(c.sets) < maxRecvSets || first < c.sets[0].first
}

// setOf is the set of the stripe beginning at first, begun if need be.
func (c *Conn) setOf(first uint64, brief bool) *recvSet {
	i, ok := c.findSet(first)
	if !ok {
		c.sets = append(c.sets, nil)
		copy(c.sets[i+1:], c.sets[i:])
		c.sets[i] = &recvSet{first: first, brief: brief}
	}
	return c.sets[i]
}

// recvCap is the most bytes of packets a receiver keeps. What stripes not
// yet whole can hold of stream data is bounded by the windows; twice that
// leaves room for what else packets carry. Past it the oldest stripe has
// stood unfinished through everything since, and packets are dropped
// unacknowledged, as a path would, until it is whole.
func (c *Conn) recvCap() int { return int(2*c.cfg.ConnWindow) + 4<<20 }

// findSet is the position of the set beginning at first, or where it goes.
func (c *Conn) findSet(first uint64) (int, bool) {
	i := sort.Search(len(c.sets), func(i int) bool { return c.sets[i].first >= first })
	return i, i < len(c.sets) && c.sets[i].first == first
}

// onRepair takes a repair symbol and rebuilds what it can.
func (c *Conn) onRepair(f *frame, now time.Time) {
	first, span, k := f.off, f.max, int(f.id)
	c.repairsIn++
	c.repairBytes += uint64(len(f.data))
	if first != 0 && first < c.store.base {
		c.repairsLate++ // below the watermark: its stripe was whole long since
	}
	if k < 1 || k > stripeMax || span >= maxStripeSpan || uint64(k) > span+1 || len(f.data) == 0 || first < c.store.base || first == 0 || !c.setFits(first, first+span) {
		return
	}
	// A stripe begun below next was heard of when its first packet came: if
	// nothing is known of it now, it was whole and forgotten (setsBelow).
	if _, ok := c.findSet(first); (!ok && first < c.recvNext()) || (ok && c.setOf(first, f.brief).whole) {
		c.repairsLate++
		if f.brief {
			c.news = true // more of them come: it is told in its own time
		} else {
			c.reportWhole(first) // the sender does not know: tell it again
		}
		return
	}
	set := c.setOf(first, f.brief)
	if set.uncut && !f.uncut && !f.brief {
		set.k, set.repairs = 0, nil // the sender codes it in halves from here on (halve)
	}
	if set.k == 0 {
		set.span, set.k, set.e, set.uncut = span, k, len(f.data), f.uncut
	}
	if set.span != span || set.k != k || len(f.data) != set.e || set.uncut != f.uncut || len(set.repairs) >= 2*k+8 {
		return
	}
	set.repairs = append(set.repairs, recvRepair{f.seed, append([]byte(nil), f.data...)})
	c.setTry(set, now)
}

// gather is the packets of a set that are here, by index, and how many are
// not: each kept packet says which stripe it is of and where in it.
func (c *Conn) gather(set *recvSet) (have [][]byte, missing int) {
	have = make([][]byte, set.k)
	missing = set.k
	for pn := set.first; pn <= set.first+set.span; pn++ {
		if sl := c.store.slot(pn); sl != nil && sl.got && sl.first == set.first && sl.index < set.k && have[sl.index] == nil {
			if sl.b == nil {
				return nil, -1 // here, and not kept: nothing can be rebuilt with it
			}
			have[sl.index] = ownPart(sl.b) // as its stripe has it
			missing--
		}
	}
	return have, missing
}

// setsOnData tries again the set that packet pn, just arrived, is of. A set
// is tried when a repair of it comes, and on one path the repairs come after
// all of its packets. Spread over paths of different delay, they may come
// before packets that were only slower: counted missing, those made the
// repairs too few, and with no repair to come after them nothing tried the
// set again (64 kB responses over four source ports of a real path: 600 ms
// against 290 on one).
func (c *Conn) setsOnData(first uint64, now time.Time) {
	if i, ok := c.findSet(first); ok {
		c.setTry(c.sets[i], now)
	}
}

// setTry rebuilds a set's missing packets if its repairs suffice.
func (c *Conn) setTry(set *recvSet, now time.Time) {
	if set.k == 0 || set.whole {
		return // no repair of it has come, or none is needed
	}
	cut := 2
	if set.uncut {
		cut = 1
	}
	if missing := set.k - set.got; missing > 0 && len(set.repairs) < cut*missing {
		return // wait for more
	}
	have, missing := c.gather(set)
	if missing < 0 {
		return
	}
	if missing == 0 {
		c.repairsOver += uint64(len(set.repairs))
		c.setWhole(set)
		return
	}
	if len(set.repairs) < cut*missing {
		return // wait for more
	}
	halves := make([][]byte, cut*set.k)
	for i, b := range have {
		if b != nil && set.uncut {
			halves[i] = b
		} else if b != nil {
			h := (len(b) + 1) / 2
			halves[2*i], halves[2*i+1] = b[:h], b[h:]
		}
	}
	reps := make([]fec.Repair, len(set.repairs))
	for i, r := range set.repairs {
		reps[i] = fec.Repair{Seed: r.seed, Coded: r.coded}
	}
	rebuilt := make([][]byte, 0, missing)
	ok := fec.Rebuild(halves, reps, set.e, func(i int, piece []byte) { // a packet's come one behind the other
		if i%cut == 0 {
			rebuilt = append(rebuilt, make([]byte, 0, cut*len(piece)))
		}
		b := &rebuilt[len(rebuilt)-1]
		*b = append(*b, piece...)
	})
	if !ok {
		return // the repairs so far were not all independent: the next may complete them
	}
	c.repairsOver += uint64(len(set.repairs) - cut*missing)
	c.setWhole(set)
	for _, b := range rebuilt {
		c.onRebuilt(b, now)
	}
}

// setFree lets go of the packets that are kept of a stripe, none of which is numbered above
// last: nothing is to be rebuilt with them.
func (c *Conn) setFree(set *recvSet, last uint64) {
	for pn := set.first; pn <= min(last, set.first+maxStripeSpan); pn++ {
		if sl := c.store.slot(pn); sl != nil && sl.first == set.first {
			c.store.free(sl, &c.spare)
		}
	}
}

// setWhole lets go of a set that is whole and reports it.
func (c *Conn) setWhole(set *recvSet) {
	c.setFree(set, set.first+set.span)
	rebuilt := set.got < set.k
	set.whole, set.repairs = true, nil
	if !set.brief {
		c.reportWhole(set.first)
	} else if rebuilt {
		c.ackNow, c.news = true, true // once: others follow, and each says it again
	}
}

// reportWhole has the next report go at once: a stripe is whole, or the
// sender has shown that it does not know one to be.
func (c *Conn) reportWhole(uint64) {
	c.tellWhole = reportRepeat
	c.ackNow, c.news = true, true
}

// reportsSent notes that a report went out. Any report says all there is to
// say, and while the sender sends, reports go: one lost is made up for by
// the next. But the last of them is followed by nothing -- a response
// rebuilt at its end, a flight after which the sender waits to hear what
// became of it -- and lost, it leaves the sender to ask, a probe timeout
// later. So what a report says for the first time goes more than once, the
// others by themselves and a little apart: as many times as it takes for
// one to arrive (reportTimes), and three when a stripe has become whole, so
// that one burst of loss does not take them all. Those go whatever arrives
// meanwhile, as they did; the others only while nothing does, and what
// arrives is reported in its own time.
//
// It went once. A sender whose first flight had filled its window, on a
// path losing 70 % each way, heard of it three times in ten, and otherwise
// stood for the half second of a probe timeout, then for one, two and four:
// of 200 such streams eight had not been opened after six seconds.
func (c *Conn) reportsSent(now time.Time) {
	if c.tellAll {
		c.tellAll, c.toldAll = false, now
	}
	if c.news {
		c.news = false
		c.retell = max(c.retell, c.reportTimes())
	}
	c.repeating = false
	c.tellWhole, c.retell = max(c.tellWhole-1, 0), max(c.retell-1, 0)
	if (c.tellWhole > 0 || c.retell > 0) && c.ackDue.IsZero() {
		c.ackDue, c.repeating = now.Add(c.reportGap()), true
	}
}

// reportTimes is how many times a report goes for one of them to arrive as
// surely as a stripe is supplied to: once on a path that loses nothing.
// Said again is all the repair a report has.
func (c *Conn) reportTimes() int {
	p := c.sizing(c.lane).sized(true, false)
	n := 1
	for miss := p; miss > 1-sure && n < reportMost; n++ {
		miss *= p
	}
	return n
}

// reportGap is how far apart the reports that repeat one go when nothing
// else sends one: a sixteenth of a round trip, 2 to 20 ms.
func (c *Conn) reportGap() time.Duration {
	return min(max(c.rtt()/16, 2*time.Millisecond), 20*time.Millisecond)
}
