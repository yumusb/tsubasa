// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/cc"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/news"
)

// Several paths under one session.
//
// A path is one flow on the network: a client's socket and the server's. Routers spread flows
// over parallel links by hashing their addresses, so two paths may cross different links, lose
// differently, and take different times. A packet says in its header which it was sent on, and
// each end measures every path it sends on from the other end's reports (cc.Estimator).
//
// Each end chooses for its own sending, and by the way out alone: a path's loss as the peer
// reports it, and its delay on the way out. The routers of the way back are others, and hash the
// flow anew. Traffic goes round the active paths: the one that loses least, and every other that
// loses within a margin of it and is not much slower. The rest are kept measured with
// keepalives, so that one that improves is seen to, and one that dies.
//
// A session whose client looks for better flows (the relay's explorer) says how many paths may
// carry traffic, and holds one more, a fresh flow on trial. Then the choice is the best few, and
// that one takes the place of one of them only once it has been measured well and is clearly
// better.
const (
	// A path joins the active ones when its loss is within this of the best
	// path's -- two points, or a quarter of the best's own loss if that is more --
	// and stays until it is past twice that. Below the margin the difference is
	// not worth the traffic's reordering; the wider band for leaving keeps a path
	// at the edge from being switched in and out.
	lossMarginAbs = 0.02
	lossMarginRel = 0.25
	// LeastLoss and LeastDelay are the least differences between two paths a
	// session goes from one to the other for (clearlyBetter).
	LeastLoss  = lossMarginAbs / 2
	LeastDelay = 15 * time.Millisecond
	// The delay that a packet lost is set against (lossCost). Flows to one server are
	// of one length but for some milliseconds, and the one that loses less has more of
	// a download: a hundredth more lost is worth fifteen. A way by another node may be
	// hundreds longer, and there it is worth one, which is what it costs: a small
	// request over 60 ms took 0.2 ms longer with a tenth of the packets lost at random,
	// and 2 with six tenths; with them lost in runs of five 2 and 8, and 18 where that
	// was most, at two tenths. What is lost is made good by what is sent with it.
	flowLossCost = 1500 * time.Millisecond
	WayLossCost  = 100 * time.Millisecond

	// A path much slower than the best one would put its share of the packets
	// behind everyone else's. It joins if its shortest round trip is within
	// LeastDelay of the best path's and stays within rttStay.
	rttStay = 25 * time.Millisecond
	// The streams, on one path, go over to one that is quicker by this: a
	// router's choice of way for a flow is often some twenty milliseconds.
	rttMove = 5 * time.Millisecond

	// ReportEvery is how often an end that chooses among its paths wants a
	// report of each.
	ReportEvery = 250 * time.Millisecond
	// A path is dead when the peer has left unanswered as many questions put
	// to it there as chance alone would leave unanswered less often than
	// deadChance (pathSend.need). Beyond lossInMost of either way lost a
	// question says nothing either way.
	deadChance = 1e-6
	lossInMost = 0.75
	// The longest that an answer is taken to need on a path whose round trip was never measured:
	// the handshake's may have the waits for what it sent again in it. And of questions that go
	// one after another each is given a quarter of that at the most, for any of them may still
	// be answered: 48 given three times what the handshake took were minutes, in which a session
	// that was lost as soon as it was made was not known to be.
	unmeasured = time.Second

	// How often a path that carries none of the traffic is sent a keepalive: while
	// the link is carrying traffic, so that its loss is known when it is wanted;
	// when it is not; and how often a dead path is asked whether it lives. Each is
	// sooner or later than that by up to a half, for each path by itself: flows that
	// tick together are nobody else's.
	probeBusy = 100 * time.Millisecond
	probeIdle = 5 * time.Second
	probeDead = time.Second
	// A path not measured yet is sent them faster, so that it is, in a second or
	// two rather than ten.
	probeNew = 10 * time.Millisecond
	// And no more than one for so many datagrams that cross the link: there is nothing to
	// choose paths for in a request and its answer.
	probeWorth = 4
	// What is due within this goes now, with what else does.
	probeSlack = 3 * time.Millisecond
	// A translator keeps a flow that is quiet for 30 seconds at the least.
	letGo = 20 * time.Second
	// A report is late no sooner than this after it could have come.
	lateAtLeast = 20 * time.Millisecond

	// A path that carries none of the traffic is measured by keepalives alone, a
	// few hundred of them: its loss figure is good to a couple of points, which is
	// the size of the margin. So a path is compared by the low end of what its
	// loss may be -- the figure less this many standard errors -- and one that may
	// be as good as the best is let in. With traffic on it the figure sharpens,
	// and it stays or goes on what it really is.
	joinDoubt = 1.5

	// A path's loss is not compared at all on fewer packets than this.
	joinSamples = 60

	// A path is judged -- measured well enough to take another's place, or to
	// be given up -- on this many: at a fifth lost, good to a point and a
	// half. Until it has been, once, it is sent keepalives as a new path is,
	// a hundred a second: some ten seconds.
	judgeSamples = 800

	// The link counts as carrying traffic for this long after an application
	// datagram, sent or received.
	busyFor = 2 * time.Second

	// The active paths are chosen again this often.
	evalEvery = 250 * time.Millisecond
)

// PathStat is what a link knows of one path.
type PathStat struct {
	ID     uint8
	Active bool // carries the session's traffic from this end
	Dead   bool // asked, and not answered (pathSend.need)
	Asked  int  // questions put to the peer on it since its last report
	// Questions is every question put on it: each a report found late, or
	// one more asked after one unanswered.
	Questions uint64
	// Unanswered is how long ago the first datagram went on it that no
	// report has followed; 0 when none waits.
	Unanswered time.Duration
	Loss       float64       // of what this end sent on it; meaningful when Known
	On         float64       // the packets Loss rests on, as its decay counts them
	Known      bool          // enough has been sent to say
	Judged     bool          // and enough, once, to judge it by
	MinRTT     time.Duration // shortest round trip seen; 0 before the first report
	Sent       uint64        // datagrams this end sent on it, not counting its reports
	Recv       uint64        // and received

	// The way back, as this end sees it arrive: what the peer chooses by.
	LossIn   float64 // of what the peer sent on it; meaningful when InKnown
	InOn     float64 // the packets LossIn rests on, as its decay counts them
	InKnown  bool    //
	InJudged bool    // on enough packets to judge it by
	// DataIn is how long before the peer's traffic last arrived at all it
	// last arrived on this path: nothing for a path the peer sends on, and
	// growing for one it has left. Not counted from now: what the peer chose
	// while there was traffic stands while there is none. Negative if never.
	DataIn time.Duration
	// DataOut is how long ago something of the application's went on it from this
	// end; -1: never.
	DataOut time.Duration

	// The account's round trip and its variation, and this end's own queue on
	// the way out by the last report (cc.View).
	SRTT, RTTVar, Queue time.Duration
	// Rate is bytes a second: the knee of the path's curve, or what it
	// delivers as measured while the sender -- one that says what it has
	// waiting -- held nothing back, when Pressed; else what it was seen to
	// carry, which says only that it carries that much.
	Rate    float64
	Pressed bool
	// Came is the bytes received on it, and Went this end's the peer has
	// counted, in all: each end's account measures only its own sending.
	Came, Went uint64
	// Fated is this end's packets on it whose fate is known, and Lost those of
	// them that did not arrive: counts that only grow.
	Fated, Lost uint64
}

// CarriesIn reports whether the peer sends its traffic on the path: it came on
// it at most this long before it last came at all.
func (p PathStat) CarriesIn() bool { return p.DataIn >= 0 && p.DataIn < 3*time.Second }

// CarriesOut reports whether this end sends traffic on the path, or may at any
// moment.
func (p PathStat) CarriesOut() bool {
	return p.Active || p.DataOut >= 0 && p.DataOut < 3*time.Second
}

// pathSend is the sending side of one path's state. The plain fields are under
// pathSet.mu.
type pathSend struct {
	open   bool
	spare  bool // its number is kept for a flow being opened (SparePath)
	judged bool // measured on judgeSamples once since its flow was opened
	// The next probe: so much of the usual wait after the last thing sent on the path,
	// drawn anew for each (0: to be), and what had crossed the link at the last one.
	draw    float64
	crossed uint64
	// The questions put to the peer on the path since its last report --
	// keepalives that ask for an answer at once -- and when the latest went;
	// how many it takes to find the path dead, and how long the latest is
	// given to be answered, as they stood when it went (asked).
	asked   int
	asks    uint64 // every question put on the path
	askedAt time.Time
	need    int
	wait    time.Duration
	dead    bool // found so, until a report comes
	mute    bool // its flow is another than when it was found so, and no report has come by that either
	// A path taken up for what it lost while it carried nothing is held to
	// that until it has carried enough to say what it loses with the
	// traffic on it (pathSet.load).
	onTrust  bool
	promised float64

	// Of the datagrams that call for a report from the other end (everything but
	// reports themselves):
	sent         atomic.Uint64 // how many were sent on the path
	bytes        atomic.Uint64 // their length in all, and as it stood at the last report
	bytesThen    atomic.Uint64
	dataAt       atomic.Int64 // when something of the application's last went, unix nanoseconds
	lastSend     atomic.Int64 // when the last went, unix nanoseconds
	unackedSince atomic.Int64 // when the first went that no report has followed; 0 if none
	// When the last report came, and the first datagram went at least the
	// interval this end asked for after it: the one the peer reports, when
	// it arrives, for the interval having passed. 0: none such yet.
	reportedAt atomic.Int64
	dueFrom    atomic.Int64
}

// pathSet is a link's choice among its paths.
type pathSet struct {
	over     func(path uint8) bool // FlowsEnd's; nil: none ends
	mu       sync.Mutex
	send     [crypto.MaxPaths]pathSend
	active   atomic.Pointer[[]uint8] // never empty
	timed    atomic.Uint32           // the paths whose way out has been timed, a bit each: a stream connection chooses among them (StreamPaths)
	steady   atomic.Uint32           // the one path that what keeps to one keeps to (pickSteady)
	turn     atomic.Uint32
	multi    atomic.Bool   // more than one path is open
	carry    atomic.Int32  // the most paths that carry traffic; 0: every one that is good enough
	judgeOn  atomic.Int32  // packets a path is judged on, in judgeSamples' place (JudgeOn): 0 for that
	apart    atomic.Int32  // the path that is not one of the rest, counted from 1 (Apart); 0: none
	alone    atomic.Bool   // and the traffic is on it
	doubt    atomic.Uint32 // the paths by which the peer may not be reached (doubtPaths), a bit each
	held     atomic.Uint32 // and the one it was last heard by
	via      atomic.Uint32 // the paths that go by way of another node (ByWay), a bit each
	toTime   atomic.Uint32 // and between nodes those that are to be asked something at once, for how long they are to be known
	heard    [crypto.MaxPaths]atomic.Bool
	gone     atomic.Bool  // the peer has let the session go (Over)
	anew     atomic.Bool  // and begins anew
	every    atomic.Int64 // the interval this end asked reports at, nanoseconds (WantReports)
	lastEval time.Time
	lastData atomic.Int64  // unix nanoseconds of the last application datagram
	restEnd  atomic.Int64  // and of the first after the last rest
	crossed  atomic.Uint64 // how many there have been
	follow   atomic.Bool   // they are counted though there is one path (Follow)
	probeAt  atomic.Uint64 // and at how many of them a probe goes whose time has come

	// What carrying the session's traffic costs a path, as it was last seen
	// to: of what a path taken up had delivered with nothing on it, the
	// share it lost with the traffic on it. Behind a limiter every path
	// loses what is sent past the limit and an idle one loses little of it;
	// taken at its word, the idle one took the traffic, lost as much, and
	// was left for the next -- three times in forty seconds on a real path
	// limited to 5 Mbit/s and sent 8. A path that carries nothing is
	// compared as it would be with the traffic on it: what gets through it
	// now, less this share. It was measured at the rate the session then
	// sent at, and counts in proportion while the session sends less. All
	// under mu.
	load     float64
	loadRate float64 // datagrams a second when it was measured
	rate     float64 // and now, over the last evaluations
	rateSent uint64
	rateAt   time.Time

	alarm *alarm    // the link's
	news  news.News // of the paths (PathNews)
}

func (ps *pathSet) init() {
	ps.send[0].open = true
	ps.probeAt.Store(never)
	first := []uint8{0}
	ps.active.Store(&first)
}

// PathNews is closed when next a path dies, or is heard on for the first time or
// again, one is taken up or left, or something of the application's crosses after
// a pause.
func (l *Link) PathNews() <-chan struct{} { return l.ps.news.Next() }

// judge is how many packets a path is judged on.
func (ps *pathSet) judge() float64 {
	if n := ps.judgeOn.Load(); n > 0 {
		return float64(n)
	}
	return judgeSamples
}

// JudgeOn sets how many packets a path is judged on, in judgeSamples' place:
// for tests, which cannot wait ten seconds for each path they try.
func (l *Link) JudgeOn(n int) { l.ps.judgeOn.Store(int32(n)) }

// watched says that what crosses each path is to be kept track of: there is
// more than one, or there may come to be (Carry, Follow).
func (ps *pathSet) watched() bool {
	return ps.multi.Load() || ps.carry.Load() > 0 || ps.follow.Load()
}

// Follow has Busy and PathNews tell of what crosses a link that has one path as well: by
// that it may come to have another.
func (l *Link) Follow() { l.ps.follow.Store(true) }

// pick is the path the next datagram of the session's traffic goes on.
func (ps *pathSet) pick() uint8 {
	a, doubt := *ps.active.Load(), ps.doubt.Load()
	if len(a) == 1 && doubt == 0 {
		return a[0]
	}
	n := int(ps.turn.Add(1) % 1024)
	for i := range a {
		if id := a[(n+i)%len(a)]; doubt&(1<<id) == 0 {
			return id
		}
	}
	return uint8(ps.held.Load())
}

// StreamPaths appends to room the paths a stream connection's packets may go on
// now: those that answer and whose way out has been timed. The connection has an
// account of each and chooses for each packet (stream, lane.go); most is how many of
// them data may be spread over. Before the one in use has been timed, and with a peer
// that takes what comes to be of one path (crypto.Cap312), it is that one. doubt is
// those of them, a bit each, by which nothing should go for now, and never all.
func (l *Link) StreamPaths(room []uint8) (paths []uint8, most int, doubt uint32) {
	ps := &l.ps
	paths = room
	steady, timed, apart := ps.pickSteady(), ps.timed.Load(), ps.apart.Load()-1
	if l.responder && ps.multi.Load() && l.Has(crypto.Cap312) {
		if now := time.Now(); now.UnixNano()-ps.lastData.Load() >= int64(busyFor) {
			l.doubtPaths(now) // what goes now ends a rest
		}
		doubt = ps.doubt.Load()
	}
	if timed&(timed-1) != 0 && l.Has(crypto.Cap312) {
		ps.mu.Lock()
		for i := range ps.send {
			s, on := &ps.send[i], timed&(1<<i) != 0
			if uint8(i) == steady && !on && !s.dead {
				paths = room // there is nothing yet to compare the others with
				break
			}
			if on && s.open && !s.dead && (int32(i) == apart) == (int32(steady) == apart) {
				paths = append(paths, uint8(i))
			}
		}
		ps.mu.Unlock()
	}
	if len(paths) == len(room) {
		if doubt&(1<<steady) != 0 {
			steady = uint8(ps.held.Load()) // a translator on the way may have let go of the other
		}
		paths = append(paths, steady)
	}
	paths = paths[:len(room)+len(ps.goingOn(paths[len(room):]))]
	if most = int(ps.carry.Load()); most == 0 {
		most = len(paths)
	}
	if !slices.ContainsFunc(paths[len(room):], func(id uint8) bool { return doubt&(1<<id) == 0 }) {
		doubt = 0
	}
	return paths, most, doubt
}

// Account is what this end measures of its sending on a path.
func (l *Link) Account(path uint8) *cc.Estimator { return l.paths[path].est }

// pickSteady is the path that goes by one path at a time what is not a stream
// connection's: what is carried bare for another session, or goes on to another
// node. It is the best measured one, kept while it stays active (steadyLocked).
func (ps *pathSet) pickSteady() uint8 {
	return uint8(ps.steady.Load())
}

// steadyLocked chooses the steady path again from the candidates and the new
// active set: the one in use while it is still active and none of the others is
// clearly better, else the active one that is quicker than the rest, or loses
// least. (A path stays active with a queue of others' on it, which a stream
// need not wait in.)
func (ps *pathSet) steadyLocked(cands []candidate, active []uint8) {
	was := ps.steady.Load()
	from := slices.DeleteFunc(slices.Clone(cands), func(c candidate) bool { return !isActive(active, c.id) || !c.known })
	if isActive(active, uint8(was)) {
		i := slices.IndexFunc(from, func(c candidate) bool { return c.id == uint8(was) })
		if i < 0 {
			return
		}
		used, load := from[i], ps.loadNow()
		from = slices.DeleteFunc(from, func(c candidate) bool {
			return !c.judged || !quicker(c, used, rttMove) && !clearlyBetter(c.loaded(load), used)
		})
		if len(from) == 0 {
			return
		}
	}
	best := candidate{id: active[0]}
	for i, c := range from {
		if i == 0 || quicker(c, best, rttMove) || !quicker(best, c, rttMove) && (c.loss < best.loss || c.loss == best.loss && c.rtt < best.rtt) {
			best = c
		}
	}
	ps.steady.Store(uint32(best.id))
}

func isActive(active []uint8, id uint8) bool {
	for _, a := range active {
		if a == id {
			return true
		}
	}
	return false
}

// candidate is one path as the choice sees it.
type candidate struct {
	id    uint8
	loss  float64
	n     float64 // packets behind loss
	known bool    // loss is measured
	// rtt is the path's delay: on the way out, as the link gives it (with the
	// constant by which the ends' clocks differ, the same for every path), so
	// only its differences mean anything.
	rtt  time.Duration
	most time.Duration // and at its longest of late
	// filling: this end is finding the path's rate, and what waits on it is
	// its own doing.
	filling bool
	via     bool // by way of another node
	dead    bool
	judged  bool // measured well enough, once, to take another's place (judgeSamples)
	// onTrust: taken up for what it lost carrying nothing, and not yet
	// measured with the traffic on it: it keeps its place until it is, for
	// what it is being compared with has no traffic on it either. That is of
	// loss: a path that is slower than another gives its place up all the same.
	onTrust bool
	// since[j] is the path's loss, and the packets it rests on, since path
	// j's flow began (cc.Estimator.LossSince); paired says they are filled in.
	paired bool
	since  [crypto.MaxPaths]struct{ loss, n float64 }
}

// An estimator counts its loss from the beginning of each other path's flow.
var _ [cc.Marks - crypto.MaxPaths]struct{}

// clearlyBetter says that a is a better path to send on than b, beyond what
// chance would show: its loss is less by more than LeastLoss and two standard
// errors of the difference, and worth what it is slower by; or it is quicker by
// more than LeastDelay. The two are compared over the same time, the time since
// the younger flow of the two began: a path's loss moves by the second, all
// its flows together, and a flow five seconds old that has seen only the
// better of those seconds is not the better flow.
func clearlyBetter(a, b candidate) bool {
	la, na, lb, nb := lossOver(a, b)
	return na >= joinSamples && nb >= joinSamples && LessLoss(la, na, lb, nb) && a.rtt-b.rtt < time.Duration((lb-la)*lossCost(a, b)) ||
		quicker(a, b, LeastDelay)
}

func lossCost(a, b candidate) float64 {
	if a.via || b.via {
		return float64(WayLossCost)
	}
	return float64(flowLossCost)
}

// lossOver is what the two lose over the same time, and the packets each rests
// on.
func lossOver(a, b candidate) (la, na, lb, nb float64) {
	if a.paired && b.paired {
		return a.since[b.id].loss, a.since[b.id].n, b.since[a.id].loss, b.since[a.id].n
	}
	return a.loss, a.n, b.loss, b.n
}

// quicker says that a is quicker than b by more than by, a's slowest packet of
// late than b's quickest, and loses no more than that is worth: others have a queue
// on b, or it is a longer way. A queue that comes and goes on both is no ground to
// move. A path straight to the peer has only to be no slower than one by way of
// another node, which it spares what it hands on.
func quicker(a, b candidate, by time.Duration) bool {
	gain := b.rtt - max(a.rtt, a.most) - by
	if b.via && !a.via {
		gain = b.rtt - a.rtt
	}
	la, na, lb, nb := lossOver(a, b)
	return na >= joinSamples && nb >= joinSamples && !b.filling && gain > 0 && la <= lb+max(LeastLoss, float64(gain)/lossCost(a, b))
}

// LessLoss says that a loss of la measured on na packets is less than lb on
// nb beyond what chance would show: by more than LeastLoss and two standard
// errors of the difference. A path is taken up by it.
func LessLoss(la, na, lb, nb float64) bool {
	return lb-la > LeastLoss+2*math.Sqrt(la*(1-la)/na+lb*(1-lb)/nb)
}

// atBest is the least the candidate's loss may be, given how little it was
// measured on.
func (c candidate) atBest() float64 {
	if c.n <= 0 {
		return c.loss
	}
	return c.loss - joinDoubt*math.Sqrt(c.loss*(1-c.loss)/c.n)
}

// loaded is the candidate as it would be with the session's traffic on it:
// of what it delivers carrying nothing, the share cost is lost besides.
func (c candidate) loaded(cost float64) candidate {
	c.loss = 1 - (1-c.loss)*(1-cost)
	for j := range c.since {
		c.since[j].loss = 1 - (1-c.since[j].loss)*(1-cost)
	}
	return c
}

// choose is the active paths given what is known of each open one, and which
// are active now. It never returns none. carry is the most it may return, 0
// for no limit; load is what carrying the traffic costs a path
// (pathSet.load).
func choose(cands []candidate, current []uint8, carry int, load float64) []uint8 {
	isCurrent := func(id uint8) bool { return isActive(current, id) }
	var measured []candidate
	for _, c := range cands {
		if c.known && !c.dead {
			measured = append(measured, c)
		}
	}
	if len(measured) == 0 {
		// Nothing to choose by yet: stay on what carries the traffic now, less what
		// has died, or failing that on the first path that has not.
		var keep []uint8
		for _, c := range cands {
			if !c.dead && isCurrent(c.id) {
				keep = append(keep, c.id)
			}
		}
		if len(keep) == 0 {
			for _, c := range cands {
				if !c.dead {
					return []uint8{c.id}
				}
			}
			return append([]uint8(nil), current...) // all dead: nothing better to do than go on trying
		}
		return keep
	}
	sort.Slice(measured, func(i, j int) bool {
		a, b := measured[i], measured[j]
		if a.loss != b.loss {
			return a.loss < b.loss
		}
		if a.rtt != b.rtt {
			return a.rtt < b.rtt
		}
		return a.id < b.id
	})
	best := measured[0]
	margin := lossMarginAbs
	if m := lossMarginRel * best.loss; m > margin {
		margin = m
	}
	if carry > 0 {
		// A path that carries now and is not measured yet -- the session has
		// just begun, or the path's flow was exchanged under it -- keeps its
		// place until it is: nothing is known against it.
		var held []uint8
		for _, c := range cands {
			if !c.known && !c.dead && isCurrent(c.id) && len(held) < carry {
				held = append(held, c.id)
			}
		}
		return chooseFew(measured, held, isCurrent, margin, carry, load)
	}
	out := []uint8{best.id}
	for _, c := range measured[1:] {
		lossLimit, rttLimit := margin, LeastDelay
		if isCurrent(c.id) {
			lossLimit, rttLimit = 2*margin, rttStay
		}
		if c.atBest() <= best.loss+lossLimit && c.rtt <= best.rtt+rttLimit {
			out = append(out, c.id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// chooseFew is the choice of at most carry paths among the measured ones,
// least loss first; held are the paths that carry now and are not measured,
// which stay and take their places of the carry. The paths that carry now
// stay unless another is clearly better (clearlyBetter), and has been judged:
// to take up a path that only looked better is to put down one that was. A
// path that is merely as good waits its turn. The path that would take a
// place carries nothing, and is compared as it would be carrying (loaded).
func chooseFew(measured []candidate, held []uint8, isCurrent func(uint8) bool, margin float64, carry int, load float64) []uint8 {
	carry -= len(held)
	var kept, rest []candidate
	for _, c := range measured {
		if isCurrent(c.id) {
			kept = append(kept, c)
		} else {
			rest = append(rest, c)
		}
	}
	for len(kept) > carry { // the limit came down: the worst go
		kept = kept[:len(kept)-1]
	}
	for _, c := range rest {
		if len(kept) < carry {
			// Room: as without a limit, a path that may be as good is let in.
			if len(kept) == 0 || (c.atBest() <= kept[0].loss+margin && c.rtt <= kept[0].rtt+LeastDelay) {
				kept = append(kept, c)
			}
			continue
		}
		out := -1 // the worst of those this path is clearly better than
		for i := range kept {
			if !c.judged && (c.via || !kept[i].via) {
				continue // a way by another node is left for a straight one as soon as that is known
			}
			better := quicker(c, kept[i], LeastDelay) || !kept[i].onTrust && clearlyBetter(c.loaded(load), kept[i])
			if better && (out < 0 || kept[i].loss > kept[out].loss ||
				(kept[i].loss == kept[out].loss && kept[i].rtt > kept[out].rtt)) {
				out = i
			}
		}
		if out >= 0 {
			kept[out] = c
		}
	}
	out := append([]uint8(nil), held...)
	for _, c := range kept {
		out = append(out, c.id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// keepalive is one, with so many bytes of nothing.
func keepalive(pad int) []byte {
	b := make([]byte, 1+pad)
	b[0] = byte(frame.TypeKeepalive)
	return b
}

// OpenPaths says that this end may send on paths 0 to n-1: for the end that
// made them. The other end opens a path when a packet arrives on it.
func (l *Link) OpenPaths(n int) {
	if n > crypto.MaxPaths {
		n = crypto.MaxPaths
	}
	l.ps.mu.Lock()
	for i := 1; i < n; i++ {
		l.ps.send[i].open = true
		l.greet.Or(1 << i)
	}
	if n > 1 {
		l.ps.severalLocked()
	}
	l.ps.mu.Unlock()
	if n > 1 {
		l.WantReports(ReportEvery)
		l.By(time.Now())
	}
}

// severalLocked is called when a path is opened: the session has, or now comes
// to have, more than one. While it had one, no reports were owed and none
// came, so that a first path that has carried the session for an hour has
// been "sent on and not heard of" all that time and would be taken for dead
// at the first look, and its traffic moved to a path nothing is known of. Its
// count of the unanswered begins when the second path does. Caller holds
// ps.mu.
func (ps *pathSet) severalLocked() {
	if ps.multi.Load() {
		return
	}
	for i := range ps.send {
		s := &ps.send[i]
		s.unackedSince.Store(0)
	}
	ps.multi.Store(true)
}

// Multipath reports whether the session has more than one path.
func (l *Link) Multipath() bool { return l.ps.multi.Load() }

// pathHeard notes a packet that arrived on a path: this end may now answer on
// it.
func (l *Link) pathHeard(path uint8) {
	if path == 0 || l.ps.heard[path].Load() {
		return
	}
	l.ps.mu.Lock()
	l.ps.send[path].open = true
	l.ps.severalLocked()
	l.ps.mu.Unlock()
	if l.responder {
		l.greet.Or(1 << path)
	}
	if l.viaRoom > 0 {
		l.ps.toTime.Or(1 << path)
	}
	l.ps.heard[path].Store(true)
	l.ps.news.Tell()
	l.WantReports(ReportEvery) // this end chooses among its paths by the other's reports
	l.By(time.Now())
}

// pathReporting is called when a report for a path has arrived and before it is
// measured: if the path was dead, the report is the first of a new count.
func (l *Link) pathReporting(path uint8, now time.Time) {
	l.ps.mu.Lock()
	wasDead := l.ps.deadLocked(int(path), now)
	l.ps.mu.Unlock()
	if wasDead {
		l.paths[path].est.SkipOutage() // what was sent into the outage is not the path's loss
	}
}

// pathAcked notes a report for a path, once measured, and chooses the active
// paths again if it is time.
func (l *Link) pathAcked(path uint8, now time.Time) {
	ps := &l.ps
	s := &ps.send[path]
	ps.mu.Lock()
	if s.dead {
		ps.news.Tell()
	}
	s.asked, s.dead, s.mute = 0, false, false
	ps.mu.Unlock()
	s.unackedSince.Store(0)
	s.bytesThen.Store(s.bytes.Load())
	s.reportedAt.Store(now.UnixNano())
	s.dueFrom.Store(0)
	if bit := uint32(1) << path; ps.timed.Load()&bit == 0 && l.paths[path].est.View().OutKnown {
		ps.timed.Or(bit)
		ps.news.Tell()
	}
	l.evaluatePaths(now)
}

// evaluatePaths chooses the active paths again, at most every evalEvery.
func (l *Link) evaluatePaths(now time.Time) {
	ps := &l.ps
	if !ps.multi.Load() {
		return
	}
	if now.UnixNano()-ps.lastData.Load() >= int64(busyFor) {
		// Nothing of the application's is crossing, so the paths are measured on a
		// keepalive every few seconds: too little to choose by. What was chosen
		// while there was traffic stands until there is traffic again.
		return
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if now.Sub(ps.lastEval) < evalEvery {
		return
	}
	ps.lastEval = now
	current := *ps.active.Load()
	var cands []candidate
	for i := range ps.send {
		if !ps.send[i].open {
			continue
		}
		c := candidate{id: uint8(i), dead: ps.deadLocked(i, now), via: ps.via.Load()&(1<<i) != 0}
		var timed bool
		c.loss, c.n = l.paths[i].est.OwnLoss()
		c.rtt, c.most, timed = l.paths[i].est.Out()
		c.known = timed && c.n >= joinSamples
		v := l.paths[i].est.View()
		c.filling = v.Told && v.LimitedUntil == 0 && !v.Filled && v.InFlight > 0
		if l.paths[i].est.LossCounted() >= ps.judge() {
			ps.send[i].judged = true
		}
		c.judged, c.onTrust = ps.send[i].judged, ps.send[i].onTrust
		c.paired = true
		for j := range ps.send {
			if j != i && ps.send[j].open {
				c.since[j].loss, c.since[j].n = l.paths[i].est.LossSince(j)
			}
		}
		cands = append(cands, c)
	}
	cands = ps.side(cands)
	// The rate the session sends at, for what carrying was seen to add.
	var sent uint64
	for i := range ps.send {
		sent += ps.send[i].sent.Load()
	}
	if dt := now.Sub(ps.rateAt).Seconds(); !ps.rateAt.IsZero() && dt > 0 {
		ps.rate += (float64(sent-ps.rateSent)/dt - ps.rate) / 4
	}
	ps.rateSent, ps.rateAt = sent, now
	next := choose(cands, current, int(ps.carry.Load()), ps.loadNow())
	for _, c := range cands {
		s := &ps.send[c.id]
		switch {
		case !isActive(next, c.id):
			s.onTrust = false
		case !isActive(current, c.id) && c.known:
			// Taken up on what it lost carrying nothing: counted from here.
			s.onTrust, s.promised = true, c.loss
			l.paths[c.id].est.Mark(int(c.id))
		case s.onTrust:
			if with, n := l.paths[c.id].est.LossSince(int(c.id)); n >= ps.judge() {
				// Of what it delivered without the traffic, the share it
				// loses with it: what the next path to look better is held
				// to. As measured, with nothing taken off for chance: a
				// path's loss without traffic rests on a few keepalives, and
				// with the doubt of those taken off, half of what a real
				// limiter cost was left, and the traffic went from path to
				// path as before.
				ps.load, ps.loadRate = max(1-(1-with)/max(1-s.promised, 1e-9), 0), ps.rate
				s.onTrust = false
			}
		}
	}
	ps.active.Store(&next)
	ps.steadyLocked(cands, next)
	if !slices.Equal(next, current) {
		ps.news.Tell()
	}
}

// Apart says that a path's flow is of another kind than the rest's: under TCP
// headers, which the network may hold to a rate of its own. By what each loses
// the two are not to be compared, so it is no candidate beside them: it
// carries the traffic by itself when alone is said, or when no other path is
// known to live, and none of it otherwise.
func (l *Link) Apart(path uint8, alone bool) {
	l.ps.apart.Store(int32(path) + 1)
	l.Alone(alone)
}

// NoneApart says that the paths are all of one kind after all.
func (l *Link) NoneApart() {
	l.ps.apart.Store(0)
	l.Alone(false)
}

// Alone puts the traffic on the path apart, if there is one, or on the others.
func (l *Link) Alone(alone bool) {
	if l.ps.alone.Swap(alone) == alone {
		return
	}
	l.ps.mu.Lock()
	l.ps.lastEval = time.Time{} // the paths are chosen again at the next report
	l.ps.mu.Unlock()
}

// ApartPath is the path apart, if there is one, and IsApart whether path is it.
func (l *Link) ApartPath() (path uint8, ok bool) {
	p := l.ps.apart.Load()
	return uint8(p - 1), p != 0
}

func (l *Link) IsApart(path uint8) bool { return l.ps.apart.Load() == int32(path)+1 }

// ByWay says whether a path goes by way of another node. Among the others it is
// a path like them; what goes on by way of the peer does not go by it
// (EncodeVia).
func (l *Link) ByWay(path uint8, is bool) {
	if bit := uint32(1) << path; is != (l.ps.via.Load()&bit != 0) {
		if is {
			l.ps.via.Or(bit)
		} else {
			l.ps.via.And(^bit)
		}
	}
}

// Direct is the account of the path that ends at the peer itself, and whether one
// answers.
func (l *Link) Direct() (*cc.Estimator, bool) {
	path, ok := l.ps.pickDirect()
	return l.paths[path].est, ok
}

// pickDirect is the path for what goes on by way of the peer.
func (ps *pathSet) pickDirect() (uint8, bool) {
	via := ps.via.Load()
	if via == 0 {
		return ps.pickSteady(), true
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ok := func(id uint8) bool {
		return via&(1<<id) == 0 && ps.send[id].open && (id == 0 || ps.heard[id].Load()) && !ps.deadLocked(int(id), time.Now())
	}
	if id := ps.pickSteady(); ok(id) {
		return id, true
	}
	for _, id := range *ps.active.Load() {
		if ok(id) {
			return id, true
		}
	}
	for id := range ps.send {
		if ok(uint8(id)) {
			return uint8(id), true
		}
	}
	return 0, false
}

// side is the candidates on one side: the path apart, or the rest.
func (ps *pathSet) side(cands []candidate) []candidate {
	a := slices.IndexFunc(cands, func(c candidate) bool { return int32(c.id)+1 == ps.apart.Load() })
	if a < 0 {
		return cands
	}
	apart, rest := cands[a], slices.Delete(slices.Clone(cands), a, a+1)
	lives := slices.ContainsFunc(rest, func(c candidate) bool { return c.known && !c.dead }) // and not only new
	if !apart.dead && (ps.alone.Load() || !lives) {
		return []candidate{apart}
	}
	return rest
}

// loadNow is what carrying the session's traffic costs a path at the rate
// the session sends at now: what it was seen to cost, in proportion while
// the session sends less than it did then.
func (ps *pathSet) loadNow() float64 {
	if ps.loadRate > 0 && ps.rate < ps.loadRate {
		return ps.load * ps.rate / ps.loadRate
	}
	return ps.load
}

// deadLocked reports whether the peer has left unanswered, on a path, as
// many questions as it takes for chance alone to do so less often than
// deadChance, the latest given its time; once found so, until a report
// comes, whatever has been asked since. A path that was not asked is not
// dead, however long it has been silent: silence says something only of
// what was owed an answer.
func (ps *pathSet) deadLocked(i int, now time.Time) bool {
	s := &ps.send[i]
	if !s.dead && s.asked > 0 && s.asked >= s.need && now.Sub(s.askedAt) >= s.wait {
		s.dead = true
		ps.news.Tell()
	}
	return s.dead
}

// asked notes a question put to the peer on path. The terms of a run of
// questions -- how many unanswered make the path dead, how long each is
// given -- are the path's as the first of them found it: unanswered, what
// this end has on its way there only grows, and the verdict would wait for
// as long as it went on sending.
func (l *Link) asked(path uint8, now time.Time) {
	need, wait := l.questionTerms(int(path))
	if l.paths[path].est.MinRTT() == 0 {
		wait = min(wait, unmeasured/4)
	}
	ps := &l.ps
	ps.mu.Lock()
	s := &ps.send[path]
	if s.asked == 0 {
		s.need, s.wait = need, wait
	}
	s.asked++
	s.asks++
	s.askedAt = now
	due := now.Add(s.wait)
	ps.mu.Unlock()
	l.By(due)
}

// questionTerms is what a question on path i comes to. It goes unanswered
// by chance when it is lost on the way out or its answer on the way back,
// each as often as the path loses on that way (way.loss). need is how many
// unanswered in a row chance would explain less often than deadChance. An
// answer comes in a round trip, as the path's account has it, with four
// times its variation (RFC 6298); before any round trip, the handshake's,
// doubled, and no more than unmeasured.
//
// Where nothing has been heard for longer than anybody who is there says
// nothing, by the clock on the wall, for that goes on while a machine sleeps,
// chance has less to explain: two are enough.
func (l *Link) questionTerms(i int) (need int, wait time.Duration) {
	var open [crypto.MaxPaths]bool
	l.ps.mu.Lock()
	for j := range l.ps.send {
		open[j] = l.ps.send[j].open
	}
	l.ps.mu.Unlock()
	var out, back way
	for j, p := range l.paths {
		loss, _ := p.est.Loss()
		n := p.est.LossSamples()
		out.add(j == i, open[j], loss*n, n)
	}
	l.rmu.Lock()
	for j, p := range l.paths {
		loss, n, _ := p.in.Loss()
		back.add(j == i, open[j], loss*n, n)
	}
	l.rmu.Unlock()
	if !l.timed.Load() {
		out = back // a way never counted loses as the way back does
	}
	need = questionsToDeath(out, back)
	if at := l.HeardAt(); !at.IsZero() && time.Now().Round(0).Sub(at.Round(0)) > longSilence {
		need = min(need, 2)
	}
	wait = max(l.retell(1), 20*time.Millisecond)
	if v := l.paths[i].est.View(); v.SRTT > 0 {
		wait = answerTime(v)
	}
	if l.paths[i].est.MinRTT() == 0 {
		wait = min(wait, unmeasured)
	}
	return need, wait
}

const longSilence = time.Minute

// answerTime is how long an answer takes on a path, as its account has it:
// a round trip and four times its variation (RFC 6298), at least 20 ms.
func answerTime(v cc.View) time.Duration {
	return max(v.SRTT+4*v.RTTVar, 20*time.Millisecond)
}

// way is what was counted of one way of a path, and of the session's other
// open paths that way.
type way struct{ lost, n, othersLost, othersN float64 }

func (w *way) add(mine, open bool, lost, n float64) {
	if mine {
		w.lost, w.n = lost, n
	} else if open {
		w.othersLost, w.othersN = w.othersLost+lost, w.othersN+n
	}
}

// loss is the chance that the way loses a packet: what the path has lost of
// what it counted, with two packets more counted at the loss of the
// session's other paths -- Laplace's rule, with those paths in place of its
// even chance: a path little counted loses as the others do, they share its
// ends, and one with no others to go by as likely as not -- but never less
// than one in all the session has counted.
func (w way) loss() float64 {
	others := (w.othersLost + 1) / (w.othersN + 2)
	return max((w.lost+2*others)/(w.n+2), 1/(w.n+w.othersN+2))
}

// questionsToDeath is how many questions in a row may go unanswered on a
// path, out and back as counted, before chance alone explains it less often
// than deadChance.
func questionsToDeath(out, back way) int {
	miss := 1 - (1-out.loss())*(1-back.loss())
	return max(int(math.Ceil(math.Log(deadChance)/math.Log(math.Min(miss, lossInMost)))), 1)
}

// Silent reports whether every path of the session is dead: the peer has
// answered nothing put to it, by any way this end has to it. A path opened since,
// and never yet heard on, says nothing against that, nor does another flow that a
// dead one has been given (PathAnew) before that is answered.
func (l *Link) Silent() bool {
	ps := &l.ps
	if ps.gone.Load() {
		return true
	}
	now := time.Now()
	ps.mu.Lock()
	defer ps.mu.Unlock()
	silent := false
	for i := range ps.send {
		switch {
		case !ps.send[i].open:
		case ps.deadLocked(i, now), ps.send[i].mute:
			silent = true
		case i == 0 || ps.heard[i].Load():
			return false
		}
	}
	return silent
}

// Over says that the peer has let the session go: it is Silent from now on, whatever is
// still on its way from there. Gone reports that it has.
func (l *Link) Over() {
	l.ps.gone.Store(true)
	l.ps.news.Tell()
	l.By(time.Now())
}

func (l *Link) Gone() bool { return l.ps.gone.Load() }

// Anew says that the peer has let the session go to begin anew, and will be there again in
// a moment.
func (l *Link) Anew() bool { return l.ps.gone.Load() && l.ps.anew.Load() }

// Farewell is what tells the peer that this end lets the session go, a datagram for each
// open path; anew: to begin anew.
func (l *Link) Farewell(anew bool) [][]byte {
	return l.onEach(func(p uint8) []byte {
		return l.sealWith(p, frame.BuildKeepOver(anew, rand.IntN(8)), 0, false)
	})
}

// Ask returns a question for each open path, answered at once where the
// peer hears it.
func (l *Link) Ask() [][]byte { return l.onEach(l.KeepaliveOn) }

func (l *Link) onEach(datagram func(path uint8) []byte) [][]byte {
	var open []uint8
	l.ps.mu.Lock()
	for i := range l.ps.send {
		if l.ps.send[i].open {
			open = append(open, uint8(i))
		}
	}
	l.ps.mu.Unlock()
	out := make([][]byte, 0, len(open))
	for _, p := range open {
		out = append(out, datagram(p))
	}
	return out
}

// AnswerTime is how long the answer to a question is waited for, on the
// open path it takes longest on.
func (l *Link) AnswerTime() time.Duration {
	var w time.Duration
	for i := range l.ps.send {
		l.ps.mu.Lock()
		open := l.ps.send[i].open
		l.ps.mu.Unlock()
		if open {
			_, wi := l.questionTerms(i)
			w = max(w, wi)
		}
	}
	return w
}

// Asking reports whether answers are awaited: a report is owed on a path, or
// a question waits on one.
func (l *Link) Asking() bool {
	ps := &l.ps
	if l.timed.Load() {
		for i := range ps.send {
			if ps.send[i].dueFrom.Load() != 0 {
				return true
			}
		}
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i := range ps.send {
		if ps.send[i].asked > 0 && !ps.send[i].dead {
			return true
		}
	}
	return false
}

// noteData notes that something of the application's crosses the link now, and says whether
// a rest has ended. The paths are measured as often as a link in use has them again then.
func (ps *pathSet) noteData(now time.Time) (rested bool) {
	n, crossed := now.UnixNano(), ps.crossed.Add(1)
	if rested = n-ps.lastData.Swap(n) >= int64(busyFor); rested {
		ps.restEnd.Store(n)
		ps.news.Tell()
	}
	if at := ps.probeAt.Load(); rested || crossed >= at && ps.probeAt.CompareAndSwap(at, never) {
		ps.alarm.by(now)
	}
	return rested
}

// crosses is noteData, and what ends a rest finds the paths that were let go of in it.
func (l *Link) crosses(now time.Time) {
	if l.ps.noteData(now) && l.responder {
		l.doubtPaths(now)
	}
}

// doubtPaths finds the paths that nothing has come by for so long that a translator may have
// let go of them, while something has by another: in a rest one is held open (KeepOpen).
// They are sent nothing until something comes by them again. The peer sees to that as soon
// as there is traffic (probes).
func (l *Link) doubtPaths(now time.Time) {
	var latest time.Time
	doubt := uint32(0)
	l.rmu.Lock()
	for i, p := range l.paths {
		if p.highAt.After(latest) {
			latest = p.highAt
			l.ps.held.Store(uint32(i))
		}
	}
	for i, p := range l.paths {
		if !p.highAt.IsZero() && now.Sub(p.highAt) > letGo && latest.Sub(p.highAt) > busyFor {
			doubt |= 1 << i
		}
	}
	l.rmu.Unlock()
	l.ps.doubt.Store(doubt)
}

// noteSend counts a datagram sent on a path.
func (ps *pathSet) noteSend(path uint8, size int, now time.Time) {
	s := &ps.send[path]
	s.sent.Add(1)
	came := s.bytes.Add(uint64(size)) - s.bytesThen.Load()
	n := now.UnixNano()
	if every := ps.every.Load(); s.dueFrom.Load() == 0 && worthTelling(time.Duration(n-s.reportedAt.Load()), every, came) {
		if s.dueFrom.CompareAndSwap(0, n) {
			ps.alarm.by(now.Add(time.Duration(every) + lateAtLeast))
		}
	}
	last := s.lastSend.Swap(n)
	switch since := s.unackedSince.Load(); {
	case since == 0:
		s.unackedSince.CompareAndSwap(0, n)
	case n-last > int64(busyFor):
		// The first datagram after a pause. The one before it -- a keepalive
		// of an idle link, whose report was lost -- left the path unanswered
		// since then, and twenty datagrams into the traffic that is a second
		// of silence and a dead path, before a report of them could be here.
		// A silence is counted while this end sends.
		s.unackedSince.Store(n)
	}
}

// activeStates is the measurement state of each active path.
func (l *Link) activeStates() []*pathState {
	a := *l.ps.active.Load()
	out := make([]*pathState, len(a))
	for i, id := range a {
		out[i] = l.paths[id]
	}
	return out
}

// resting says that nothing crosses the link, and that a path is there for what will.
// Whoever keeps the session asks on that one now and then (Keepalive), and the others
// are left alone: what they are found to be meanwhile nobody chooses by (evaluatePaths),
// and flows that tick together, day and night, are nobody else's.
func (ps *pathSet) resting(now time.Time) bool {
	if now.UnixNano()-ps.lastData.Load() < int64(busyFor) {
		return false
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return slices.ContainsFunc(*ps.active.Load(), func(id uint8) bool { return !ps.deadLocked(int(id), now) })
}

// deadWaitLocked is how long after one question a path found dead is asked the next: with
// nothing to send twice as long each time. The peer may be gone for good, and a datagram a
// second to where nobody answers, for minutes, is what nothing else sends.
func (ps *pathSet) deadWaitLocked(s *pathSend, now time.Time) time.Duration {
	if now.UnixNano()-ps.lastData.Load() < int64(busyFor) {
		return probeDead
	}
	return probeDead << min(max(s.asked-s.need, 0), 5)
}

// PathProbes is probes, for whoever comes round by the clock.
func (l *Link) PathProbes() [][]byte {
	return l.probes(time.Now(), new(due))
}

// probes returns the keepalives due now, and has d told when others will be. On a
// path whose report is late
// -- what this end sent on it the interval it asked for (WantReports) after
// the last report has not been reported an answer's time after it went --
// a question: a keepalive that asks for an answer at once, put again each
// time the last one's time is up, and once a second on a path found dead,
// which an answer brings back, or less often (deadWaitLocked). And on
// a link with several paths, on every open path the traffic is not keeping
// measured, a keepalive that asks nothing.
func (l *Link) probes(now time.Time, d *due) [][]byte {
	ps := &l.ps
	var ask []uint8
	timed := l.timed.Load() // else only what was asked of the peer is followed up
	rest := ps.resting(now)
	for i := range ps.send {
		s := &ps.send[i]
		ps.mu.Lock()
		open, asked, at := s.open, s.asked, s.askedAt.Add(s.wait)
		dead := ps.deadLocked(i, now)
		if dead {
			at = s.askedAt.Add(ps.deadWaitLocked(s, now) - probeSlack)
		}
		ps.mu.Unlock()
		owed := s.dueFrom.Load()
		switch {
		case !open, dead && (!timed || rest), ps.over != nil && ps.over(uint8(i)):
			continue
		case ps.toTime.Load()&(1<<i) != 0:
			ps.toTime.And(^(uint32(1) << i))
			at = now
		case dead, asked > 0:
		case timed && owed != 0:
			// What is owed may wait at the peer as long as this end
			// asked its reports at, for something going back to ride.
			since := onClock(now, owed+ps.every.Load())
			if at = since.Add(lateAtLeast); !now.Before(at) {
				_, w := l.questionTerms(i)
				at = since.Add(max(w, lateAtLeast))
			}
		default:
			continue
		}
		if now.Before(at) {
			d.by(at)
			continue
		}
		ask = append(ask, uint8(i))
	}
	out := make([][]byte, 0, len(ask))
	for _, p := range ask {
		out = append(out, l.KeepaliveOn(p))
		ps.mu.Lock()
		if s := &ps.send[p]; s.dead {
			d.by(s.askedAt.Add(ps.deadWaitLocked(s, now)))
		} else {
			d.by(s.askedAt.Add(s.wait))
		}
		ps.mu.Unlock()
	}
	if !ps.multi.Load() {
		return out
	}
	l.evaluatePaths(now)
	busy := now.UnixNano()-ps.lastData.Load() < int64(busyFor)
	active, doubt := *ps.active.Load(), ps.doubt.Load()
	crossed, ended := ps.crossed.Load(), onClock(now, ps.restEnd.Load())
	next := uint64(never)
	var idle []uint8
	ps.mu.Lock()
	for i := range ps.send {
		s := &ps.send[i]
		if at := ps.lastEval.Add(evalEvery); busy && isActive(active, uint8(i)) && ps.deadLocked(i, now) && at.After(now) {
			d.by(at) // found dead too soon after the last choice for another
		}
		if rest || !s.open || ps.deadLocked(i, now) || doubt&(1<<i) != 0 || slices.Contains(ask, uint8(i)) || ps.over != nil && ps.over(uint8(i)) {
			continue // a dead path is asked, above, and one asked needs no probe
		}
		// Traffic that calls for a report is as good as a probe.
		last, every, worth := onClock(now, s.lastSend.Load()), probeBusy, uint64(probeWorth)
		switch {
		case !busy:
			every, worth = probeIdle, 0
		case last.Before(ended):
			// A translator may have let go of the path in the rest, and the peer
			// sends nothing by it before it is heard on again (doubtPaths).
			last, every, worth = ended, probeNew, 0
		case ps.carry.Load() > 0 && !s.judged:
			// Where paths are tried and exchanged: not yet measured well enough to be judged.
			every, worth = probeNew, 0
		case l.paths[i].est.LossSamples() < joinSamples:
			every = probeNew
		}
		if s.draw == 0 {
			s.draw = 0.5 + rand.Float64()
		}
		at := last.Add(time.Duration(s.draw * float64(every)))
		if !now.Before(at) {
			if crossed-s.crossed < worth {
				next = min(next, s.crossed+worth) // the traffic brings it round (noteData)
				continue
			}
			idle = append(idle, uint8(i))
			s.draw, s.crossed = 0.5+rand.Float64(), crossed
			at = now.Add(time.Duration(s.draw * float64(every)))
		}
		d.by(at)
	}
	ps.mu.Unlock()
	ps.probeAt.Store(next)
	for _, p := range idle {
		// A keepalive that does not ask: the peer reports what arrives on a
		// path as often as this end said it wants (ReportEvery), these too,
		// and not once for each. Nor are they all of one length.
		out = append(out, l.sealOn(p, keepalive(rand.IntN(8))))
	}
	return out
}

// Paths is what the link knows of each path it may send on.
func (l *Link) Paths() []PathStat {
	ps := &l.ps
	now := time.Now()
	active := *ps.active.Load()
	var out []PathStat
	ps.mu.Lock()
	for i := range ps.send {
		if !ps.send[i].open {
			continue
		}
		v := l.paths[i].est.View()
		st := PathStat{ID: uint8(i), Dead: ps.deadLocked(i, now), Asked: ps.send[i].asked, Questions: ps.send[i].asks, MinRTT: l.paths[i].est.MinRTT(), Sent: ps.send[i].sent.Load(),
			SRTT: v.SRTT, RTTVar: v.RTTVar, Queue: v.Queue, Rate: v.Bandwidth, Pressed: v.Told && v.Filled && v.Sampled && v.LimitedUntil == 0, Went: v.Delivered,
			Fated: v.Fated, Lost: v.Lost}
		if v.Knee > 0 {
			st.Rate, st.Pressed = v.Knee, true
		}
		if since := ps.send[i].unackedSince.Load(); since != 0 {
			st.Unanswered = now.Sub(time.Unix(0, since))
		}
		st.Loss, st.Known = l.paths[i].est.Loss()
		st.On = l.paths[i].est.LossSamples()
		st.Judged = ps.send[i].judged
		st.Active = isActive(active, uint8(i))
		st.DataOut = -1
		if at := ps.send[i].dataAt.Load(); at != 0 {
			st.DataOut = now.Sub(time.Unix(0, at))
		}
		out = append(out, st)
	}
	ps.mu.Unlock()
	l.rmu.Lock()
	var latest time.Time // the peer's traffic last arrived, on whichever path
	for _, p := range l.paths {
		if p.dataAt.After(latest) {
			latest = p.dataAt
		}
	}
	for i := range out {
		p := l.paths[out[i].ID]
		out[i].Recv, out[i].Came = p.pkts, p.bytes
		out[i].LossIn, out[i].InOn, out[i].InKnown = p.in.Loss()
		out[i].InJudged = p.in.Counted() >= l.ps.judge()
		out[i].DataIn = -1
		if !p.dataAt.IsZero() {
			out[i].DataIn = latest.Sub(p.dataAt)
		}
	}
	if len(out) == 1 {
		out[0].DataIn = 0 // the only way there is, and not watched
	}
	l.rmu.Unlock()
	return out
}

// Busy says whether something of the application's has crossed the link, either
// way, in the last moments: only then are paths measured well enough to choose
// among. It knows on a link with several paths, or one given Carry or Follow.
func (l *Link) Busy() bool {
	return time.Now().UnixNano()-l.ps.lastData.Load() < int64(busyFor)
}

// Carry sets the most paths that carry this end's traffic, 0 for every one
// that is good enough: see the head of this file.
func (l *Link) Carry(n int) {
	if n < 0 {
		n = 0
	}
	if l.ps.carry.Swap(int32(n)) != int32(n) {
		l.By(time.Now())
	}
}

// SparePath is the number for one more path, the lowest that none has, kept until a flow
// is there for it (OpenPath) or there will be none (FreePath). ok is false when every
// number is taken.
func (l *Link) SparePath() (path uint8, ok bool) {
	ps := &l.ps
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i := 1; i < len(ps.send); i++ {
		if s := &ps.send[i]; !s.open && !s.spare {
			s.spare = true
			return uint8(i), true
		}
	}
	return 0, false
}

// FreePath gives back a number that SparePath gave.
func (l *Link) FreePath(path uint8) {
	l.ps.mu.Lock()
	l.ps.send[path].spare = false
	l.ps.mu.Unlock()
}

// OpenPath says that this end may send on the path from now on.
func (l *Link) OpenPath(path uint8) {
	ps := &l.ps
	ps.mu.Lock()
	defer ps.mu.Unlock()
	s := &ps.send[path]
	if s.spare = false; s.open {
		return
	}
	l.resetPathLocked(path)
	s.open = true
	ps.severalLocked()
	l.WantReports(ReportEvery)
	l.By(time.Now())
}

// PathMoved says that a path's flow has been exchanged for another -- other
// ports, so another way through the network -- and what was measured of the
// old one is not the new one's. An end that exchanges a flow says so with
// PathAnew; the other calls this when the path's packets come from elsewhere
// than they did.
func (l *Link) PathMoved(path uint8) {
	if path >= crypto.MaxPaths {
		return
	}
	l.ps.mu.Lock()
	l.resetPathLocked(path)
	l.ps.mu.Unlock()
	l.By(time.Now())
}

// PathAnew is PathMoved at the end that exchanges the flow.
func (l *Link) PathAnew(path uint8) {
	if path >= crypto.MaxPaths {
		return
	}
	s := &l.ps.send[path]
	l.ps.mu.Lock()
	mute := s.dead || s.mute
	l.resetPathLocked(path)
	s.mute = mute
	l.ps.mu.Unlock()
	l.By(time.Now())
}

// PathElsewhere is PathMoved for a path that goes on from another network: it starts from the rate
// it had, carefully (cc.Estimator.Resume), as a session made in another's place does.
func (l *Link) PathElsewhere(path uint8) {
	r, ok := l.paths[path].est.Retained()
	l.PathMoved(path)
	l.reachAnew(path)
	if ok {
		l.paths[path].est.Resume(r)
	}
}

// HeardAt is when the peer was last heard from, by any path.
func (l *Link) HeardAt() (at time.Time) {
	l.rmu.Lock()
	defer l.rmu.Unlock()
	for _, p := range l.paths {
		if p.highAt.After(at) {
			at = p.highAt
		}
	}
	return at
}

// FlowsEnd says that the flows of paths end after a rest (the QUIC look), and what goes there
// next opens another: over says of which that is so now. Nothing of the link's own accord is put
// there, and streams go by the others while there are any. Set before use.
func (l *Link) FlowsEnd(over func(path uint8) bool) { l.ps.over = over }

// goingOn is those of paths whose flows have not ended, first in their order, or all if none.
func (ps *pathSet) goingOn(paths []uint8) []uint8 {
	if ps.over == nil {
		return paths
	}
	n := 0
	for i, p := range paths {
		if !ps.over(p) {
			paths[n], paths[i] = p, paths[n]
			n++
		}
	}
	if n == 0 {
		return paths
	}
	return paths[:n]
}

// PathBack says that a path goes on by another flow after a rest that ended the last (the
// QUIC look). It goes the same way through the network for all anybody knows, as a flow that
// has rested does: what was measured stands. The flow begins with a greeting.
func (l *Link) PathBack(path uint8) { l.greet.Or(1 << path) }

// resetPathLocked forgets what is known of a path's flow, each way. A path
// that carried traffic stops until it is measured again: the choice is made
// again at once. Caller holds ps.mu.
func (l *Link) resetPathLocked(path uint8) {
	ps := &l.ps
	s := &ps.send[path]
	s.judged, s.asked, s.dead, s.mute, s.onTrust = false, 0, false, false, false
	l.greet.Or(1 << path)
	ps.heard[path].Store(false)
	s.unackedSince.Store(0)
	s.reportedAt.Store(time.Now().UnixNano())
	s.bytesThen.Store(s.bytes.Load())
	s.dueFrom.Store(0)
	l.paths[path].est.Reset()
	l.paths[path].est.Seed(l.HandshakeRTT())
	for j := range l.paths {
		if j != int(path) {
			l.paths[j].est.Mark(int(path)) // the others are compared with this flow from here
		}
	}
	l.rmu.Lock()
	p := l.paths[path]
	p.in.Reset()
	p.dataAt = time.Time{}
	l.rmu.Unlock()
	ps.timed.And(^(uint32(1) << path))
	if cur := *ps.active.Load(); isActive(cur, path) && len(cur) > 1 {
		next := make([]uint8, 0, len(cur)-1)
		for _, id := range cur {
			if id != path {
				next = append(next, id)
			}
		}
		ps.active.Store(&next)
		if uint8(ps.steady.Load()) == path {
			ps.steady.Store(uint32(next[0]))
		}
		ps.news.Tell()
	}
}
