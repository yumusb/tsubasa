// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package stream carries reliable, ordered byte streams over an unreliable
// datagram channel: the tunnel's encrypted session. It lets one end take an
// application's TCP connection where it starts and the other open its own TCP
// connection to where it was going, so that the long, lossy part of the way is
// covered by this layer instead of by the end-to-end TCP. That matters because
// a TCP sender halves its rate at every loss it sees and is clocked by the
// other end's acknowledgements; here the rate is the path's own (cc.Rate),
// which a path that drops at random does not slow, and what is lost is
// rebuilt at the far end from repair symbols rather than sent again
// (stripe.go).
//
// Two things come back to a sender. Which of its packets the far end has,
// the far end's stream layer says: its reports are the state of its
// account, not a list of what arrived (tally.go). How the path is doing --
// the round trip, the rate it delivers at, how much of what is sent arrives
// -- the tunnel's account of the path says (Config.Path): the connection
// measures none of it itself, and sends by what the account allows. A probe
// timeout covers the tail.
package stream

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
	"github.com/AFK-in-RL/tsubasa/internal/near"
)

// Config sets up one end of a connection.
type Config struct {
	// Client opens streams; the other end accepts them. (Stream numbers: odd
	// from the client, even from the server.)
	Client bool
	// Send transmits one packet, on the path so numbered. It is called from the
	// connection's own goroutine and may block briefly. filler: nothing in the
	// packet was waiting to be sent (a report, a ping, a window update), so the
	// path's rate is not to be measured by it. p is the connection's own, to be
	// written to again once Send returns.
	Send func(path uint8, p []byte, filler bool) error
	// SendBatch, when set, transmits several packets at once in place of Send:
	// what one turn of the loop sends on a path, in a single call: a burst,
	// each packet a beat of it (a system call that sends many datagrams costs
	// about what one that sends one does).
	SendBatch func(path uint8, pkts [][]byte, filler []bool) error
	// Overhead is what the tunnel puts around each packet on the wire: the
	// path's account counts datagrams whole, and what the connection sends
	// is paced and held to the window by the same count.
	Overhead int
	// Datagrams, when set, has the tunnel carry datagrams of the stream so numbered as packets
	// of its own, and says whether it does: the peer hands them to Conn.Datagram.
	Datagrams func(stream uint64, ps [][]byte) bool
	// Paths appends to room the paths packets may go on now, each with the
	// tunnel's account of it: the round trip, how much may be on its way, how
	// fast to send, how much arrives. There is always one. It is read each
	// turn. most is how many of them more data than one can take may be spread
	// over.
	Paths func(room []Path) (paths []Path, most int)
	// Reporting, when set, is called when a report of what has arrived is
	// about to go on path: the tunnel's own report goes with it, or right after,
	// where it has no room. again says the report repeats the last, with nothing
	// new to say: the tunnel's goes again as well, since what took the one took
	// the other.
	Reporting func(path uint8, again bool)
	// Owed, when set, is the room that the tunnel's reports take behind a packet. The first of a
	// turn with data that can be cut leaves it to them.
	Owed func() int
	// Reads312, when set, says whether the peer reads what 312 began (crypto.Cap312), which it
	// does or does not from one session to the next: a report that speaks of more than
	// stripesNamed stripes, and of how far each path has got; stripes of datagrams, which are
	// those of what goes beside a download too (Conn.waited); the repairs of stripes whose
	// packets are coded whole; and the forms of a STREAM and a REPAIR that end their packet and
	// say no length.
	Reads312 func() bool
	// Reads310, when set, says of a peer before 312 whether it reads a report on more than
	// stripesNamed stripes, and in it how likely a packet is to be lost behind one that is
	// (crypto.Cap310). To one that reads neither it is of the oldest stripes alone.
	Reads310 func() bool
	// MaxPacket is the largest packet Send can carry. 0: none can go. Tells: whoever has
	// that change says so (Wake, Ping), and nothing looks for it.
	MaxPacket func() int
	Tells     bool
	// StreamWindow and ConnWindow bound what the peer may send ahead of what the
	// application has read, per stream and for the connection. What a stream
	// holds behind a hole, waiting for the path, is not counted against the
	// stream's window (Stream.recvLimit); the connection's bounds it. They
	// are this end's alone, 32 MB for the connection unless set and a
	// quarter of that for a stream, which a reader that keeps up has grow to
	// half (streamTop; to no more than StreamWindow where that is set): an
	// end that sets them otherwise tells its peer (fWindows), which need not
	// be set alike.
	StreamWindow   uint64
	ConnWindow     uint64
	streamTop      uint64
	AdaptiveCredit bool // grow future receive credit while readers keep up
	// SendBuffer bounds the bytes a stream holds unsent; Write blocks beyond
	// it. (What is sent and not yet at the far end is bounded by the far
	// end's windows.)
	SendBuffer int
	// MaxAckDelay is how long a receiver may hold an acknowledgement back.
	MaxAckDelay time.Duration
	// MaxStreams bounds the streams the peer may have open at once; one more is
	// reset. An end that has not opened the connection asked for on each holds
	// some 20 kB for it, with its sockets.
	MaxStreams int
	// Reserve, when set, is told the size of each packet handed to Send and
	// says when the next may go at the earliest: a bound on the rate, which
	// other connections may share, kept whatever the rate control would send.
	Reserve func(n int) time.Time
	// Resume, when set, is what an earlier connection measured of this path:
	// the path's rate starts near that instead of from the initial window,
	// carefully (cc/resume.go, RFC 9959).
	Resume *cc.Resume
	// TailRepair sends repair symbols ahead of loss (stripe.go): behind each
	// stripe of packets as many as the path's loss is expected to take, and
	// at the end of a burst enough to make it sure, so that what is lost is
	// rebuilt on arrival. Without it repairs are sent only for what has been
	// found lost, a round trip later. It is the sender's choice alone.
	TailRepair bool
	// IdleTimeout closes the connection when nothing has arrived for this long
	// (0: never).
	IdleTimeout time.Duration
	// Keepalive says after how long without sending the next PING goes, while streams are
	// open, so that an idle stream keeps the far end from timing out (nil, 0: none does).
	Keepalive func() time.Duration
	// Heard is when anything last came from the far end, by whatever way: with streams open the
	// connection is not idle then. nil: what is given to Receive is all there is.
	Heard func() time.Time
	// Learned is what the session's last connection had found out of its paths, if there was one.
	Learned Learned
	// Carried, when set, counts the bytes that streams bring, in their order, and those written
	// to them: what applications have of the connection, and not what it takes to have it there.
	Carried *atomic.Uint64
	Logf    func(string, ...any)
}

// Path is a path the tunnel has, and its account of it. Doubt: the far end may not be
// reached by it at the moment, and is by another.
type Path struct {
	ID      uint8
	Account *cc.Estimator
	Doubt   bool
}

// OnePath is a Config.Paths of a tunnel with one path.
func OnePath(e *cc.Estimator) func([]Path) ([]Path, int) {
	return func(room []Path) ([]Path, int) { return append(room, Path{Account: e}), 1 }
}

func (c *Config) defaults() {
	if c.ConnWindow == 0 {
		c.ConnWindow = defaultConnWindow
	}
	if c.StreamWindow == 0 {
		c.StreamWindow, c.streamTop = c.ConnWindow/4, c.ConnWindow/2
	}
	if c.AdaptiveCredit {
		// Start conservative and allow the reader-driven window to grow
		// toward the connection's larger aggregate budget.
		if c.StreamWindow > 4<<20 {
			c.StreamWindow = 4 << 20
		}
		c.streamTop = max(c.streamTop, c.ConnWindow/2)
	}
	c.streamTop = max(c.streamTop, c.StreamWindow)
	if c.SendBuffer == 0 {
		c.SendBuffer = 8 << 20
	}
	if c.MaxAckDelay == 0 {
		c.MaxAckDelay = 5 * time.Millisecond
	}
	if c.MaxStreams == 0 {
		c.MaxStreams = 4096
	}
	if c.MaxPacket == nil {
		c.MaxPacket = func() int { return 1200 }
	}
	if c.Paths == nil {
		// Nothing below it keeps an account: one of its own, which hears
		// nothing and lets a first window go.
		c.Paths = OnePath(cc.New())
	}
	if c.Carried == nil {
		c.Carried = new(atomic.Uint64)
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}

var (
	// ErrClosed is the connection closed under the stream.
	ErrClosed = errors.New("stream: connection closed")
	// ErrReset is the stream aborted by either end.
	ErrReset = errors.New("stream: reset")
)

const (
	ackEvery     = 8  // acknowledge at once after this many packets that ask for one
	inTurn       = 64 // packets that arrived looked at in one turn of the loop
	maxPTOProbes = 2
	resetEnded   = 3  // reset code: what the stream was joined to is no more
	resetStopped = 4  // reset code: data for a stream closed here
	maxBatch     = 64 // packets handed to SendBatch at once, at most
	// pacingQuantum: packets due within this go out together, one wakeup and
	// one system call for them. The loop wakes when the next packet is due
	// within a quantum and sends what is due within two: a quantum's worth
	// each time, none of it later than it went one at a time. (Woken a
	// quantum before each packet and sending what was due within one, it
	// sent that packet and slept again: at 340 Mbit/s 24 000 turns of the
	// loop a second, 1.6 packets to a system call, and a quarter of the
	// processor time spent putting threads to sleep and waking them.)
	pacingQuantum  = time.Millisecond
	minPacketBytes = 256
	// noPacketPoll: how often the loop looks again while no packet can go.
	noPacketPoll = 20 * time.Millisecond
	// windowStep: the peer is told it may send further each time that has
	// moved on by this share of the window. What a sender can count on is
	// the window less a step, and less what it sends while the news travels:
	// told at each half, as it was, a window of 8 MB was worth 4, and a path
	// of 100 Mbit/s and 160 ms, with 2 MB on its way and 1 more sent before
	// the news arrives, was held back whenever that news came a trip late.
	windowStep = 8
	// creditStep: a stream's credit return, and the connection's, goes each
	// time as much has been read as this part of what is free.
	// Between words a sender uses a quarter of the credit it has left
	// (Stream.sendLimit), so what comes to stand unused is four such steps:
	// at an eighth it was half the window, for ever.
	creditStep = 32
	// The windows an end has unless it says otherwise (fWindows): what its
	// peer takes them to be until then. An end with smaller ones that is
	// spoken to first may be sent this much before its peer has heard, and
	// takes it: its first packet back says what it holds from then on.
	defaultStreamWindow = 8 << 20
	defaultConnWindow   = 32 << 20
)

// Conn is one end of a connection.
type Conn struct {
	cfg Config

	in     inbox
	wake   chan struct{}
	done   chan struct{}
	ended  chan struct{} // closed when the loop is over
	closeO sync.Once
	tell   bool          // the far end is to be told that it ended (Close); set before done is closed
	there  atomic.Bool   // the far end has said that it ended
	accept chan struct{} // opened has some

	mu      sync.Mutex // guards streams, theirs, opened, nextID, closed
	streams map[uint64]*Stream
	theirs  int       // how many of them the peer opened
	opened  []*Stream // those of them still to be accepted
	nextID  uint64
	closed  bool

	// Everything below belongs to the connection's goroutine.
	pn      uint64
	unacked []*sentPacket // the numbered packets sent, from the far end's settled mark up, in order
	listed  int           // their bytes
	settled uint64        // the bytes of those that were below it

	// The paths (lane.go), and the one at hand: what is said below of the
	// path is of that one. A turn begins and ends with the one that would
	// bring a packet soonest.
	*lane
	lanes []*lane
	quick *lane // the one that brings a packet there soonest, as it was last found
	main  *lane // the one for more than goes at once
	trial trial
	// There is more to send than a start is through with, and since when.
	long       bool
	longFrom   time.Time
	spread     int     // so many of them data may go over at once
	widest     int     // the largest of their windows
	worth      uint64  // the most that one of them carries in a round trip
	room       []Path  // for Config.Paths
	apart      bool    // the stream that goes first goes by another path than the main one (first)
	behind     bool    // the lane at hand takes from what goes last, not first
	owing      *stripe // the stripe a repair of which goes next, before what the streams have (first)
	behindTail bool    // the repairs of a stripe supplied because the sender stopped have gone, and nothing since

	ptoCount      int
	lastEliciting time.Time
	probesDue     int

	elicitedNoAk int
	ackThresh    int           // acknowledge after this many packets that ask for one (the peer's fAckFreq)
	ackDelay     time.Duration // or this long after the first of them
	peerAfSeq    uint64        // the peer's latest fAckFreq
	afSeq        uint64        // ours: the latest sent, and what it asked
	afThresh     int
	afDelay      time.Duration
	ackDue       time.Time
	ackNow       bool

	connPeerMax  uint64 // the peer lets us send this many new bytes in all
	peerWindow   uint64 // and each stream this far, to begin with (under mu)
	connTold     bool   // the peer has since said how far in all (fMaxData)
	windowsDue   bool   // this end's windows are not the usual ones, and still to be said
	saidWindow   uint64 // the largest a stream's has been, to the peer: the usual, this end's, or what it was in a program before this
	connSent     uint64
	connRecvMax  uint64 // what we have let the peer send
	credit       receiveCredit
	connRecvd    uint64 // highest offsets received, summed over streams
	connConsumed uint64
	ctrl         []ctrlFrame

	lastRecv     time.Time // when a packet last arrived
	lastSendAt   time.Time // when an ack-eliciting packet last went out
	pingDue      bool
	keepIn       time.Duration // how long a silence ends in one while streams are open (drawKeep)
	owed         int           // of Config.Owed, what no packet of this turn has left yet
	left         int           // and what the one being built leaves
	pingReq      chan struct{}
	astray       atomic.Bool // what is on its way will not arrive (Astray)
	strange      bool        // the far end may be another than was heard here (Ping), and has not been heard since
	dumpReq      chan chan string
	freezeReq    chan chan *Frozen
	halted       atomic.Bool // it is to be frozen (freeze.go)
	thawed       bool        // it was, and has not heard the far end since
	sentBytes    uint64      // handed to Send, every kind of packet
	sentPackets  uint64
	turns        [3]uint64  // turns of the loop: for a packet, for the timer, for anything else
	flushes      uint64     // calls of SendBatch
	fed          []*Stream  // streams this turn took bytes from: their writers are woken at its end
	trace        [24]string // the latest notable events, for Dump
	traceN       int
	out          *batch       // packets built and waiting for SendBatch
	aside        sender       // what sends them when there are many
	parallel     bool         // there is another processor for it
	spare        buffers      // of packets sent and packets that came
	trimmed      time.Time    // when spare last was
	rested       bool         // nothing has come since rest
	most         int          // packets taken from in at once, lately
	frames       []sentFrame  // of the packet being built
	records      []sentPacket // for the packets to come, made many at a time
	headLen      int          // the bytes of the packet being built that every packet begins with
	shorts       bool         // its peer reads the short forms (Config.Reads312)
	last         int          // where in it a LAST begins, if it has one
	sendErrAt    time.Time    // when a failed Send was last logged
	sendErrCount int

	odds      odds
	back      lossShare     // what the way back loses, to size by until a path has counted anything of its own (sizing)
	dgOut     []outDatagram // datagrams queued to go (datagram.go), under mu
	dgWait    atomic.Bool   // there are some
	dgSent    uint64        // under mu
	dgDropped uint64        // under mu
	dgRecv    uint64        // under mu
	dgOverrun uint64        // under mu; received, and dropped unread: the stream held maxDatagramsIn
	newData   bool          // the packet being built carries data never sent before
	sooner    bool          // and data of a stream let go before one that has sent more lately (fill)
	beside    bool          // and nothing but what somebody waits for beside a download (waited): it is of another stripe than that's
	ready     []*Stream     // the streams with something to send, the one that has sent least lately last: it goes next
	halvedAt  time.Time     // when what the streams sent lately was last halved
	busiest   uint64        // the most that any stream has sent lately
	backlog   uint64        // bytes the streams hold unsent
	lostCount uint64
	delivered uint64 // bytes that the far end has counted, on all the paths
	ptoTotal  uint64

	// Stripes (stripe.go), sending: those not yet whole at the far end, in
	// order; the one packets still join; those to review.
	stripes                      []*stripe
	live                         int // of them, not yet done
	touched                      []*stripe
	supply                       []*stripe // those being sent repairs, oldest first
	certify                      bool      // the stripes at the end of what there was to send are to be made certain when nothing else goes (certainty)
	lastMember                   uint64    // the last packet put in a stripe
	peerMark                     uint64    // the highest watermark a packet known to have arrived carried
	markDue                      time.Time // when a ping goes to carry a later one (markDelay)
	repairsSent                  uint64    // repair packets sent
	repaired                     uint64    // stripes they were sent for
	stripesClosed, stripePackets uint64    // stripes closed, and the packets in them
	lastWhole                    bool      // the last of a stream's was coded whole

	// Stripes of datagrams (brief.go).
	lostAgain  float64       // how likely the path loses the next packet too, by the far end's count (arrivals.lostAgain)
	crowded    time.Time     // when a datagram last waited longer than briefSpan to go
	openBrief  *stripe       // the open stripe of datagrams, or of what goes beside a download
	briefDue   time.Time     // when it closes
	briefAt    time.Time     // when the last packet of datagrams went
	briefGap   time.Duration // the longest lately between two
	briefs     []*stripe     // the stripes of datagrams not known to be done or past use
	briefOut   int           // what is on its way of them (briefFlight)
	briefStale bool          // and has to be counted again

	// And receiving: the packets at and above the peer's watermark, the
	// repairs of stripes not yet whole, the stripes that are, and the
	// account the reports say.
	store recvStore
	sets  []*recvSet
	arr   arrivals // the account of what has arrived, as the reports say it (tally.go)
	// The report last written: its stripes, and whether it spoke of all of
	// them, or as many as fit; and when one that did last went.
	named   []heldStripe
	tellAll bool
	toldAll time.Time
	far     farState // and the far end's, as its last report said it
	ways    []uint64 // below which it waits for nothing more of what went by each path
	// Reports that go again by themselves, if nothing else sends one
	// (reportsSent): tellWhole of them after a stripe became whole, retell
	// after one that said something new, which is what news marks; repeating
	// says the report now due is such a repeat.
	tellWhole   int
	news        bool
	retell      int
	repeating   bool
	repairBytes uint64
	rebuilt     uint64 // packets rebuilt from repairs
	// the peer's repairs: arrived; for a stripe already whole; held by a stripe beyond its need when it became whole
	repairsIn, repairsLate, repairsOver uint64

	snap             Stats // published by the loop under mu, for Stats
	full             Stats // the last snap whose path was measured, where the one since is not of such (Measured)
	fullAt           time.Time
	connConsumedBase uint64                // what streams since forgotten had consumed
	forgotten        map[uint64]goneStream // streams forgotten lately
}

// goneStream is a stream forgotten lately: a peer's is not opened again by a
// late packet, and what still arrives for any is taken as read.
type goneStream struct {
	at   time.Time
	high uint64 // its highest offset received
}

type ctrlFrame struct {
	typ  byte
	id   uint64
	max  uint64
	off  uint64
	code byte
}

// sentPacket is a packet that asks for an acknowledgement, and what became
// of it.
type sentPacket struct {
	pn     uint64
	at     time.Time
	size   int
	frames []sentFrame
	room   [1]sentFrame // for frames: most packets have one

	mark   uint64  // the watermark it carried
	st     *stripe // the stripe it is of, or is a repair of
	repair bool    // a repair of st
	on     *lane   // the path it went on
	b      []byte  // the packet as it went, until st has it laid out for coding or is whole
	own    int     // where in b its own content begins, behind the reports: what st has of it
	must   bool    // something in it has to arrive
	in     bool    // the far end has it: below the number nothing is missing under, or its stripe is whole
}

type sentFrame struct {
	id, len uint64
	typ     byte
	fin     bool
}

// New starts a connection. Feed it the packets that arrive with Receive.
func New(cfg Config) *Conn {
	c := newConn(cfg)
	go c.run()
	return c
}

// newConn is a connection whose loop is not running: New starts it, and tests
// that drive the loop's parts themselves leave it off.
func newConn(cfg Config) *Conn {
	cfg.defaults()
	c := &Conn{
		cfg:         cfg,
		in:          inbox{ready: make(chan struct{}, 1)},
		wake:        make(chan struct{}, 1),
		done:        make(chan struct{}),
		ended:       make(chan struct{}),
		out:         new(batch),
		parallel:    runtime.GOMAXPROCS(0) > 1,
		accept:      make(chan struct{}, 1),
		streams:     make(map[uint64]*Stream),
		connPeerMax: defaultConnWindow,
		peerWindow:  defaultStreamWindow,
		windowsDue:  cfg.StreamWindow != defaultStreamWindow || cfg.ConnWindow != defaultConnWindow,
		saidWindow:  max(defaultStreamWindow, cfg.StreamWindow),
		connRecvMax: cfg.ConnWindow,
		forgotten:   make(map[uint64]goneStream),
		pingReq:     make(chan struct{}, 1),
		dumpReq:     make(chan chan string),
		freezeReq:   make(chan chan *Frozen),
		lastRecv:    time.Now(),
		spare:       buffers{most: int(cfg.ConnWindow / (8 * 1400))},
	}
	if cfg.Client {
		c.nextID = 1
	} else {
		c.nextID = 2
	}
	c.ackThresh, c.ackDelay = ackEvery, cfg.MaxAckDelay
	c.drawKeep()
	c.look()
	if r := cfg.Resume; r != nil {
		c.path.Resume(*r)
		if c.loss.seen == 0 {
			c.loss.remember(max(r.Seen, r.Loss))
		}
	}
	return c
}

// Receive hands the connection a packet that arrived, and copies it. It does
// not block.
func (c *Conn) Receive(p []byte) { c.ReceiveOn(0, p) }

// ReceiveOn is Receive of a packet that came by the path so numbered.
func (c *Conn) ReceiveOn(path uint8, p []byte) { c.in.put(p, path, c.cfg.ConnWindow) }

// buffers is those of packets done with, kept for packets to come. At a
// gigabit a second one end goes through a hundred megabytes of them in that
// second: made anew each time, a fifth of the processor's time went into
// making them and collecting them.
type buffers struct {
	b     [][]byte
	most  int // that are kept: an eighth of the connection's window
	least int // the fewest there have been since trim
}

// get is a buffer with room for n bytes, empty.
func (s *buffers) get(n int) []byte {
	for len(s.b) > 0 {
		if b := s.pop(); cap(b) >= n {
			if k := len(s.b); k > 0 {
				near.Write(s.b[k-1]) // the next
			}
			return b[:0]
		}
	}
	return slices.Grow([]byte(nil), n)
}

// pop is the last put.
func (s *buffers) pop() []byte {
	k := len(s.b) - 1
	b := s.b[k]
	s.b[k], s.b = nil, s.b[:k]
	s.least = min(s.least, k)
	return b
}

// put takes a buffer that nothing refers to any more.
func (s *buffers) put(b []byte) {
	if poison {
		for i := range b[:cap(b)] {
			b[:cap(b)][i] = 0xdb
		}
	}
	if len(s.b) < s.most {
		s.b = append(s.b, b)
	}
}

// trim lets go of as many as were there all the time since the last trim:
// they come back a stripe or many at once, and are kept for that.
func (s *buffers) trim() {
	k := copy(s.b, s.b[s.least:])
	clear(s.b[k:])
	s.b, s.least = s.b[:k], k
}

// poison is for tests: what is put back is overwritten, so that a use of it
// after that shows.
var poison bool

// inbox is the packets that have arrived and wait for the loop, as many
// bytes as the peer was told it may send ahead. Dropping one for the loop
// being behind reads as the path's loss, and the repairs for it are more work
// for the loop: held to 4096 packets, a connection fell to a quarter of its
// rate and stayed there.
type inbox struct {
	mu    sync.Mutex
	q     []arrived
	bytes uint64
	spare buffers       // for the next of them
	ready chan struct{} // holds one while there may be some to take
}

// arrived is a packet in the inbox, the loop's skid buffer, and the path it came by.
type arrived struct {
	b    []byte
	path uint8
}

func (a *inbox) put(p []byte, path uint8, limit uint64) {
	a.mu.Lock()
	if a.bytes += uint64(len(p)); a.bytes > limit {
		a.bytes -= uint64(len(p))
		a.mu.Unlock()
		return
	}
	a.q = append(a.q, arrived{append(a.spare.get(len(p)), p...), path})
	first := len(a.q) == 1
	a.mu.Unlock()
	if first {
		a.again()
	}
}

func (a *inbox) again() {
	select {
	case a.ready <- struct{}{}:
	default:
	}
}

// take is all there are, for room, empty, in their place. The next to come
// find want buffers there, from spare, or what it has.
func (a *inbox) take(room []arrived, spare *buffers, want int) []arrived {
	a.mu.Lock()
	defer a.mu.Unlock()
	q := a.q
	a.q, a.bytes = room, 0
	for len(a.spare.b) > want {
		spare.b = append(spare.b, a.spare.pop())
	}
	for len(a.spare.b) < want && len(spare.b) > 0 {
		a.spare.b = append(a.spare.b, spare.pop())
	}
	return q
}

// rest lets go of the room for more, if there is nothing in it.
func (a *inbox) rest() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.q) == 0 {
		a.q = nil
	}
	a.spare.b, a.spare.least = nil, 0
}

// Close ends the connection; its streams fail with ErrClosed. The far end is told
// (farewell): it would keep what it holds for this one until it had heard nothing for
// its IdleTimeout, tens of megabytes of a download.
func (c *Conn) Close() { c.end(true) }

// Drop ends it without a word: the far end has ended it, or is no longer where what is
// sent goes.
func (c *Conn) Drop() { c.end(false) }

// Ended is closed once the connection, closed, has sent the last it sends.
func (c *Conn) Ended() <-chan struct{} { return c.ended }

// EndedThere says that it was the far end that ended it, and said so.
func (c *Conn) EndedThere() bool { return c.there.Load() }

func (c *Conn) end(tell bool) {
	c.closeO.Do(func() {
		c.tell = tell
		c.mu.Lock()
		c.closed = true
		ss := make([]*Stream, 0, len(c.streams))
		for _, s := range c.streams {
			ss = append(ss, s)
		}
		c.mu.Unlock()
		close(c.done)
		for _, s := range ss {
			s.fail(ErrClosed)
		}
	})
}

// sayFarewell says a connection's eop, the last of it: that it is over, in a report, which
// the far end reads whatever it thinks of the packet's numbers. Nothing comes after it to
// make up for one lost, so it goes as often as a report does that nothing may follow
// (reportsSent), and about as far apart, by every path, behind what went there. Each is
// of a length of its own, and they go at no beat: three alike would be how every
// connection of this kind ends.
func (c *Conn) sayFarewell() {
	for n := max(c.reportTimes(), reportRepeat); n > 0; n-- {
		c.each(func() { _ = c.cfg.Send(c.id, Farewell(), true) })
		if n > 1 {
			time.Sleep(time.Duration((0.5 + mrand.Float64()) * float64(c.reportGap())))
		}
	}
}

func farewell(times int) []byte { return reportPart(nil, bytes.Repeat([]byte{fGone}, times)) }

// IsFarewell says that p ends the connection it is for and does nothing else: it is no
// reason to start one.
func IsFarewell(p []byte) bool {
	return len(p) > 2 && len(ownPart(p)) == 0 && bytes.Count(p[2:], []byte{fGone}) == len(p)-2
}

// Farewell is a packet that ends the far end's connection, for whom there is none like it here.
func Farewell() []byte { return farewell(1 + mrand.IntN(40)) }

// Begins says that p may be of a connection that has only begun: its sender is done with none
// of its packets. One that is done with some, or reports what came, has been heard by somebody.
func Begins(p []byte) bool {
	r := reader{b: ownPart(p)}
	pn := r.uv()
	return pn-r.uv() == 1 && r.err == nil
}

// gone ends a connection whose far end has been talking to another (this
// side restarted, or dropped the one it had): its report named a packet this
// one never sent.
func (c *Conn) gone() {
	c.cfg.Logf("stream: the far end reports packets this connection never sent: it was talking to another; closing")
	c.Close()
}

// Ping makes the connection send a packet that asks for an acknowledgement:
// after the path under it changes, so that the far end learns the new one. And
// the far end may have begun anew: until it is heard, what goes to it says what has
// been heard here, for it to see by the first of that to arrive (gone). Once it
// has sent as many packets as that is, it no longer can.
func (c *Conn) Ping() {
	select {
	case c.pingReq <- struct{}{}:
	default:
	}
}

// Astray is Ping where what this end has on its way will not arrive: the far end has begun anew, or
// what the path led through is gone. It is sent again at once.
func (c *Conn) Astray() {
	c.astray.Store(true)
	c.Ping()
}

// Dump describes the connection's state, for diagnosis.
func (c *Conn) Dump() string {
	r := make(chan string, 1)
	select {
	case c.dumpReq <- r:
		return <-r
	case <-c.done:
		return "closed"
	case <-time.After(time.Second):
		return "the connection's loop did not answer"
	}
}

// note records an event for Dump.
func (c *Conn) note(format string, a ...any) {
	c.trace[c.traceN%len(c.trace)] = time.Now().Format("15:04:05.000000 ") + fmt.Sprintf(format, a...)
	c.traceN++
}

func (c *Conn) dump(now time.Time) string {
	var b strings.Builder
	for i := c.traceN - len(c.trace); i < c.traceN; i++ {
		if i >= 0 {
			fmt.Fprintf(&b, "  | %s\n", c.trace[i%len(c.trace)])
		}
	}
	for _, l := range c.lanes {
		role := ""
		switch {
		case l == c.main:
			role = "the main one, "
		case l.helps:
			role = fmt.Sprintf("helps at %.2f, ", c.yields(l))
		}
		fmt.Fprintf(&b, "path %d here %v, %squeue heard %v and alike %v: on the way %d window %d rtt %v bw %.0f paced %.0f filled %v, out %v over %v, stood %v, loss %.3f, brings a packet in %v, next in %v, limited %v, its stripe open %v, far end waits from %d\n", l.id, l.here, role, l.seen, l.alike, l.pv.InFlight, l.pv.Window, l.pv.SRTT,
			l.pv.Bandwidth, l.pv.Pacing, l.pv.Filled, l.pv.Out-l.pv.OutLeast, l.pv.OutLeast, l.pv.Stood, l.pv.OwnLoss, l.bring(1300, 1, now), l.nextSend.Sub(now), l.limited, l.open != nil, c.passed(l))
	}

	v := &c.pv
	fmt.Fprintf(&b, "path round %d filled %v sender-limited until %d (delivered %d)\n", v.Round, v.Filled, v.LimitedUntil, v.Delivered)
	fmt.Fprintf(&b, "pn %d on the path %d window %d unsettled %d (%d B) srtt %v minrtt %v pto#%d probes %d ping %v rate %s bw %.0f nextSend %v lastRecv %v ago lossTime %v ackDue %v ctrl %d conn sent %d/%d recv %d/%d",
		c.pn, v.InFlight, v.Window, len(c.unacked), c.listed, v.SRTT, v.MinRTT, c.ptoCount, c.probesDue, c.pingDue, v.Mode, v.Bandwidth,
		c.nextSend.Sub(now), now.Sub(c.lastRecv), !c.arr.settleDue().IsZero(), !c.ackDue.IsZero(), len(c.ctrl), c.connSent, c.connPeerMax, c.connRecvd, c.connRecvMax)
	fmt.Fprintf(&b, "\nstripes %d not whole, %d being sent repairs, loss %.3f | receiving from %d: %d packets tracked, %d bytes kept, %d stripes known",
		len(c.stripes), len(c.supply), c.loss.share, c.store.base, len(c.store.slots), c.store.held, len(c.sets))
	for i, s := range c.stripes {
		if i >= 6 {
			fmt.Fprintf(&b, "\n  ...")
			break
		}
		fmt.Fprintf(&b, "\n  stripe %d: %d packets (%d that must arrive), closed %v done %v; on their way %d, held at the far end %d and %d repairs, missing %d; repairs on their way %d, made %d, supplied to %.2f",
			s.first, s.k, s.must, s.closed, s.done, s.fly, s.got, s.repGot, s.missing(), s.repFly, s.nextR, s.aim)
	}
	c.mu.Lock()
	for id, s := range c.streams {
		s.mu.Lock()
		fmt.Fprintf(&b, "\n  stream %d local %v open %v/%v sent %d (%d not yet there) buf %d fin %v/%v/%v peerMax %d | recv next %d high %d max %d fin %v segs %d readBuf %d err %v",
			id, s.local, s.openSent, s.openAcked, s.sendNext, s.unacked, s.sendQ.len(), s.writeClosed, s.finSent, s.finAcked, s.peerMax,
			s.recvNext, s.recvHigh, s.recvMax, s.finRecv, len(s.segs), s.readQ.len(), s.err)
		s.mu.Unlock()
	}
	c.mu.Unlock()
	return b.String()
}

// Done is closed when the connection is.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Open starts a stream to addr (the far end connects there). Data written to it
// goes out at once, in the same packet as the request when it is there in time:
// nothing waits for the far end to answer.
func (c *Conn) Open(addr string) (*Stream, error) {
	if len(addr) > 255 {
		return nil, errors.New("stream: address too long")
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	s := newStream(c, c.nextID, addr, true)
	c.nextID += 2
	c.streams[s.id] = s
	c.mu.Unlock()
	c.signal()
	return s, nil
}

// Accept waits for a stream the peer opened.
func (c *Conn) Accept(ctx context.Context) (*Stream, error) {
	for {
		select {
		case <-c.accept:
		case <-c.done:
			return nil, ErrClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if c.halted.Load() {
			c.offer() // for the next who asks
			return nil, ErrHalted
		}
		c.mu.Lock()
		if len(c.opened) == 0 {
			c.mu.Unlock()
			continue
		}
		s := c.opened[0]
		if c.opened = c.opened[1:]; len(c.opened) == 0 {
			c.opened = nil
		} else {
			c.offer()
		}
		c.mu.Unlock()
		return s, nil
	}
}

// offer says that a stream waits to be accepted.
func (c *Conn) offer() {
	select {
	case c.accept <- struct{}{}:
	default:
	}
}

// Stats is a snapshot of the connection's estimates.
type Stats struct {
	ReceiveCap  uint64
	ReadBytes   uint64
	RepairBytes uint64
	// The path's, as its account has them (cc.View).
	SRTT, MinRTT time.Duration
	Bandwidth    float64 // bytes per second
	Cwnd         int
	Inflight     int
	Streams      int
	// Repairs counts repair packets sent, and Repaired the stripes they went
	// for; Rebuilt, packets rebuilt from the peer's. Stripes counts the
	// stripes closed, and StripePackets the packets in them.
	Repairs, Repaired, Rebuilt uint64
	Stripes, StripePackets     uint64
	Whole                      bool // the last stripe closed was coded whole
	// RepairsIn counts the peer's repair packets that arrived; RepairsLate,
	// those of them that came for a stripe already whole; RepairsOver, those a
	// stripe held beyond what it needed when it became whole.
	RepairsIn, RepairsLate, RepairsOver uint64
	// Lost counts the path's packets that did not arrive, by its account,
	// while this connection sent on it; PTOs, probe timeouts. Lateness is
	// how late the peer's packets out of order have been, lately.
	Lost, PTOs uint64
	Lateness   time.Duration
	// Datagrams sent, dropped before they could go (too old, the queue full,
	// too large), received, and received but dropped unread because the
	// reader fell maxDatagramsIn behind.
	DatagramsSent, DatagramsDropped, DatagramsRecv, DatagramsOverrun uint64
	// Filled says startup has seen the pipe full at least once (the bandwidth
	// estimate is the path's, not a guess); Loss is the random loss measured,
	// or -1 when none was.
	Filled bool
	Loss   float64
	// SentBytes and SentPackets count what was handed to Send, every kind of
	// packet; DeliveredBytes, what the far end has counted on the paths.
	SentBytes, SentPackets, DeliveredBytes uint64
	// Turns counts the turns of the connection's loop, by what woke it: a
	// packet that arrived, its timer, anything else (an application's write
	// or read, a ping). Flushes counts the batches handed to SendBatch.
	// Each turn is a sleep and a wake, and each batch a system call.
	Turns   [3]uint64
	Flushes uint64
	// Mode is the rate control's state ("startup", "drain", "probe-bw",
	// "probe-rtt"); PacingRate what it sends at now, bytes per second, the
	// loss it makes up for included; LossFactor that share; LossBelow and
	// LossAt the loss of packets sent below the estimated rate and at it;
	// Overdriven that the second is markedly the higher.
	Mode              string
	PacingRate        float64
	LossFactor        float64
	LossBelow, LossAt float64
	Overdriven        bool
	Knee              float64       // bytes per second: the rate held as the path's knee, 0 for none
	PathRTT           time.Duration // the shortest round trip the rate control goes by: the path's, with no queue on it
	// PacketLoss is the share of packets lost lately, whatever lost them.
	PacketLoss float64
	// Resume says what became of Config.Resume: "" (there was none),
	// "waiting" (for a round trip and more to send than the initial window),
	// "jumped", "validated", "retreated" or "not used: ...".
	Resume string
	// Keep is the queue the rate keeps on the way out while it cruises: the
	// longest the sender went lately without sending while it had something
	// to send.
	Keep time.Duration
}

// Stats reads the estimates as the connection last published them.
func (c *Conn) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snap
}

// Measured is Stats as they last were with the path measured (Filled), and
// when that was: now, while it is, and before the connection went over to a
// path it has not measured yet.
func (c *Conn) Measured() (st Stats, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.snap.Filled || !c.full.Filled {
		return c.snap, time.Now()
	}
	return c.full, c.fullAt
}

// publish refreshes what Stats returns; the loop calls it.
func (c *Conn) publish() {
	v := &c.pv // of the path at hand, until there is a main one
	if c.main != nil {
		v = &c.main.pv
	}
	st := Stats{ReceiveCap: c.credit.limit, ReadBytes: c.connConsumed, RepairBytes: c.repairBytes, SRTT: v.SRTT, MinRTT: v.MinRTT, Bandwidth: v.Bandwidth, Cwnd: v.Window, Inflight: v.InFlight,
		Repairs: c.repairsSent, Repaired: c.repaired, Rebuilt: c.rebuilt,
		RepairsIn: c.repairsIn, RepairsLate: c.repairsLate, RepairsOver: c.repairsOver,
		Stripes: c.stripesClosed, StripePackets: c.stripePackets, Whole: c.lastWhole,
		Lost: c.lostCount, PTOs: c.ptoTotal, Lateness: c.arr.lateness(),
		Filled: v.Filled, Loss: -1, Resume: v.Resume,
		SentBytes: c.sentBytes, SentPackets: c.sentPackets, DeliveredBytes: c.delivered,
		Turns: c.turns, Flushes: c.flushes,
		Keep: v.Keep, Mode: v.Mode, PacingRate: v.Pacing, LossFactor: v.LossFactor,
		LossBelow: v.LossBelow, LossAt: v.LossAt, Overdriven: v.Overdriven, Knee: v.Knee, PathRTT: v.MinRTT,
		PacketLoss: c.loss.share}
	if v.LossKnown {
		st.Loss = v.LossBelow
	}
	c.mu.Lock()
	st.Streams = len(c.streams)
	st.DatagramsSent, st.DatagramsDropped, st.DatagramsRecv, st.DatagramsOverrun = c.dgSent, c.dgDropped, c.dgRecv, c.dgOverrun
	if c.snap.Filled && !st.Filled {
		c.full, c.fullAt = c.snap, time.Now()
	}
	c.snap = st
	c.mu.Unlock()
}

func (c *Conn) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Conn) run() {
	defer close(c.ended)
	defer c.aside.ends()
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	var in []arrived // taken from c.in, and looked at up to next
	next := 0
	for {
		select {
		case <-c.in.ready:
			c.turns[0]++
			c.rested = false
			// All that waits was here by now: the clock read again would only
			// add to a packet's round trip the time the others took.
			now := time.Now()
			for i := 0; ; i++ {
				if i == inTurn { // and reply to these first
					c.in.again()
					break
				}
				if next == len(in) {
					if in, next = c.in.take(in[:0], &c.spare, maxBatch+2*c.most), 0; len(in) == 0 {
						break
					}
					c.most = max(c.most, len(in))
				}
				if next+1 < len(in) {
					near.Read(in[next+1].b)
				}
				if p := in[next]; !c.onPacketOn(p.path, p.b, now) {
					c.spare.put(p.b)
				}
				in[next] = arrived{}
				next++
			}
		case <-c.wake:
			c.turns[2]++
		case <-c.pingReq:
			c.turns[2]++
			c.pingDue = true
			if c.strange = !c.arr.topAt.IsZero(); c.strange {
				c.reportWhole(0)
			}
			if c.astray.Swap(false) && !c.thawed { // else the far end is to say first what it has
				for _, l := range c.lanes {
					for int(l.id) >= len(c.ways) {
						c.ways = append(c.ways, 0)
					}
					c.laneGone(l)
				}
			}
		case r := <-c.dumpReq:
			r <- c.dump(time.Now())
		case r := <-c.freezeReq:
			r <- c.freeze()
			return
		case <-t.C:
			c.turns[1]++
		case <-c.done:
			if c.tell {
				c.sayFarewell()
			}
			return
		}
		now := time.Now()
		c.takeSent(now)
		c.look()
		c.onTimers(now)
		c.sendAll(now)
		c.reap()
		c.publish()
		if c.idles() && now.Sub(c.lastRecv) >= restAfter {
			if c.rest(); next == len(in) {
				in, next = nil, 0
			}
		} else if now.Sub(c.trimmed) >= time.Second {
			c.spare.trim()
			c.trimmed, c.most = now, c.most/2
		}
		t.Reset(c.nextDeadline(time.Now()))
	}
}

// restAfter is how long nothing is under way before a connection is at rest: between one
// question and the next what it has at hand spares it getting that anew.
const restAfter = time.Second

// idles says that nothing this end sent is under way, and it has not been at rest since.
func (c *Conn) idles() bool { return !c.rested && c.live == 0 }

// rest gives back what is left at hand of a transfer. There are as many connections at rest
// as a server has clients that look at something else, and each had megabytes.
func (c *Conn) rest() {
	c.rested = true
	c.in.rest()
	c.spare.b, c.spare.least, c.most = nil, 0, 0
	// The peer says with its next packet up to where all is done with. What is here without
	// a gap is, but for what a stripe that has not been found whole may still want.
	w := c.store.base
	for _, sl := range c.store.slots {
		if !sl.got || sl.b != nil {
			break
		}
		w++
	}
	c.recvAdvance(w)
	c.store.slots = slices.Clone(c.store.slots)
	c.arr.rest()
	for _, o := range c.arr.by {
		if o != nil {
			o.rest()
		}
	}
}

// ---- receiving ----

// onPacketOn takes a packet that arrived by path, and says whether p is kept,
// until the stripe it is of is whole.
func (c *Conn) onPacketOn(path uint8, p []byte, now time.Time) (kept bool) {
	var room [inlineFrames]frame
	pn, below, frames, err := parsePacketInto(p, room[:])
	if err != nil || below > pn {
		return false
	}
	c.lastRecv, c.strange = now, false
	// What the peer reports of what arrived there comes first, and by itself
	// when it has nothing else to send: it has no number, and none of what
	// follows -- what is counted, kept, acknowledged -- is about it.
	nr := 0
	for nr < len(frames) && isReport(frames[nr].typ) {
		nr++
	}
	c.onFrames(frames[:nr], now)
	again := slices.ContainsFunc(frames[:nr], func(f frame) bool { return f.typ == fCopy })
	if frames = frames[nr:]; pn == 0 {
		return false
	}
	c.recvAdvance(pn - below)
	// A packet with a number asks to be reported. One that says it is of a stripe is kept, to rebuild
	// the stripe's others with.
	eliciting := false
	var repair *frame
	of, index, brief := memberOf(pn, frames)
	for i := range frames {
		switch frames[i].typ {
		case fTally, fMember:
		case fRepair:
			eliciting, repair = true, &frames[i]
		default:
			eliciting = true
		}
	}
	isMember := of != 0
	// Below the watermark nothing is new: what mattered there has arrived.
	dup := c.store.got(pn)
	gap := false // one of its stripe, sent before it by the same path, has not come
	if !dup {
		// What cannot be kept is dropped unacknowledged, as the path might
		// have dropped it: the sender counts on what it hears acknowledged
		// being held. A repair is held by its stripe, however far above the
		// watermark its own number is: the oldest stripe must never keep out
		// what it waits for.
		if (isMember && (c.store.held > c.recvCap() || !c.setFits(of, pn))) || (repair != nil && !isMember && !c.setFits(repair.off, repair.off+repair.max)) {
			return false
		}
		var keep []byte
		if isMember {
			keep = p
		}
		if !c.store.put(pn, keep, of, index) && repair == nil {
			return false
		}
		if isMember {
			kept = c.store.slot(pn) != nil // below the watermark none is
			c.setOf(of, brief).got++
		}
	}
	// One that has gone by another path than its stripe's as well says nothing of that.
	if i, ok := c.findSet(of); ok && isMember && !again {
		set := c.sets[i]
		if c.reads312() { // else its stripes go one after another, whatever path they come by
			set.path = path
		}
		gap = index > set.next
		set.next = max(set.next, index+1)
	}
	// The sender waits to hear of a number given up, and of one it was told
	// was missing that came after all. Of a packet that is only out of
	// order, within the wait, there is nothing to tell it.
	top, settled := c.arr.top, c.arr.settled
	c.arr.add(pn, now, !dup)
	c.arr.addBy(path, pn, now, gap)
	if pn > top || gap {
		if c.arr.settle(now, c.rtt()) {
			c.ackNow = true
		}
	} else if eliciting && pn < settled {
		c.ackNow = true
	}
	if eliciting {
		c.news = true
		if c.repeating && c.tellWhole == 0 {
			// A report waited to be said again because nothing followed it.
			// Something has: what is said now is said in its own time, as
			// if none had waited.
			c.ackDue, c.repeating = time.Time{}, false
		}
		c.elicitedNoAk++
		if c.elicitedNoAk >= c.ackThresh {
			c.ackNow = true
		} else if c.ackDue.IsZero() {
			c.ackDue = now.Add(c.ackDelay)
		}
	}
	if dup {
		return false
	}
	c.onFrames(frames, now)
	if isMember && len(c.sets) > 0 {
		c.setsOnData(of, now)
	}
	return kept
}

// memberOf reads from a packet's frames which stripe it is of, by the
// stripe's first packet, and its index there; 0 if it is of none.
func memberOf(pn uint64, frames []frame) (first uint64, index int, brief bool) {
	for i := range frames {
		if f := &frames[i]; f.typ == fMember && f.off < pn && f.id < stripeMax {
			return pn - f.off, int(f.id), f.brief
		}
	}
	return 0, 0, false
}

// onRebuilt takes a packet rebuilt from repairs. It has reached this end,
// but the path lost it: it is not acknowledged as one that arrived.
func (c *Conn) onRebuilt(b []byte, now time.Time) {
	var room [inlineFrames]frame
	pn, _, frames, err := parsePacketInto(b, room[:])
	if err != nil || c.store.got(pn) || !c.store.put(pn, nil, 0, 0) { // its stripe is whole: where it was in it no longer matters
		return
	}
	c.rebuilt++
	c.onFrames(slices.DeleteFunc(frames, func(f frame) bool { return f.typ == fRepair }), now) // what rode with it is stale
}

// onFrames acts on a packet's frames.
func (c *Conn) onFrames(frames []frame, now time.Time) {
	for i := range frames {
		f := &frames[i]
		switch f.typ {
		case fTally:
			var ways []byte
			for _, g := range frames[i+1:] {
				if g.typ == fWays {
					ways = g.data
				}
			}
			c.onTally(f.tally, ways, now)
		case fWays, fCopy: // with the tally before it; and what onPacketOn has seen to
		case fAgain:
			c.lostAgain = min(float64(f.id)/againUnit, 1)
		case fGone: // and nothing behind it is anything else
			c.cfg.Logf("stream: the far end has ended the connection, or has none like it: closing")
			c.there.Store(true)
			c.Drop()
			return
		case fRepair:
			c.onRepair(f, now)
		case fDatagram:
			c.Datagram(f.id, append([]byte(nil), f.data...))
		case fAckFreq:
			if f.id > c.peerAfSeq {
				c.peerAfSeq = f.id
				c.ackThresh = int(min(max(f.max, 1), ackEvery))
				c.ackDelay = min(time.Duration(f.off)*time.Microsecond, c.cfg.MaxAckDelay)
			}
		case fStream:
			if s := c.peerStream(f.id); s != nil {
				c.onStreamData(s, f.off, f.data, f.fin)
			} else {
				c.lateData(f.id, f.off+uint64(len(f.data)))
			}
		case fOpen:
			if s := c.peerStream(f.id); s != nil {
				s.mu.Lock()
				announce := s.addr == "" && !s.accepted
				s.addr = f.addr
				s.accepted = s.accepted || announce
				s.mu.Unlock()
				if announce {
					c.mu.Lock()
					c.opened = append(c.opened, s)
					c.mu.Unlock()
					c.offer()
				}
			}
		case fWindows:
			// What the far end holds, where it is not the usual: every
			// stream begins there, and those it has not yet moved on stand
			// there now.
			if !c.connTold {
				c.connPeerMax = f.max
			}
			c.mu.Lock()
			c.peerWindow = f.id
			for _, s := range c.streams {
				s.mu.Lock()
				if !s.peerTold {
					s.peerMax = f.id
				}
				s.mu.Unlock()
			}
			c.mu.Unlock()
		case fMaxData:
			if f.id == 0 {
				c.connTold = true
				if f.max > c.connPeerMax {
					c.connPeerMax = f.max
				}
			} else if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				if f.max >= s.peerMax || !s.peerTold { // the same again: its reader has read on (queueWindowUpdates)
					s.peerMax, s.heardAt = f.max, s.sendNext
				}
				s.peerTold = true
				s.mu.Unlock()
			}
		case fReset:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.resetRecv = true
				s.writeOffLocked()
				s.mu.Unlock()
				s.fail(ErrReset)
			} else {
				c.givenUp(f.id, now)
			}
		}
	}
}

// givenUp notes that the peer has reset a stream of its own that nothing was heard of yet. What
// opens it is late, or lost and still to be rebuilt, and is not to open it: the peer knows of
// it no more, and it would be here for as long as the connection.
func (c *Conn) givenUp(id uint64, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, gone := c.forgotten[id]; !gone && (id%2 == 1) != c.cfg.Client {
		c.forgotten[id] = goneStream{at: now}
	}
}

func (c *Conn) stream(id uint64) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streams[id]
}

// peerStream finds a stream by number, making one when the peer opens it.
func (c *Conn) peerStream(id uint64) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, full := c.peerStreamLocked(id)
	if full {
		// Refused, and said to be; what it sends all the same is given back to the
		// connection's window (lateData).
		c.forgotten[id] = goneStream{at: time.Now()}
		c.ctrl = append(c.ctrl, ctrlFrame{typ: fReset, id: id, code: 1})
	}
	return s
}

// peerStreamLocked is peerStream under c.mu; full: there are as many as there may be.
func (c *Conn) peerStreamLocked(id uint64) (s *Stream, full bool) {
	if s := c.streams[id]; s != nil {
		return s, false
	}
	peerOdd := !c.cfg.Client
	if id == 0 || (id%2 == 1) != peerOdd || c.closed {
		return nil, false // ours and gone, or not a number the peer may use
	}
	if _, gone := c.forgotten[id]; gone {
		return nil, false // finished here; this is a late copy
	}
	if c.theirs >= c.cfg.MaxStreams {
		return nil, true
	}
	s = newStream(c, id, "", false)
	c.streams[id] = s
	c.theirs++
	return s, false
}

func (c *Conn) onStreamData(s *Stream, off uint64, data []byte, fin bool) {
	end := off + uint64(len(data))
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(data) > 0 {
		s.answer = 0
	}
	// A peer that has not heard this end's windows takes them for the usual
	// ones: what it sends by that is taken, not held against it.
	past := end < off || end > s.recvMax+c.saidWindow-c.cfg.StreamWindow
	// The peer counted what it sent against the connection's window, whatever
	// becomes of the stream: of one that is reset it is taken as read, and
	// that is its credit return.
	if !past && end > s.recvHigh {
		c.connRecvd += end - s.recvHigh
		s.recvHigh = end
		past = c.connRecvd > c.connRecvMax+max(defaultConnWindow, c.cfg.ConnWindow)-c.cfg.ConnWindow
	}
	if s.resetRecv || s.resetSent {
		s.writeOffLocked()
		return
	}
	if past {
		s.mu.Unlock()
		c.resetStream(s, 2) // the peer ignored flow control
		s.mu.Lock()
		return
	}
	if s.readClosed && end > s.recvNext && len(data) > 0 {
		// Closed here, and the peer still sends: as TCP answers data for a
		// closed socket with a reset, so that the far end stops (a download
		// abandoned half way would otherwise go on to its end, unread). But not
		// before it has what was written here: sent at once, the reset was there
		// before an answer that had to be repaired, and that was never read.
		if s.stopped = true; !s.cut {
			s.resetCode = resetStopped
		}
		s.writeOffLocked()
		return
	}
	if fin {
		s.finRecv, s.recvFinOff = true, end
	}
	if end > s.recvNext && len(data) > 0 {
		if off > s.recvNext {
			s.keepSegment(off, data, &c.spare) // ahead of a gap
		} else {
			s.deliverLocked(data[s.recvNext-off:])
			// Pull in the kept segments the stream now reaches, in order of
			// offset; retransmissions may cut the bytes differently than the
			// first sending, so they can overlap what is delivered and each other.
			for len(s.segs) > 0 && s.segs[0].off <= s.recvNext {
				sg := s.segs[0]
				s.segs[0] = segment{}
				s.segs = s.segs[1:]
				if e := sg.off + uint64(len(sg.b)); e > s.recvNext {
					s.deliverLocked(sg.b[s.recvNext-sg.off:])
				}
				if len(sg.b) >= wholeBuffer {
					c.spare.put(sg.b)
				}
			}
			if len(s.segs) == 0 {
				s.segs = nil
			}
		}
	}
	s.cond.Broadcast()
}

// rtt is the path's round trip, or a usual one before it has been measured.
func (c *Conn) rtt() time.Duration {
	if c.pv.SRTT > 0 {
		return c.pv.SRTT
	}
	return cc.InitialRTT
}

// Wake has the connection's loop take a turn: for when the path's account
// has heard a report, which may let more go.
func (c *Conn) Wake() { c.signal() }

func (c *Conn) onFramesAcked(p *sentPacket) {
	for _, f := range p.frames {
		switch f.typ {
		case fStream:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.unacked -= f.len
				if f.fin {
					s.finAcked = true
				}
				s.mu.Unlock()
			}
		case fOpen:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.openAcked = true
				s.mu.Unlock()
			}
		case fReset:
			if s := c.stream(f.id); s != nil {
				s.mu.Lock()
				s.resetAcked = true
				s.mu.Unlock()
			}
		}
	}
}

// compact gives back the room of a list of packets that has shrunk.
func (c *Conn) compact() {
	if len(c.unacked) > 256 && cap(c.unacked) > 4*len(c.unacked) {
		c.unacked = append([]*sentPacket(nil), c.unacked...)
	}
}

// A report for every eighth packet, or within 5 ms, keeps a sender with a
// window of hundreds of packets clocked while sparing both ends the cost of
// reports; a sender whose window holds a handful -- a path of little delay or
// little rate -- would send them and then wait for the timer, every round
// trip: four packets every 5 ms on a loopback. As
// draft-ietf-quic-ack-frequency has it, the sender says what it needs: an
// report for every quarter of its window, at most every eighth packet, and none
// later than a quarter of a round trip (but 1 ms, the timers' grain, at
// least, and the 5 ms the probe timeout allows for, at most). When that comes to be
// another it says so with what there is to acknowledge. Only the first goes at once: what
// the peer reports of that packet tells an end that has begun anew that the peer has not.
func (c *Conn) queueAckFrequency() {
	mp := c.cfg.MaxPacket()
	if c.pv.SRTT == 0 || mp < minPacketBytes { // or none can go
		return
	}
	every := ackEveryFor(c.pv.Window, mp)
	delay := min(max(c.pv.SRTT/4, time.Millisecond), c.cfg.MaxAckDelay)
	if every == c.afThresh && delay > c.afDelay*3/4 && delay < c.afDelay*5/4 || c.afSeq > 0 && c.listed == 0 && !c.wantSend() {
		return
	}
	c.afSeq++
	c.afThresh, c.afDelay = every, delay
	c.ctrl = append(c.ctrl, ctrlFrame{typ: fAckFreq, id: c.afSeq, max: uint64(every), off: uint64(delay / time.Microsecond)})
}

// ackEveryFor is how many packets a sender whose window is cwnd bytes lets its
// peer receive before a report: those of a quarter of the window, one at least
// and ackEvery at most.
func ackEveryFor(cwnd, maxPacket int) int {
	return min(max(cwnd/(4*maxPacket), 1), ackEvery)
}

func (c *Conn) pto() time.Duration {
	srtt, v := c.pv.SRTT, c.pv.RTTVar
	for _, l := range c.lanes { // the slowest of those with something on its way
		if l.here && l.pv.InFlight > 0 && l.pv.SRTT+4*l.pv.RTTVar > srtt+4*v {
			srtt, v = l.pv.SRTT, l.pv.RTTVar
		}
	}
	if srtt == 0 {
		srtt, v = cc.InitialRTT, cc.InitialRTT/2
	}
	if 4*v < time.Millisecond {
		v = time.Millisecond / 4
	}
	return (srtt + 4*v + c.cfg.MaxAckDelay) << c.ptoCount
}

func (c *Conn) onTimers(now time.Time) {
	idle := c.cfg.IdleTimeout > 0 && now.Sub(c.lastRecv) > c.cfg.IdleTimeout
	if idle && c.cfg.Heard != nil && c.Streams() > 0 {
		if at := c.cfg.Heard(); at.After(c.lastRecv) {
			c.lastRecv, idle = at, now.Sub(at) > c.cfg.IdleTimeout
		}
	}
	if idle {
		c.cfg.Logf("stream: nothing heard for %v: closing", c.cfg.IdleTimeout)
		c.Drop() // the far end has heard as little, and has ended it as well
		return
	}
	if c.keepsAlive() && !c.pingDue && now.Sub(c.lastSendAt) >= c.keepIn {
		c.pingDue = true
		c.drawKeep()
	}
	if !c.lastEliciting.IsZero() && !now.Before(c.lastEliciting.Add(c.pto())) && c.unanswered() {
		// Nothing has been heard for a probe timeout: send probes, which go out
		// whatever the window says, and wait twice as long for the next.
		c.ptoCount++
		c.ptoTotal++
		c.note("probe timeout #%d, %d B unsettled, %d on the path", c.ptoCount, c.listed, c.pv.InFlight)
		if c.ptoCount > 10 {
			c.ptoCount = 10
		}
		c.probesDue = maxPTOProbes
		c.lastEliciting = now
	}
	if !c.ackDue.IsZero() && !now.Before(c.ackDue) {
		c.ackNow = true
	}
	if due := c.arr.settleDue(); !due.IsZero() && !now.Before(due) && c.arr.settle(now, c.rtt()) {
		c.ackNow, c.news = true, true // a number waited for is now taken as lost: the sender waits to hear it
	}
	c.quietTimer(now)
	c.briefTimer(now)
	c.markTimer(now)
}

// unanswered says whether something that went has not been answered for: a packet of this
// connection's, by the far end's reports of it; or, where that leaves no room for what
// there is to send, what the path's account has on its way, by those of the path. These go
// with the others and are lost by themselves now and then, and nobody says them again: with
// all its packets settled and its window full the sender stood, and neither end spoke.
func (c *Conn) unanswered() bool {
	return c.listed > 0 || c.wantSend() && !c.windowOpen(c.cfg.MaxPacket())
}

func (c *Conn) nextDeadline(now time.Time) time.Duration {
	next := now.Add(time.Hour)
	consider := func(t time.Time) {
		if !t.IsZero() && t.Before(next) {
			next = t
		}
	}
	consider(c.ackDue)
	consider(c.arr.settleDue())
	if c.cfg.IdleTimeout > 0 {
		consider(c.lastRecv.Add(c.cfg.IdleTimeout + time.Millisecond))
	}
	if !c.pingDue && c.keepsAlive() { // one that is due waits for room, and not for a time
		consider(c.lastSendAt.Add(c.keepIn))
	}
	if c.idles() {
		consider(c.lastRecv.Add(restAfter))
	}
	for _, l := range c.lanes {
		consider(l.quietDue)
	}
	consider(c.briefDue)
	if len(c.briefs) > 0 && c.briefs[0] != c.openBrief {
		consider(c.briefs[0].began.Add(datagramLife + time.Millisecond))
	}
	consider(c.markDue)
	mp := c.cfg.MaxPacket()
	wants := c.wantSend()
	open := wants && c.windowOpen(mp)
	if open {
		consider(c.paceWake())
	}
	if (c.listed > 0 || wants && !open) && !c.lastEliciting.IsZero() { // unanswered
		consider(c.lastEliciting.Add(c.pto()))
	}
	for _, l := range c.lanes {
		if c.gets(l, c.lane, mp, now) && l.pv.InFlight+mp <= l.pv.Window {
			consider(l.nextSend.Add(-pacingQuantum))
		}
	}
	if len(c.supply) > 0 && now.Before(c.supply[0].rideBy) {
		consider(c.supply[0].rideBy)
	}
	d := next.Sub(now)
	if d < 0 {
		d = 0
	}
	if mp < minPacketBytes && d < noPacketPoll {
		// No packet can go: the tunnel under the connection is between
		// links. What is due stays due, and with nothing to send it by the
		// loop came straight back, a processor's worth for as long as that
		// lasted. It looks again a little later instead; nothing tells it
		// when a packet can go, unless something does (Config.Tells).
		if d = noPacketPoll; c.cfg.Tells {
			d = time.Hour
		}
	}
	return d
}

// drawKeep asks what silence the next keepalive ping ends.
func (c *Conn) drawKeep() {
	if c.cfg.Keepalive != nil {
		c.keepIn = c.cfg.Keepalive()
	}
}

// Streams is how many streams are open.
func (c *Conn) Streams() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.streams)
}

// keepsAlive says whether keepalive pings are in order: with a stream open
// and nothing in flight. The timer that sends them and the deadline that
// wakes the loop for it both ask here. (The deadline did not look at the
// streams: with none open no ping was sent, the deadline stayed in the
// past, and the loop woke at once, over and over -- a processor to each
// connection from the keepalive's time after its last stream closed until
// the idle timeout closed it.)
func (c *Conn) keepsAlive() bool {
	if c.cfg.Keepalive == nil || c.listed != 0 {
		return false
	}
	if c.keepIn == 0 {
		c.drawKeep()
	}
	if c.keepIn == 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.streams) > 0
}

// ---- sending ----

// windowOpen says whether the window lets a packet of size bytes go.
//
// The repairs of a stripe supplied because the sender stopped are held to
// twice the window: they complete what the window has let go already, and
// the window of a connection that sends in bursts is the size of its bursts,
// not of the path. Held to it, the repairs of a 64 kB response on a path
// losing a fifth went half at once and half a round trip later, when the
// first acknowledgements made room -- and one response in six, short of
// symbols until then, took that trip longer. Nor is the packet that goes next behind
// them, which has them sent again for itself when the sender has stopped again: so a
// connection's first page is there a round trip sooner. Nor is what somebody waits for
// by itself and is there at once, if a download has filled the window.
func (c *Conn) windowOpen(size int) bool {
	w := c.pv.Window
	if c.briefWaits() {
		return c.briefFlight()+size+c.cfg.Overhead <= w
	}
	if !c.pv.ProbeRTT {
		w *= c.windows() // (not in ProbeRTT, which is there to empty the path)
	}
	if c.owing == nil && c.pastSpan() {
		return false
	}
	return c.pv.InFlight+size+c.cfg.Overhead <= w
}

// passes says whether what goes next may go with the window full (windowOpen).
func (c *Conn) passes() bool {
	if c.owing != nil {
		return c.owing.tail
	}
	return c.behindTail || c.waits()
}

// windows is how many of a path's windows may be on their way with what goes next.
func (c *Conn) windows() int {
	if c.passes() {
		return 2
	}
	return 1
}

// pastSpan says that the far end would drop the next packet for its number
// (recvStore.put): only repairs help.
func (c *Conn) pastSpan() bool { return c.pn+1-c.watermark(c.pn+1) >= maxRecvSpan }

// hasUnsent says whether there is something yet to go: repairs owed, or data
// a stream holds unsent, whether or not the peer's window lets it go now.
func (c *Conn) hasUnsent() bool {
	if len(c.supply) > 0 {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.dgOut) > 0 {
		return true
	}
	for _, s := range c.streams {
		s.mu.Lock()
		u := !s.resetSent && !s.resetRecv && s.sendNext < s.finOff()
		s.mu.Unlock()
		if u {
			return true
		}
	}
	return false
}

// reporting has the tunnel's report go with the connection's, when one is
// about to go: again, when the connection's repeats its last.
func (c *Conn) reporting() {
	if c.cfg.Reporting != nil && (c.ackNow || !c.ackDue.IsZero()) {
		c.cfg.Reporting(c.id, c.repeating && !c.news)
	}
}

func (c *Conn) wantSend() bool {
	if len(c.ctrl) > 0 || c.probesDue > 0 || c.pingDue || len(c.supply) > 0 {
		return true
	}
	c.mu.Lock()
	if len(c.dgOut) > 0 {
		c.mu.Unlock()
		return true
	}
	defer c.mu.Unlock()
	left := c.creditLeft()
	for _, s := range c.streams {
		s.mu.Lock()
		w := s.hasSendable(left)
		s.mu.Unlock()
		if w {
			return true
		}
	}
	return false
}

func (c *Conn) sendAll(now time.Time) {
	c.queueWindowUpdates(now)
	c.queueAckFrequency()
	defer func() {
		c.flush(now, false)
		c.wakeWriters()
	}()
	c.stripesReview(now)
	mp := c.cfg.MaxPacket()
	c.choose(mp, now)
	c.widen(now)
	first, waiting := c.first(mp, now)
	c.lane = first
	if c.backlog == 0 && c.listed > 0 {
		// All sent, the window full or not: the burst has ended as far as new
		// data goes, and waiting for room in the window to notice would hold
		// its last repairs back a round trip.
		c.each(func() { c.quiet(now, false) })
	}
	c.each(func() {
		if now.Sub(c.haste.at) > c.rtt() {
			c.haste.end(&c.pv) // what goes on for longer goes by the path's account
		}
	})
	// What is on its way and waiting may not be enough to fill the path: a
	// burst shorter than the path's worth measures how fast it was sent, not
	// how fast the path is. The path's account is told what there is
	// (cc.Estimator.Offer), and takes what is sent now for what it is.
	// (Of the streams' data, and of the repairs a packet at least for each stripe
	// being sent them.)
	c.each(func() {
		if c.lane == first {
			c.limited = c.path.Offer(int(min(waiting, 1<<30)), now)
		} else if c.gets(c.lane, first, mp, now) {
			if c.limited = c.path.Offer(int(min(c.backlog, 1<<30)), now); c.yields(c.lane) < 1 {
				c.path.Still(now.Add(2 * c.pv.SRTT)) // it is to send less than its rate, which says nothing of that
			}
		} else if c.pv.InFlight > 0 {
			c.limited = c.path.Offer(0, now)
		}
	})
	if mp < minPacketBytes {
		return
	}
	if c.cfg.Owed != nil {
		c.owed = c.cfg.Owed()
	}
	defer func() { c.idle(first, mp, now) }()
	for i := 0; i < 1024; i++ {
		first, _ = c.first(mp, now)
		c.lane = first
		c.reporting()
		probe := c.probesDue > 0
		cwndOK := c.windowOpen(mp)
		if !probe && !(cwndOK && (c.paceMaySend(now) || c.briefBorrows(now))) {
			if l := c.another(first, mp, now); l != nil {
				c.lane, c.behind = l, true
				sent, _ := c.sendPacket(now, mp, true)
				c.behind = false
				if sent {
					c.went(now)
					now = now.Add(time.Since(now))
					continue
				}
				c.lane = first
			}
			if c.ackNow {
				c.sendPacket(now, mp, false) // a report alone, which neither window nor pacing holds back
			}
			if !c.wantSend() {
				if c.certainty() {
					continue
				}
				// The last of the data went out just now: nothing will wake the
				// loop for it until acknowledgements return, a round trip on.
				c.quiet(now, false)
			} else if !cwndOK {
				if c.lastEliciting.IsZero() {
					c.lastEliciting = now // full with what others have sent there: it is asked about from now
				}
				c.quiet(now, true)
			} else if c.heldAt.IsZero() {
				c.heldAt = now // the pacing holds what there is to send: how long, the path is told
			}
			return // a report, or the pacing timer brings the loop back
		}
		sent, eliciting := c.sendPacket(now, mp, true)
		if !sent {
			if cwndOK && !c.hasUnsent() {
				if c.certainty() {
					continue
				}
				// Nothing to send with room to send it: rates measured now say
				// little about the path, and a burst may have ended. (Data held
				// back by the peer's window is not this: the sender has data,
				// and the path is what it would measure -- as Linux has it. Taken
				// for application-limited, such pauses kept startup from ever
				// seeing the pipe full on a path losing a fifth of its packets,
				// where holes at the receiver often close its window.)
				c.path.Dry()
				c.limited = true
				c.quiet(now, false)
			}
			return
		}
		if probe && eliciting {
			c.probesDue--
		}
		if !eliciting {
			if probe {
				continue // beside the report there was no room for it
			}
			return // a report went out alone: there was no data
		}
		c.went(now)
		now = now.Add(time.Since(now)) // time.Now, but for the reading of the calendar
	}
}

// went tells the path's account how long the pacing held back what has now gone.
func (c *Conn) went(now time.Time) {
	if !c.heldAt.IsZero() {
		c.path.Gap(now.Sub(c.heldAt))
		c.heldAt = time.Time{}
	}
}

// sendPacket builds one packet: the report when one is due, then either a repair
// that is owed, or control frames and new data (fill). withData
// false sends only a report. It says whether a packet went out and whether it
// had a number.
func (c *Conn) sendPacket(now time.Time, maxPacket int, withData bool) (bool, bool) {
	c.stripeFull(now)
	c.pn++
	pn := c.pn
	c.newData, c.sooner, c.beside = false, false, false
	c.shorts, c.last = c.reads312(), 0
	twice := withData && !c.behind && c.owing == nil && len(c.room) > 1 && c.short()
	if twice {
		maxPacket -= copyRoom
	}
	mark := c.watermark(pn)
	c.headLen = uvLen(pn) + uvLen(pn-mark)
	// Repairs go before a download, the oldest stripe's first: it is what the
	// far end is waiting behind. A probe with nothing owed sends one too.
	var rep, ride *stripe // the stripe a repair of which goes: by itself, or with new data
	var nth int
	var sym []byte
	if c.behind {
		if rep = c.stripeOwing(c.lane); rep != nil {
			nth, sym = c.stripeRepair(rep)
		}
	} else if withData {
		// A datagram goes before the repairs of a download, if after those
		// of datagrams.
		if rep = c.owing; rep != nil && !rep.brief && c.briefWaits() {
			rep = nil
		} else if rep != nil && c.rides(rep, now) {
			if c.datagramHead() > 0 {
				rep = nil // the datagram first: a packet of its own
			} else {
				ride = rep
			}
		} else if rep == nil && c.probesDue > 0 {
			rep = c.stripeProbe(now)
		}
		if rep != nil {
			nth, sym = c.stripeRepair(rep)
		}
	}
	// A datagram cannot be cut, and one of the largest size fills a packet.
	// What is written before it -- a report, the count of what arrived -- can
	// wait or go by itself, and does when the two do not fit one packet.
	// (Written first regardless, a report of some length left the datagram
	// neither room nor a packet: one that fitted a packet by itself was
	// dropped as too large for any, and behind a report that was only riding
	// nothing was sent at all and the loop turned until the report came due.)
	need := 0
	if withData && rep == nil && !c.behind {
		need = c.datagramHead()
	}
	room := maxPacket - memberRoom
	if c.whole(c.lane) {
		room -= c.headLen + 1 + repairHead(pn, c.shorts) // so that a repair of this packet, whole, fits one, a byte more ahead of it
	}
	// The reports go ahead of the packet's own content (wire.go). before is
	// what a packet holds ahead of its frames with n bytes of them.
	var reports []byte
	before := func(n int) int { return 1 + uvLen(uint64(n)) + n + c.headLen }
	// (The first of the turn leaves the tunnel's reports their room, but not at a datagram's cost.)
	if c.left = 0; withData && (rep == nil || ride != nil) && before(0)+need <= room-c.owed {
		room, c.left, c.owed = room-c.owed, c.owed, 0
	}
	// A report that is due only by its timer rides along with whatever
	// else goes; it does not go alone before then.
	hasAck, ackRides := false, !c.ackNow
	if (c.ackNow || (!c.ackDue.IsZero() || c.strange) && withData) && !c.arr.topAt.IsZero() && !c.behind {
		var report [256]byte
		ack := c.appendReport(report[:0], now)
		if n := before(len(ack)); (rep != nil && n+repairHeader+len(sym) > maxPacket-memberRoom) || (need > 0 && n+need > room) {
			if c.ackNow {
				// No room for both: the report goes first, alone, and the
				// repair or the datagram in the next packet.
				rep, ride, withData = nil, nil, false
				reports, hasAck = ack, true
			}
		} else {
			reports, hasAck = ack, true
		}
	}
	b := reportPart(c.spare.get(maxPacket), reports)
	own := len(b) // where the packet's own content begins
	b = binary.AppendUvarint(binary.AppendUvarint(b, pn), pn-mark)
	frames := c.frames[:0]
	var of *stripe // the stripe this packet is of, if it turns out to carry something
	isMember, must, brief := false, false, false
	if rep != nil {
		if back := pn - rep.first; c.shorts && ride == nil && back < 1<<24 && nth < 1<<16 {
			b = appendLastRepair(b, back, rep.span, rep.k, rep.brief || rep.beside, rep.uncut, nth, sym)
		} else {
			b = appendRepair(b, rep.first, rep.span, rep.k, rep.brief || rep.beside, rep.uncut, nth, sym)
		}
		frames = append(frames, sentFrame{typ: fRepair})
	}
	if withData && (rep == nil || ride != nil) {
		b, frames = c.fill(b, room, frames)
		c.behindTail = false
		if len(frames) == 0 && (c.pingDue || c.probesDue > 0) && !c.behind {
			b = append(b, fPing)
			frames = append(frames, sentFrame{typ: fPing})
		}
		if isMember, must = member(frames); isMember {
			brief = !must && c.reads312()
			// It says, last of all, which stripe it is of and where in it.
			var index int
			of, index = c.stripeFor(pn, brief, now)
			first := pn
			if of != nil {
				first = of.first
			}
			if c.last > 0 {
				b = endLast(b, c.last, index, brief || c.beside, pn-first)
			} else {
				b = appendMember(b, index, brief || c.beside, pn-first)
			}
		}
	}
	c.frames = frames[:0]
	if len(frames) == 0 && (!hasAck || ackRides) {
		c.pn--
		c.spare.put(b)
		return false, false
	}
	if hasAck {
		c.ackNow, c.ackDue, c.elicitedNoAk = false, time.Time{}, 0
		c.reportsSent(now)
	}
	if len(frames) == 0 {
		// Reports alone: they go without a number, and the one taken for
		// this packet is the next packet's.
		c.pn--
		c.emit(now, 0, b[:own], true, true)
		return true, false
	}
	// A packet with neither data nor a repair in it (a ping, a window update)
	// was not sent because there was something to send: what its delivery
	// measures is the sender's pause, not the path's rate.
	carries := rep != nil
	for _, f := range frames {
		if f.typ == fStream || f.typ == fDatagram {
			carries = true
			break
		}
	}
	c.emit(now, pn, b, !carries, !isMember)
	c.pingDue = false
	c.lastSendAt = now
	if len(c.records) == 0 {
		c.records = make([]sentPacket, 32)
	}
	p := &c.records[0]
	c.records = c.records[1:]
	*p = sentPacket{pn: pn, at: now, size: len(b), mark: mark, on: c.lane}
	p.frames = append(p.room[:0], frames...)
	if rep != nil {
		r := p
		if isMember {
			r = &sentPacket{pn: pn, at: now, size: repairHeader + len(sym), on: c.lane}
		}
		if rep.brief {
			c.briefOut += r.size + c.cfg.Overhead
		}
		r.st, r.repair = rep, true
		rep.reps = append(rep.reps, r)
		rep.rBytes += r.size
		rep.poke = max(rep.poke-1, 0)
		rep.repFly++
		c.repairsSent++
	}
	if isMember {
		c.stripeAdd(of, p, b, own, must || brief, brief)
	}
	c.unacked = append(c.unacked, p)
	c.listed += len(b)
	c.lastEliciting = now
	rate := c.pv.Pacing
	if c.lane == c.trial.of {
		rate = min(rate, c.main.pv.Bandwidth*tryShare)
	}
	rate *= c.yields(c.lane)
	h := &c.haste
	// (What a call has on its way does not say that the connection was not at rest.)
	rested := c.pv.InFlight == 0 || len(c.unacked) == 1 && c.pv.InFlight < c.pv.First/2
	if carries && rested && !c.long && (!h.on || h.over) {
		h.begin(rate, 4*float64(min(c.backlog+uint64(len(b)), firstBurst))/c.rtt().Seconds(), now)
	}
	if h.on && !h.over {
		rate = h.pace
		h.sent(len(b), isMember, now)
	} else if rep != nil && rep.burst && h.rate > 0 {
		rate = h.rate
	} else if h.held && c.limited && !c.pv.Filled {
		rate = min(rate, hasteMore*max(h.rate, c.pv.Bandwidth)) // a start would go three times as fast
	}
	c.charge(len(b), rate, now)
	if twice && isMember && must {
		c.twice(pn, reports, b[own:], rate, now)
	}
	return true, true
}

// charge counts a packet that has gone on the path at hand, at rate.
func (c *Conn) charge(size int, rate float64, now time.Time) {
	// The path counts what goes on the wire: the packet and what the tunnel
	// puts around it.
	wire := size + c.cfg.Overhead
	if now.Sub(c.wentAt) > c.pv.SRTT && c.pv.InFlight < c.pv.First/8 {
		c.runAt = now
	}
	c.wentAt = now
	if c.pv.InFlight += wire; c.pv.Since.IsZero() {
		c.pv.Since = now
	}
	c.paced(wire, rate, now)
	if m := c.main; m != nil && m != c.lane && !c.helps && m.pv.Filled {
		// For all that is known it goes over the same line as what the main path
		// takes, and is of that path's rate: beside it, a trickle on another was
		// a queue on the line that grew for as long as the download ran.
		if c.lane == c.trial.of && c.trial.top {
			c.trial.loan += wire
		} else {
			m.paced(wire, m.pv.Pacing, now)
		}
	}
	if c.cfg.Reserve != nil {
		if t := c.cfg.Reserve(size); t.After(c.nextSend) {
			c.nextSend = t
		}
	}
}

// twice sends a packet that somebody waits for by another path as well: lost, it would be
// made good a round trip on, with all that was lost about it. It goes if that saves more
// time than it takes, by how often the packet is lost and the second is not. When nothing
// has been heard of the paths for a while, any of them may be the quickest now: it goes by
// as many as data may go over.
func (c *Conn) twice(pn uint64, reports, own []byte, rate float64, now time.Time) {
	first, size, by := c.lane, len(reports)+len(own), uint32(1)<<c.id
	at, trip, lost := first.bring(size, 2, now), first.pv.SRTT, first.pv.OwnLoss
	for n := max(c.spread, 2) - 1; n > 0; n-- {
		var l *lane
		var soonest time.Duration
		for _, o := range c.lanes {
			if o.here && !o.doubt && by&(1<<o.id) == 0 {
				if t := o.bring(size, 2, now); l == nil || t < soonest {
					l, soonest = o, t
				}
			}
		}
		if l == nil {
			break
		}
		old := now.Sub(l.pv.Heard) > oldNews
		if !old && lost*(1-l.pv.OwnLoss)*float64(trip-max(soonest-at, 0)) < float64(l.takes(size)) {
			break
		}
		// Said more than once it says the same, and the flows do not all send one length at once.
		copies := 1 + max(min(mrand.IntN(copyRoom*8), c.cfg.MaxPacket()-size-copyRoom), 0)
		b := putUv(append(c.spare.get(size+copyRoom+copies), 0), uint64(len(reports)+copies))
		b = append(b, reports...)
		for range copies {
			b = append(b, fCopy)
		}
		b = append(b, own...)
		c.lane, by = l, by|1<<l.id
		c.emit(now, pn, b, true, true) // it measures nothing of the path's rate: there was nothing to send there
		c.charge(len(b), rate, now)
		if !old {
			break
		}
	}
	c.lane = first
}

const copyRoom = 4 // what says that a packet is one of these: how long what goes ahead of its content is, and COPY

const oldNews = time.Second // what was heard of the queue on a path so long ago says nothing of it now

// emit sends a built packet, now or with the turn's batch. once: nothing
// holds b when it has gone.
func (c *Conn) emit(now time.Time, pn uint64, b []byte, filler, once bool) {
	c.sentBytes += uint64(len(b))
	c.sentPackets++
	if c.cfg.SendBatch != nil && c.out.path != c.id {
		c.flush(now, false) // a batch is of one path; and before b is freed, which the flush would have used again
		c.out.path = c.id
	}
	o := c.out
	if once {
		o.freed = append(o.freed, b)
	}
	if c.cfg.SendBatch != nil {
		o.pkts, o.filler, o.size = append(o.pkts, b), append(o.filler, filler), o.size+len(b)+c.cfg.Overhead
		if len(o.pkts) >= maxBatch {
			c.flush(now, true)
		}
		return
	}
	if err := c.cfg.Send(c.id, b, filler); err != nil {
		c.sendFailed(now, 1, err)
	}
	c.reclaim(o)
}

// paceMaySend says whether the pacing lets a packet go at now: one that is
// due within two quanta. paceWake is when the loop is to wake for the
// pacing: a quantum before the next packet is due. Between them a wake
// sends a quantum's worth, and no packet goes later than it would have gone
// by itself, a quantum before it was due.
func (c *Conn) paceMaySend(now time.Time) bool { return c.nextSend.Sub(now) <= 2*pacingQuantum }
func (c *Conn) paceWake() time.Time            { return c.nextSend.Add(-pacingQuantum) }

// wakeWriters wakes the writers of the streams this turn took bytes from:
// once for the turn, not for each packet, which had a writer at a full
// buffer woken, to add a packet's worth and wake the loop in turn, as often
// as a packet went.
func (c *Conn) wakeWriters() {
	for i, s := range c.fed {
		s.mu.Lock()
		s.fed = false
		s.cond.Broadcast()
		s.mu.Unlock()
		c.fed[i] = nil
	}
	c.fed = c.fed[:0]
}

// sendFailed counts packets that did not go: counted as sent all the same, so
// loss detection finds them lost.
func (c *Conn) sendFailed(now time.Time, n int, err error) {
	c.sendErrCount += n
	c.note("%d packet(s) not sent: %v", n, err)
	if now.Sub(c.sendErrAt) >= 10*time.Second {
		c.cfg.Logf("stream: %d send(s) failed, the latest: %v", c.sendErrCount, err)
		c.sendErrAt, c.sendErrCount = now, 0
	}
}

// queueWindowUpdates raises what the peer may send as the application reads,
// and counts what the streams hold unsent (backlog).
//
// A stream has a credit return again, with the same figure if its window has
// not moved, once its reader has kept up with a step (creditStep) of what
// unread bytes leave free of the connection's window: between words its
// sender takes no more than a quarter of what the other streams leave
// (Stream.sendLimit). The connection's step is the same: one of all of the
// window, with most of it held by streams nobody read, was more than the
// rest could read, and nothing was renewed.
//
// And it lists the streams with something to send for the turn (ready). The
// one that has sent least lately goes first: what is asked for now and then
// waits behind no download, and downloads go evenly. Lately is halved for each
// round trip gone by: with all it ever sent counted, a connection that has
// brought pages for an hour would wait for a new download to come level.
func (c *Conn) queueWindowUpdates(now time.Time) {
	c.backlog, c.busiest, c.long = 0, 0, false
	rtt := c.rtt()
	if c.cfg.AdaptiveCredit {
		// connConsumed is refreshed after the stream loop below; the
		// previous turn's total is enough for a rate estimate.
		held := c.connRecvd - min(c.connConsumed, c.connRecvd)
		c.credit.update(now, rtt, c.connConsumed, c.cfg.streamTop, held)
	}
	renew := max(c.free()/creditStep, 1) // by the last turn's count of what was read: no more than now
	trips := min(now.Sub(c.halvedAt)/max(rtt, time.Millisecond), 63)
	if trips > 0 {
		c.halvedAt = now
	}
	c.ready = c.ready[:0]
	c.mu.Lock()
	ss := make([]*Stream, 0, len(c.streams))
	for _, s := range c.streams {
		ss = append(ss, s)
	}
	c.mu.Unlock()
	var consumed uint64
	var resets []*Stream
	for _, s := range ss {
		s.mu.Lock()
		if (s.cut || s.stopped && s.finAcked) && s.unacked == 0 && s.sendNext >= min(s.finOff(), s.peerMax) {
			s.wantReset = true
		}
		if s.wantReset && !s.resetSent {
			resets = append(resets, s)
		}
		consumed += s.consumedTotal()
		if !s.resetSent && !s.resetRecv {
			c.backlog += s.finOff() - s.sendNext
			c.long = c.long || s.sendQ.len() > c.cfg.SendBuffer/2 // almost_full: its writer is ahead of the path, and there is more to come
		}
		s.lately >>= trips
		s.answer -= min(s.answer, uint64(trips)*c.worth/16)
		c.busiest = max(c.busiest, s.lately)
		if s.hasSendable(c.creditLeft()) {
			c.ready = append(c.ready, s)
		}
		s.receiveCap = c.credit.limit
		s.readerPace(now, rtt)
		s.step = renew
		if !s.finRecv && !s.resetRecv && !s.resetSent && !s.stopped && s.tellDue() {
			s.recvMax, s.said = max(s.recvMax, s.recvLimit()), s.kept()
			c.ctrl = append(c.ctrl, ctrlFrame{typ: fMaxData, id: s.id, max: s.recvMax})
		}
		s.mu.Unlock()
	}
	slices.SortFunc(c.ready, func(a, b *Stream) int { return cmp.Compare(b.lately, a.lately) })
	for _, s := range resets {
		s.mu.Lock()
		code := s.resetCode
		s.mu.Unlock()
		c.resetStream(s, code)
	}
	c.mu.Lock()
	for _, d := range c.dgOut {
		c.backlog += uint64(len(d.b))
	}
	c.mu.Unlock()
	c.connConsumed = c.connConsumedBase + consumed
	if next := c.connConsumed + c.cfg.ConnWindow; next >= c.connRecvMax+max(c.free()/creditStep, 1) {
		c.connRecvMax = next
		c.ctrl = append(c.ctrl, ctrlFrame{typ: fMaxData, id: 0, max: c.connRecvMax})
	}
}

// free is what unread bytes leave of the connection's window.
func (c *Conn) free() uint64 {
	held := c.connRecvd - min(c.connConsumed, c.connRecvd)
	return c.cfg.ConnWindow - min(held, c.cfg.ConnWindow)
}

// creditLeft is what the peer lets this end send, in all, and is unsent.
func (c *Conn) creditLeft() uint64 { return c.connPeerMax - min(c.connSent, c.connPeerMax) }

// waited says whether somebody waits for what a stream sends next, one that goes before a
// download: it is no more than one round trip's worth since the far end asked, for whom a
// round trip more is as long again, or little enough that making certain of all of it is
// nothing to the path.
//
// It goes in a stripe of its own. In one with a download's packets, up to 256 of them, a
// small answer that was lost waited for the last of these before a repair went, and for as
// many repairs as the download had lost: beside a download on a path that loses a sixth in
// spells, half the pages took 264 ms for 179, and one in ten 433 for 259. (What a site
// sends slowly and without end is no answer. Made certain of, 8 Mbit/s of it took as much
// again from the download.)
func (c *Conn) waited(s *Stream) bool { return s.answer < c.worth && c.reads312() }

// fill adds control frames, then data, to the packet.
func (c *Conn) fill(b []byte, maxPacket int, frames []sentFrame) ([]byte, []sentFrame) {
	if c.behind {
		return c.fillBehind(b, maxPacket, frames)
	}
	before := len(frames)
	if c.reads312() {
		if b, frames = c.fillDatagrams(b, maxPacket, frames); len(frames) > before {
			return b, frames
		}
	}
	// This end's windows, where they are not the usual, go with the first
	// packet it has occasion to build: by themselves if nothing else does.
	if c.windowsDue {
		if nb := appendWindows(b, c.cfg.StreamWindow, c.cfg.ConnWindow); len(nb) <= maxPacket {
			b, frames = nb, append(frames, sentFrame{typ: fWindows})
			c.windowsDue = false
		}
	}
	for len(c.ctrl) > 0 {
		f := c.ctrl[0]
		var nb []byte
		switch f.typ {
		case fMaxData:
			nb = appendMaxData(b, f.id, f.max)
		case fReset:
			nb = appendReset(b, f.id, f.code)
		case fAckFreq:
			nb = appendAckFreq(b, f.id, f.max, f.off)
		}
		if len(nb) > maxPacket {
			break
		}
		b = nb
		frames = append(frames, sentFrame{typ: f.typ, id: f.id})
		c.ctrl = c.ctrl[1:]
	}
	if !c.reads312() {
		b, frames = c.fillDatagrams(b, maxPacket, frames)
	}
	others := len(frames)
	for n := len(c.ready); n > 0 && maxPacket-len(b)-streamHead(c.ready[n-1].id, c.ready[n-1].sendNext, maxPacket) > 0; n = len(c.ready) {
		s, had := c.ready[n-1], len(b)
		sooner := s.lately*2 < c.busiest
		beside := sooner && c.waited(s)
		if len(frames) > others && beside != c.beside {
			break // it goes in another stripe
		}
		if b, frames = c.fillStream(s, b, maxPacket, frames); len(b) > had {
			c.sooner, c.beside = c.sooner || sooner, beside
		}
		s.mu.Lock()
		more := s.hasSendable(c.creditLeft())
		s.mu.Unlock()
		if !more {
			c.ready = c.ready[:n-1]
			continue
		}
		if len(b) == had {
			break // no room for it here: the next packet begins with it
		}
		for i := n - 1; i > 0 && c.ready[i-1].lately < s.lately; i-- {
			c.ready[i-1], c.ready[i] = s, c.ready[i-1]
		}
	}
	return b, frames
}

// fillBehind adds data of what goes last to the packet: of the stream that has
// sent the most lately.
func (c *Conn) fillBehind(b []byte, maxPacket int, frames []sentFrame) ([]byte, []sentFrame) {
	for len(c.ready) > 0 && maxPacket-len(b)-streamFrameOverhead > 0 {
		s, had := c.ready[0], len(b)
		b, frames = c.fillStream(s, b, maxPacket, frames)
		s.mu.Lock()
		more := s.hasSendable(c.creditLeft())
		s.mu.Unlock()
		if more {
			break // the packet is full
		}
		c.ready = c.ready[1:]
		if len(b) == had {
			continue
		}
	}
	return b, frames
}

func (c *Conn) fillStream(s *Stream, b []byte, maxPacket int, frames []sentFrame) ([]byte, []sentFrame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resetSent || s.resetRecv || s.wantReset { // a Close behind the Reset would say that this was all
		return b, frames
	}
	if s.local && !s.openSent {
		if nb := appendOpen(b, s.id, s.addr); len(nb)+streamFrameOverhead < maxPacket {
			b = nb
			frames = append(frames, sentFrame{typ: fOpen, id: s.id})
			s.openSent = true
		} else {
			return b, frames
		}
	}
	for {
		room := maxPacket - len(b) - streamHead(s.id, s.sendNext, maxPacket)
		if room <= 0 {
			return b, frames
		}
		var off, n uint64
		fin := false
		end := min(s.finOff(), s.sendLimit(c.creditLeft()))
		if s.sendNext >= end {
			if s.finQueued() && !s.finSent && s.sendNext == s.finOff() {
				off, n, fin = s.sendNext, 0, true // only the FIN is left: it goes alone
			} else {
				return b, frames
			}
		} else {
			off, n = s.sendNext, end-s.sendNext
			if n > uint64(room) { // it fills the packet
				if c.shorts {
					c.last = len(b)
					room += lastMore
				}
				n = min(n, uint64(room))
			}
			c.connSent += n
			c.backlog -= min(n, c.backlog)
			s.lately += n
			s.answer += n
			c.newData = true
		}
		if s.finQueued() && off+n == s.finOff() {
			fin = true
		}
		if c.last > 0 {
			b = appendLast(b, s.id, off, fin)
		} else {
			b = appendStreamHeader(b, s.id, off, n, fin)
		}
		b = s.takeBytes(b, n)
		frames = append(frames, sentFrame{typ: fStream, id: s.id, len: n, fin: fin})
		if fin {
			s.finSent = true
		}
		if n == 0 || c.last > 0 {
			return b, frames
		}
	}
}

func (c *Conn) resetStream(s *Stream, code byte) {
	s.mu.Lock()
	already := s.resetSent
	s.resetSent = true
	s.writeOffLocked()
	s.mu.Unlock()
	if !already {
		c.ctrl = append(c.ctrl, ctrlFrame{typ: fReset, id: s.id, code: code})
	}
	s.fail(ErrReset)
}

// reap forgets streams that are finished both ways.
func (c *Conn) reap() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, s := range c.streams {
		s.mu.Lock()
		done := s.finished()
		consumed, high := s.consumedTotal(), s.recvHigh
		s.mu.Unlock()
		if done {
			c.connConsumedBase += consumed
			delete(c.streams, id)
			if (id%2 == 1) != c.cfg.Client {
				c.theirs--
			}
			c.forgotten[id] = goneStream{time.Now(), high}
		}
	}
	if len(c.forgotten) > 1024 {
		cut := time.Now().Add(-time.Minute)
		for id, g := range c.forgotten {
			if g.at.Before(cut) {
				delete(c.forgotten, id)
			}
		}
	}
}

// lateData takes what arrives for a stream forgotten here as read: the peer
// counted it against the connection's window, and is given it back.
func (c *Conn) lateData(id, end uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if g, ok := c.forgotten[id]; ok && end > g.high {
		c.connConsumedBase += end - g.high
		c.connRecvd += end - g.high
		g.high = end
		c.forgotten[id] = g
	}
}
