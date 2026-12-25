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
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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
	// Send transmits one packet. It is called from the connection's own
	// goroutine and may block briefly. filler: nothing in the packet was
	// waiting to be sent (a report, a ping, a window update), so the path's
	// rate is not to be measured by it. p is the connection's own, to be
	// written to again once Send returns.
	Send func(p []byte, filler bool) error
	// SendBatch, when set, transmits several packets at once in place of Send:
	// what one turn of the loop sends, in a single call (a system call that
	// sends many datagrams costs about what one that sends one does).
	SendBatch func(pkts [][]byte, filler []bool) error
	// Overhead is what the tunnel puts around each packet on the wire: the
	// path's account counts datagrams whole, and what the connection sends
	// is paced and held to the window by the same count.
	Overhead int
	// Path is the tunnel's account of the path Send's packets go on, read
	// each turn: the round trip, how much may be on its way, how fast to
	// send, how much arrives. It may become another path's.
	Path func() *cc.Estimator
	// Reporting, when set, is called when a report of what has arrived is
	// about to go, before MaxPacket is read for the packet that takes it:
	// the tunnel's own report goes with it. again says the report repeats
	// the last, with nothing new to say: the tunnel's goes again as well,
	// since what took the one took the other.
	Reporting func(again bool)
	// MaxPacket is the largest packet Send can carry, read before each packet.
	MaxPacket func() int
	// StreamWindow and ConnWindow bound what the peer may send ahead of what the
	// application has read, per stream and for the connection. What a stream
	// holds behind a hole, waiting for the path, is not counted against the
	// stream's window (Stream.recvLimit); the connection's bounds it. They
	// are this end's alone, 32 MB for the connection unless set and a
	// quarter of that for a stream: an end that sets them otherwise tells
	// its peer (fWindows), which need not be set alike.
	StreamWindow uint64
	ConnWindow   uint64
	// SendBuffer bounds the bytes a stream holds unsent; Write blocks beyond
	// it. (What is sent and not yet at the far end is bounded by the far
	// end's windows.)
	SendBuffer int
	// MaxAckDelay is how long a receiver may hold an acknowledgement back.
	MaxAckDelay time.Duration
	// MaxStreams bounds the streams the peer may have open at once.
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
	// Keepalive sends a PING after this long without sending, while streams are
	// open, so that an idle stream keeps the far end from timing out (0: never).
	Keepalive time.Duration
	Logf      func(string, ...any)
}

func (c *Config) defaults() {
	if c.ConnWindow == 0 {
		c.ConnWindow = defaultConnWindow
	}
	if c.StreamWindow == 0 {
		c.StreamWindow = c.ConnWindow / 4
	}
	if c.SendBuffer == 0 {
		c.SendBuffer = 8 << 20
	}
	if c.MaxAckDelay == 0 {
		c.MaxAckDelay = 5 * time.Millisecond
	}
	if c.MaxStreams == 0 {
		c.MaxStreams = 1024
	}
	if c.MaxPacket == nil {
		c.MaxPacket = func() int { return 1200 }
	}
	if c.Path == nil {
		// Nothing below it keeps an account: one of its own, which hears
		// nothing and lets a first window go.
		e := cc.New()
		c.Path = func() *cc.Estimator { return e }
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
	ackEvery      = 8  // acknowledge at once after this many packets that ask for one
	inTurn        = 64 // packets that arrived looked at in one turn of the loop
	maxPTOProbes  = 2
	resetStopped  = 4         // reset code: data for a stream closed here
	maxShortBurst = 256 << 10 // a burst after a pause this short goes out within a quarter round trip
	maxBatch      = 64        // packets handed to SendBatch at once, at most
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
	closeO sync.Once
	accept chan *Stream

	mu      sync.Mutex // guards streams, nextID, closed
	streams map[uint64]*Stream
	nextID  uint64
	closed  bool

	// Everything below belongs to the connection's goroutine.
	pn      uint64
	unacked []*sentPacket // the numbered packets sent, from the far end's settled mark up, in order
	listed  int           // their bytes
	settled uint64        // the bytes of those that were below it

	// The path's account, as the turn under way found it (look): pv.InFlight
	// with what this turn has sent since added. fated and lostSeen are its
	// counts of packets judged and lost when last looked at.
	path            *cc.Estimator
	pv              cc.View
	fated, lostSeen uint64
	limited         bool      // less to send than fills the path, as the account was last told (Offer)
	heldAt          time.Time // when the pacing last held back what there was to send; zero once sending again
	ptoCount        int
	lastEliciting   time.Time
	probesDue       int
	nextSend        time.Time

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
	connSent     uint64
	connRecvMax  uint64 // what we have let the peer send
	connRecvd    uint64 // highest offsets received, summed over streams
	connConsumed uint64
	ctrl         []ctrlFrame

	lastRecv     time.Time // when a packet last arrived
	lastSendAt   time.Time // when an ack-eliciting packet last went out
	pingDue      bool
	pingReq      chan struct{}
	dumpReq      chan chan string
	sentBytes    uint64 // handed to Send, every kind of packet
	sentPackets  uint64
	turns        [3]uint64  // turns of the loop: for a packet, for the timer, for anything else
	flushes      uint64     // calls of SendBatch
	turn         []*Stream  // the streams, for the packets of the turn under way
	fed          []*Stream  // streams this turn took bytes from: their writers are woken at its end
	trace        [24]string // the latest notable events, for Dump
	traceN       int
	outq         [][]byte     // packets built and waiting for SendBatch
	outFiller    []bool       // and whether each is a filler (Config.Send)
	freed        [][]byte     // buffers nothing holds any more but, it may be, outq
	spare        buffers      // of packets sent and packets that came
	trimmed      time.Time    // when spare last was
	most         int          // packets taken from in at once, lately
	frames       []sentFrame  // of the packet being built
	records      []sentPacket // for the packets to come, made many at a time
	headLen      int          // the bytes of the packet being built that every packet begins with
	sendErrAt    time.Time    // when a failed Send was last logged
	sendErrCount int

	odds         odds
	loss         lossShare     // the share of the path's packets lost lately, by its account
	back         lossShare     // the way back's, to size by until loss has counted anything (sizing)
	dgOut        []outDatagram // datagrams queued to go (datagram.go), under mu
	dgWait       atomic.Bool   // there are some
	dgSent       uint64        // under mu
	dgDropped    uint64        // under mu
	dgRecv       uint64
	dgOverrun    uint64        // received, and dropped unread: the stream held maxDatagramsIn
	lossPermille atomic.Uint32 // loss.share as last published, for PacketLoss
	newData      bool          // the packet being built carries data never sent before
	backlog      uint64        // bytes the streams hold unsent, as of the turn's start
	burstLeft    int           // bytes of a short burst after a pause still to send at burstRate
	burstRate    float64       // bytes per second
	lostCount    uint64
	ptoTotal     uint64

	// Stripes (stripe.go), sending: those not yet whole at the far end, in
	// order; the one packets still join; those to review.
	stripes                      []*stripe
	live                         int // of them, not yet done
	open                         *stripe
	touched                      []*stripe
	supply                       []*stripe // those being sent repairs, oldest first
	quietDue                     time.Time // when the sender's stop closes the open stripe
	quietHeld                    bool      // it stopped because the window holds it, not for want of anything to send
	quietDone                    bool      // the stop has been acted on
	lastMember                   uint64    // the last packet put in a stripe
	peerMark                     uint64    // the highest watermark a packet known to have arrived carried
	markDue                      time.Time // when a ping goes to carry a later one (markDelay)
	repairsSent                  uint64    // repair packets sent
	repaired                     uint64    // stripes they were sent for
	stripesClosed, stripePackets uint64    // stripes closed, and the packets in them

	// And receiving: the packets at and above the peer's watermark, the
	// repairs of stripes not yet whole, the stripes that are, and the
	// account the reports say.
	store recvStore
	sets  []*recvSet
	arr   arrivals // the account of what has arrived, as the reports say it (tally.go)
	far   farState // and the far end's, as its last report said it
	// Reports that go again by themselves, if nothing else sends one
	// (reportsSent): tellWhole of them after a stripe became whole, retell
	// after one that said something new, which is what news marks; repeating
	// says the report now due is such a repeat.
	tellWhole int
	news      bool
	retell    int
	repeating bool
	rebuilt   uint64 // packets rebuilt from repairs
	// the peer's repairs: arrived; for a stripe already whole; held by a stripe beyond its need when it became whole
	repairsIn, repairsLate, repairsOver uint64

	snap             Stats                 // published by the loop under mu, for Stats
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
		accept:      make(chan *Stream, 64),
		streams:     make(map[uint64]*Stream),
		connPeerMax: defaultConnWindow,
		peerWindow:  defaultStreamWindow,
		windowsDue:  cfg.StreamWindow != defaultStreamWindow || cfg.ConnWindow != defaultConnWindow,
		connRecvMax: cfg.ConnWindow,
		forgotten:   make(map[uint64]goneStream),
		pingReq:     make(chan struct{}, 1),
		dumpReq:     make(chan chan string),
		lastRecv:    time.Now(),
		spare:       buffers{most: int(cfg.ConnWindow / (8 * 1400))},
	}
	if cfg.Client {
		c.nextID = 1
	} else {
		c.nextID = 2
	}
	c.ackThresh, c.ackDelay = ackEvery, cfg.MaxAckDelay
	c.look()
	if r := cfg.Resume; r != nil {
		c.path.Resume(*r)
		c.loss.remember(max(r.Seen, r.Loss))
	}
	return c
}

// Receive hands the connection a packet that arrived, and copies it. It does
// not block.
func (c *Conn) Receive(p []byte) { c.in.put(p, c.cfg.ConnWindow) }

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
	q     [][]byte
	bytes uint64
	spare buffers       // for the next of them
	ready chan struct{} // holds one while there may be some to take
}

func (a *inbox) put(p []byte, limit uint64) {
	a.mu.Lock()
	if a.bytes += uint64(len(p)); a.bytes > limit {
		a.bytes -= uint64(len(p))
		a.mu.Unlock()
		return
	}
	a.q = append(a.q, append(a.spare.get(len(p)), p...))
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
func (a *inbox) take(room [][]byte, spare *buffers, want int) [][]byte {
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

// Close ends the connection; its streams fail with ErrClosed.
func (c *Conn) Close() {
	c.closeO.Do(func() {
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

// gone ends a connection whose far end has been talking to another (this
// side restarted, or dropped the one it had): its report named a packet this
// one never sent. GONE goes in a report, which the far end reads whatever it
// thinks of the packet's numbers.
func (c *Conn) gone() {
	c.cfg.Logf("stream: the far end reports packets this connection never sent: it was talking to another; closing")
	_ = c.cfg.Send(reportPart(nil, []byte{fGone}), true)
	c.Close()
}

// Ping makes the connection send a packet that asks for an acknowledgement:
// after the path under it changes, so that the far end learns the new one.
func (c *Conn) Ping() {
	select {
	case c.pingReq <- struct{}{}:
	default:
	}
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
	select {
	case s := <-c.accept:
		return s, nil
	case <-c.done:
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Stats is a snapshot of the connection's estimates.
type Stats struct {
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
	// packet; DeliveredBytes, what the far end has counted on the path.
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

// publish refreshes what Stats returns; the loop calls it.
func (c *Conn) publish() {
	v := &c.pv
	st := Stats{SRTT: v.SRTT, MinRTT: v.MinRTT, Bandwidth: v.Bandwidth, Cwnd: v.Window, Inflight: v.InFlight,
		Repairs: c.repairsSent, Repaired: c.repaired, Rebuilt: c.rebuilt,
		RepairsIn: c.repairsIn, RepairsLate: c.repairsLate, RepairsOver: c.repairsOver,
		Stripes: c.stripesClosed, StripePackets: c.stripePackets,
		Lost: c.lostCount, PTOs: c.ptoTotal, Lateness: c.arr.lateness(),
		Filled: v.Filled, Loss: -1, Resume: v.Resume,
		DatagramsRecv: c.dgRecv, DatagramsOverrun: c.dgOverrun,
		SentBytes: c.sentBytes, SentPackets: c.sentPackets, DeliveredBytes: v.Delivered,
		Turns: c.turns, Flushes: c.flushes,
		Keep: v.Keep, Mode: v.Mode, PacingRate: v.Pacing, LossFactor: v.LossFactor,
		LossBelow: v.LossBelow, LossAt: v.LossAt, Overdriven: v.Overdriven, Knee: v.Knee, PathRTT: v.MinRTT,
		PacketLoss: c.loss.share}
	if v.LossKnown {
		st.Loss = v.LossBelow
	}
	c.lossPermille.Store(uint32(c.loss.share * 1000))
	c.mu.Lock()
	st.Streams = len(c.streams)
	st.DatagramsSent, st.DatagramsDropped = c.dgSent, c.dgDropped
	c.snap = st
	c.mu.Unlock()
}

// PacketLoss is the share of packets lost lately, as last published. It takes
// no lock: SendBatch may call it.
func (c *Conn) PacketLoss() float64 { return float64(c.lossPermille.Load()) / 1000 }

func (c *Conn) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Conn) run() {
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	var in [][]byte // taken from c.in, and looked at up to next
	next := 0
	for {
		select {
		case <-c.in.ready:
			c.turns[0]++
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
					near.Read(in[next+1])
				}
				if !c.onPacket(in[next], now) {
					c.spare.put(in[next])
				}
				in[next] = nil
				next++
			}
		case <-c.wake:
			c.turns[2]++
		case <-c.pingReq:
			c.turns[2]++
			c.pingDue = true
		case r := <-c.dumpReq:
			r <- c.dump(time.Now())
		case <-t.C:
			c.turns[1]++
		case <-c.done:
			return
		}
		now := time.Now()
		c.look()
		c.onTimers(now)
		c.sendAll(now)
		c.reap()
		c.publish()
		if c.live == 0 && len(c.store.slots) == 0 {
			c.spare.b, c.spare.least, c.most = nil, 0, 0 // nothing is under way: the memory is given back
		} else if now.Sub(c.trimmed) >= time.Second {
			c.spare.trim()
			c.trimmed, c.most = now, c.most/2
		}
		t.Reset(c.nextDeadline(time.Now()))
	}
}

// ---- receiving ----

// onPacket takes a packet that arrived, and says whether p is kept, until the
// stripe it is of is whole.
func (c *Conn) onPacket(p []byte, now time.Time) (kept bool) {
	var room [inlineFrames]frame
	pn, below, frames, err := parsePacketInto(p, room[:])
	if err != nil || below > pn {
		return false
	}
	c.lastRecv = now
	// What the peer reports of what arrived there comes first, and by itself
	// when it has nothing else to send: it has no number, and none of what
	// follows -- what is counted, kept, acknowledged -- is about it.
	nr := 0
	for nr < len(frames) && isReport(frames[nr].typ) {
		nr++
	}
	c.onFrames(frames[:nr], now)
	if frames = frames[nr:]; pn == 0 {
		return false
	}
	c.recvAdvance(pn - below)
	// A packet with a number asks to be reported. One that says it is of a stripe is kept, to rebuild
	// the stripe's others with.
	eliciting := false
	var repair *frame
	of, index := memberOf(pn, frames)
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
	if !dup {
		// What cannot be kept is dropped unacknowledged, as the path might
		// have dropped it: the sender counts on what it hears acknowledged
		// being held.
		if (isMember && (c.store.held > c.recvCap() || !c.setFits(of))) || (repair != nil && !c.setFits(repair.off)) {
			return false
		}
		var keep []byte
		if isMember {
			keep = p
		}
		if !c.store.put(pn, keep, of, index) {
			return false
		}
		if isMember {
			kept = c.store.slot(pn) != nil // below the watermark none is
			c.setOf(of).got++
		}
	}
	// The sender waits to hear of a number given up, and of one it was told
	// was missing that came after all. Of a packet that is only out of
	// order, within the wait, there is nothing to tell it.
	top, settled := c.arr.top, c.arr.settled
	c.arr.add(pn, now, !dup)
	if pn > top {
		if c.arr.settle(now) {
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
func memberOf(pn uint64, frames []frame) (first uint64, index int) {
	for i := range frames {
		if f := &frames[i]; f.typ == fMember && f.off < pn && f.id < stripeMax {
			return pn - f.off, int(f.id)
		}
	}
	return 0, 0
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
	c.onFrames(frames, now)
}

// onFrames acts on a packet's frames.
func (c *Conn) onFrames(frames []frame, now time.Time) {
	for i := range frames {
		f := &frames[i]
		switch f.typ {
		case fTally:
			c.onTally(f.tally, now)
		case fGone:
			c.cfg.Logf("stream: the far end has no connection this one was talking to: closing")
			c.Close()
		case fRepair:
			c.onRepair(f, now)
		case fDatagram:
			if s := c.peerStream(f.id); s != nil {
				if s.pushDatagram(append([]byte(nil), f.data...)) {
					c.dgOverrun++
				}
				c.dgRecv++
			}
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
					select {
					case c.accept <- s:
					default:
						c.resetStream(s, 1)
					}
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
			}
		}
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
	if s := c.streams[id]; s != nil {
		return s
	}
	peerOdd := !c.cfg.Client
	if id == 0 || (id%2 == 1) != peerOdd || c.closed {
		return nil // ours and gone, or not a number the peer may use
	}
	if _, gone := c.forgotten[id]; gone {
		return nil // finished here; this is a late copy
	}
	n := 0
	for sid := range c.streams {
		if (sid%2 == 1) == peerOdd {
			n++
		}
	}
	if n >= c.cfg.MaxStreams {
		return nil
	}
	s := newStream(c, id, "", false)
	c.streams[id] = s
	return s
}

func (c *Conn) onStreamData(s *Stream, off uint64, data []byte, fin bool) {
	end := off + uint64(len(data))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resetRecv || s.resetSent {
		// The peer counted what it sent of a stream that is reset against the
		// connection's window: taken as read, it is given back.
		if end > s.recvHigh {
			c.connRecvd += end - s.recvHigh
			s.recvHigh = end
		}
		s.writeOffLocked()
		return
	}
	// A peer that has not heard this end's windows takes them for the usual
	// ones: what it sends by that is taken, not held against it.
	if end > s.recvMax+max(defaultStreamWindow, c.cfg.StreamWindow)-c.cfg.StreamWindow {
		s.mu.Unlock()
		c.resetStream(s, 2) // the peer ignored flow control
		s.mu.Lock()
		return
	}
	if end > s.recvHigh {
		c.connRecvd += end - s.recvHigh
		s.recvHigh = end
	}
	if s.readClosed && end > s.recvNext && len(data) > 0 {
		// Closed here, and the peer still sends: as TCP answers data for a
		// closed socket with a reset, so that the far end stops (a download
		// abandoned half way would otherwise go on to its end, unread).
		s.mu.Unlock()
		c.resetStream(s, resetStopped)
		s.mu.Lock()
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

// look takes the path's account as it stands: what the connection sends by
// until its next turn, and what the reports since the last turn said of the
// path's loss. The account is every datagram's on the path, of this
// connection and of whatever else goes there, reports among them: an end
// that mostly listens numbers few packets of its own, and its count of them
// said little of a path it was about to send a request on.
func (c *Conn) look() {
	p := c.cfg.Path()
	v := p.View()
	if p != c.path {
		// Another path. Its counts begin where they are, and what it has
		// counted before stands in for them: a first response on a path
		// the tunnel has found to lose a fifth is sized for that.
		c.path, c.fated, c.lostSeen = p, v.Fated, v.Lost
		if loss, ok := p.Loss(); ok && c.loss.seen == 0 {
			c.loss.remember(loss)
		}
	}
	if n := v.Fated - c.fated; n > 0 {
		c.loss.fates(int(n), int(v.Lost-c.lostSeen))
		c.lostCount += v.Lost - c.lostSeen
		c.fated, c.lostSeen = v.Fated, v.Lost
	}
	if v.Delivered > c.pv.Delivered {
		c.ptoCount = 0
	}
	c.pv, c.limited = v, v.LimitedUntil > 0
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
// least, and the 5 ms the probe timeout allows for, at most).
func (c *Conn) queueAckFrequency() {
	if c.pv.SRTT == 0 {
		return
	}
	every := ackEveryFor(c.pv.Window, c.cfg.MaxPacket())
	delay := min(max(c.pv.SRTT/4, time.Millisecond), c.cfg.MaxAckDelay)
	if every == c.afThresh && delay > c.afDelay*3/4 && delay < c.afDelay*5/4 {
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
	if srtt == 0 {
		srtt, v = cc.InitialRTT, cc.InitialRTT/2
	}
	if 4*v < time.Millisecond {
		v = time.Millisecond / 4
	}
	return (srtt + 4*v + c.cfg.MaxAckDelay) << c.ptoCount
}

func (c *Conn) onTimers(now time.Time) {
	if c.cfg.IdleTimeout > 0 && now.Sub(c.lastRecv) > c.cfg.IdleTimeout {
		c.cfg.Logf("stream: nothing heard for %v: closing", c.cfg.IdleTimeout)
		c.Close()
		return
	}
	if c.keepsAlive() && !c.pingDue && now.Sub(c.lastSendAt) >= c.cfg.Keepalive {
		c.pingDue = true
	}
	if c.listed > 0 && !c.lastEliciting.IsZero() && !now.Before(c.lastEliciting.Add(c.pto())) {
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
	if due := c.arr.settleDue(); !due.IsZero() && !now.Before(due) && c.arr.settle(now) {
		c.ackNow, c.news = true, true // a number waited for is now taken as lost: the sender waits to hear it
	}
	c.quietTimer(now)
	c.markTimer(now)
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
	if c.keepsAlive() {
		consider(c.lastSendAt.Add(c.cfg.Keepalive))
	}
	consider(c.quietDue)
	consider(c.markDue)
	if c.listed > 0 && !c.lastEliciting.IsZero() {
		consider(c.lastEliciting.Add(c.pto()))
	}
	mp := c.cfg.MaxPacket()
	if c.wantSend() && c.windowOpen(mp) {
		consider(c.paceWake())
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
		// when a packet can go.
		d = noPacketPoll
	}
	return d
}

// keepsAlive says whether keepalive pings are in order: with a stream open
// and nothing in flight. The timer that sends them and the deadline that
// wakes the loop for it both ask here. (The deadline did not look at the
// streams: with none open no ping was sent, the deadline stayed in the
// past, and the loop woke at once, over and over -- a processor to each
// connection from the keepalive's time after its last stream closed until
// the idle timeout closed it.)
func (c *Conn) keepsAlive() bool {
	if c.cfg.Keepalive <= 0 || c.listed != 0 {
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
// symbols until then, took that trip longer.
func (c *Conn) windowOpen(size int) bool {
	w := c.pv.Window
	if len(c.supply) > 0 && c.supply[0].tail && !c.pv.ProbeRTT {
		w *= 2 // (not in ProbeRTT, which is there to empty the path)
	}
	return c.pv.InFlight+size+c.cfg.Overhead <= w
}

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
		c.cfg.Reporting(c.repeating && !c.news)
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
		c.flush(now)
		c.wakeWriters()
		clear(c.turn)
		c.turn = c.turn[:0]
	}()
	c.stripesReview(now)
	if c.backlog == 0 && c.listed > 0 {
		// All sent, the window full or not: the burst has ended as far as new
		// data goes, and waiting for room in the window to notice would hold
		// its last repairs back a round trip.
		c.quiet(now, false)
	}
	if c.listed == 0 && c.backlog > 0 && c.backlog <= maxShortBurst && c.burstLeft <= 0 {
		c.burstLeft = int(c.backlog)
		c.burstRate = float64(c.backlog) / (c.rtt() / 4).Seconds()
	}
	// What is waiting to go: the streams' data, and a packet at least for
	// each stripe being sent repairs.
	waiting := c.backlog + uint64(len(c.supply))*uint64(c.cfg.MaxPacket())
	// What is on its way and waiting may not be enough to fill the path: a
	// burst shorter than the path's worth measures how fast it was sent, not
	// how fast the path is. The path's account is told what there is
	// (cc.Estimator.Offer), and takes what is sent now for what it is.
	c.limited = c.path.Offer(int(min(waiting, 1<<30)), now)
	mp := c.cfg.MaxPacket()
	if mp < minPacketBytes {
		return
	}
	c.turn = c.list(c.turn[:0])
	for i := 0; i < 1024; i++ {
		c.reporting()
		probe := c.probesDue > 0
		cwndOK := c.windowOpen(mp)
		if !probe && !(cwndOK && c.paceMaySend(now)) {
			if c.ackNow {
				c.sendPacket(now, mp, false) // a report alone, which neither window nor pacing holds back
			}
			if !c.wantSend() {
				// The last of the data went out just now: nothing will wake the
				// loop for it until acknowledgements return, a round trip on.
				c.quiet(now, false)
			} else if !cwndOK {
				c.quiet(now, true)
			} else if c.heldAt.IsZero() {
				c.heldAt = now // the pacing holds what there is to send: how long, the path is told
			}
			return // a report, or the pacing timer brings the loop back
		}
		sent, eliciting := c.sendPacket(now, mp, true)
		if !sent {
			if cwndOK && !c.hasUnsent() {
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
			return // a report went out alone: there was no data
		}
		if !c.heldAt.IsZero() {
			c.path.Gap(now.Sub(c.heldAt))
			c.heldAt = time.Time{}
		}
		now = now.Add(time.Since(now)) // time.Now, but for the reading of the calendar
	}
}

// sendPacket builds one packet: the report when one is due, then either a repair
// that is owed, or control frames and new data, streams in turn. withData
// false sends only a report. It says whether a packet went out and whether it
// had a number.
func (c *Conn) sendPacket(now time.Time, maxPacket int, withData bool) (bool, bool) {
	c.stripeFull(now)
	c.pn++
	pn := c.pn
	c.newData = false
	mark := c.watermark(pn)
	c.headLen = uvLen(pn) + uvLen(pn-mark)
	// Repairs go before new data, the oldest stripe's first: it is what the
	// far end is waiting behind. A probe with nothing owed sends one too.
	var rep *stripe
	var seed uint32
	var sym []byte
	if withData {
		if rep = c.stripeOwing(); rep == nil && c.probesDue > 0 {
			rep = c.stripeProbe(now)
		}
		if rep != nil {
			seed, sym = c.stripeRepair(rep)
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
	if withData && rep == nil {
		need = c.datagramHead()
	}
	// The reports go ahead of the packet's own content (wire.go). before is
	// what a packet holds ahead of its frames with n bytes of them.
	var reports []byte
	before := func(n int) int { return 1 + uvLen(uint64(n)) + n + c.headLen }
	// A report that is due only by its timer rides along with whatever
	// else goes; it does not go alone before then.
	hasAck, ackRides := false, !c.ackNow
	if (c.ackNow || (!c.ackDue.IsZero() && withData)) && !c.arr.topAt.IsZero() {
		ack := c.appendReport(nil, now)
		if n := before(len(ack)); (rep != nil && n+repairHeader+len(sym) > maxPacket) || (need > 0 && n+need > maxPacket-memberRoom) {
			if c.ackNow {
				// No room for both: the report goes first, alone, and the
				// repair or the datagram in the next packet.
				rep, withData = nil, false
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
	isMember, must := false, false
	if rep != nil {
		b = appendRepair(b, rep.first, rep.span, rep.k, seed, sym)
		frames = append(frames, sentFrame{typ: fRepair})
	} else if withData {
		b, frames = c.fill(b, maxPacket-memberRoom, frames)
		if len(frames) == 0 && (c.pingDue || c.probesDue > 0) {
			b = append(b, fPing)
			frames = append(frames, sentFrame{typ: fPing})
		}
		if isMember, must = member(frames); isMember {
			// It says, last of all, which stripe it is of and where in it.
			var index int
			of, index = c.stripeFor(pn, now)
			first := pn
			if of != nil {
				first = of.first
			}
			b = appendMember(b, index, pn-first)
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
	*p = sentPacket{pn: pn, at: now, size: len(b), mark: mark}
	p.frames = append(p.room[:0], frames...)
	if rep != nil {
		p.st, p.repair = rep, true
		rep.reps = append(rep.reps, p)
		rep.poke = max(rep.poke-1, 0)
		rep.repFly++
		c.repairsSent++
	} else if isMember {
		c.stripeAdd(of, p, b, own, must)
	}
	c.unacked = append(c.unacked, p)
	c.listed += len(b)
	// The path counts what goes on the wire: the packet and what the tunnel
	// puts around it.
	wire := len(b) + c.cfg.Overhead
	c.pv.InFlight += wire
	c.lastEliciting = now
	rate := c.pv.Pacing
	if c.burstLeft > 0 {
		// A short burst after a pause goes out within a quarter of the round
		// trip, whatever the estimate: bursts this short cannot measure the
		// path (their samples are too brief to count), so the estimate they
		// leave is low, and pacing them at it would add up to half a round trip
		// to every response.
		rate = max(rate, c.burstRate)
		c.burstLeft -= len(b)
	} else if rep != nil {
		rate = max(rate, rep.burstRate) // and the repairs of such a burst are of it
	}
	if rate > 0 {
		gap := time.Duration(float64(wire) / rate * float64(time.Second))
		if floor := now.Add(-2 * time.Millisecond); c.nextSend.Before(floor) {
			c.nextSend = floor // a quiet spell earns no more than a short burst
		}
		c.nextSend = c.nextSend.Add(gap)
	}
	if c.cfg.Reserve != nil {
		if t := c.cfg.Reserve(len(b)); t.After(c.nextSend) {
			c.nextSend = t
		}
	}
	return true, true
}

// emit sends a built packet, now or with the turn's batch. once: nothing
// holds b when it has gone.
func (c *Conn) emit(now time.Time, pn uint64, b []byte, filler, once bool) {
	c.sentBytes += uint64(len(b))
	c.sentPackets++
	if once {
		c.freed = append(c.freed, b)
	}
	if c.cfg.SendBatch != nil {
		c.outq, c.outFiller = append(c.outq, b), append(c.outFiller, filler)
		if len(c.outq) >= maxBatch {
			c.flush(now)
		}
		return
	}
	if err := c.cfg.Send(b, filler); err != nil {
		c.sendFailed(now, 1, err)
	}
	c.reclaim()
}

// flush hands SendBatch what is waiting.
func (c *Conn) flush(now time.Time) {
	if len(c.outq) == 0 {
		c.reclaim()
		return
	}
	c.flushes++
	if err := c.cfg.SendBatch(c.outq, c.outFiller); err != nil {
		c.sendFailed(now, len(c.outq), err)
	}
	clear(c.outq)
	c.outq, c.outFiller = c.outq[:0], c.outFiller[:0]
	c.reclaim()
}

// reclaim takes the freed buffers back: nothing waits in outq.
func (c *Conn) reclaim() {
	for i, b := range c.freed {
		c.spare.put(b)
		c.freed[i] = nil
	}
	c.freed = c.freed[:0]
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
// A stream is spoken of again, with the same figure if its window has not
// moved, once its reader has read an eighth of what unread bytes leave free
// of the connection's window: between words its sender takes no more than
// a quarter of what the other streams leave (Stream.sendLimit). The
// connection's step is that eighth too: a step of all of it, with most of
// it held by streams nobody read, was more than the rest could read, and
// nothing was renewed.
func (c *Conn) queueWindowUpdates(now time.Time) {
	c.backlog = 0
	rtt := c.rtt()
	renew := max(c.free()/windowStep, 1) // by the last turn's count of what was read: no more than now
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
		if s.wantReset && !s.resetSent {
			resets = append(resets, s)
		}
		consumed += s.consumedTotal()
		if !s.resetSent && !s.resetRecv {
			c.backlog += s.finOff() - s.sendNext
		}
		s.readerPace(now, rtt)
		s.step = renew
		if limit := s.recvLimit(); !s.finRecv && !s.resetRecv && !s.resetSent && (limit >= s.recvMax+s.window()/windowStep || s.consumed >= s.said+s.step) {
			s.recvMax, s.said = max(s.recvMax, limit), s.consumed
			c.ctrl = append(c.ctrl, ctrlFrame{typ: fMaxData, id: s.id, max: s.recvMax})
		}
		s.mu.Unlock()
	}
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
	if next := c.connConsumed + c.cfg.ConnWindow; next >= c.connRecvMax+max(c.free()/windowStep, 1) {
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

// list adds the streams to to.
func (c *Conn) list(to []*Stream) []*Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.streams {
		to = append(to, s)
	}
	return to
}

// fill adds control frames, then data, to the packet.
func (c *Conn) fill(b []byte, maxPacket int, frames []sentFrame) ([]byte, []sentFrame) {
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
	b, frames = c.fillDatagrams(b, maxPacket, frames)
	ss := c.turn
	if len(ss) == 0 {
		ss = c.list(nil)
	}
	// Streams take turns from where the last packet left off, so one busy
	// stream cannot starve the rest.
	n := len(ss)
	for k := 0; k < n; k++ {
		s := ss[(int(c.pn)+k)%n]
		room := maxPacket - len(b) - streamFrameOverhead
		if room <= 0 {
			return b, frames
		}
		b, frames = c.fillStream(s, b, maxPacket, frames)
	}
	return b, frames
}

func (c *Conn) fillStream(s *Stream, b []byte, maxPacket int, frames []sentFrame) ([]byte, []sentFrame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resetSent || s.resetRecv {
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
		room := maxPacket - len(b) - streamFrameOverhead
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
			if n > uint64(room) {
				n = uint64(room)
			}
			c.connSent += n
			c.newData = true
		}
		if s.finQueued() && off+n == s.finOff() {
			fin = true
		}
		b = s.takeBytes(appendStreamHeader(b, s.id, off, n, fin), n)
		frames = append(frames, sentFrame{typ: fStream, id: s.id, len: n, fin: fin})
		if fin {
			s.finSent = true
		}
		if n == 0 {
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
