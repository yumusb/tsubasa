// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package stream carries reliable, ordered byte streams over an unreliable
// datagram channel: the tunnel's encrypted session. It lets one end take an
// application's TCP connection where it starts and the other open its own TCP
// connection to where it was going, so that the long, lossy part of the way is
// covered by this layer instead of by the end-to-end TCP. That matters because
// a TCP sender halves its rate at every loss it sees and is clocked by the
// other end's acknowledgements; here the rate comes from bbr, which a path
// that drops at random does not slow, and what is lost is rebuilt at the far
// end from repair symbols rather than sent again (stripe.go).
//
// What became of the packets sent, the receiver says: its reports are the
// state of its account, not a list of what arrived (tally.go). The round-trip
// estimate is QUIC's (RFC 9002), and a probe timeout covers the tail.
package stream

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config sets up one end of a connection.
type Config struct {
	// Client opens streams; the other end accepts them. (Stream numbers: odd
	// from the client, even from the server.)
	Client bool
	// Send transmits one packet. It is called from the connection's own
	// goroutine and may block briefly.
	Send func(p []byte) error
	// SendBatch, when set, transmits several packets at once in place of Send:
	// what one turn of the loop sends, in a single call (a system call that
	// sends many datagrams costs about what one that sends one does).
	SendBatch func(pkts [][]byte) error
	// MaxPacket is the largest packet Send can carry, read before each packet.
	MaxPacket func() int
	// StreamWindow and ConnWindow bound what the peer may send ahead of what the
	// application has read, per stream and for the connection. What a stream
	// holds behind a hole, waiting for the path, is not counted against the
	// stream's window (Stream.recvLimit); the connection's bounds it. They
	// are this end's alone, 8 MB and 32 MB unless set: an end that sets
	// them otherwise tells its peer (fWindows), which need not be set alike.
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
	// InitialRTT is the round trip assumed until one is measured: the tunnel's
	// own estimate, when it has one (default 300ms).
	InitialRTT time.Duration
	// Reserve, when set, is told the size of each packet handed to Send and
	// says when the next may go at the earliest: a bound on the rate, which
	// other connections may share, kept whatever the rate control would send.
	Reserve func(n int) time.Time
	// Arrived, when set, is the count the tunnel below has of the peer's
	// packets: how many arrived, of how many the peer had sent by the highest
	// of them. A connection that has counted few of its own yet tells the far
	// end this instead (inbound), so that what it is sent first is sized for
	// the path as the tunnel has found it.
	Arrived func() (got, of uint64)
	// Resume, when set, is what an earlier connection measured of this path:
	// the connection starts near that rate instead of from the initial window,
	// carefully (resume.go, RFC 9959).
	Resume *Resume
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
	if c.StreamWindow == 0 {
		c.StreamWindow = defaultStreamWindow
	}
	if c.ConnWindow == 0 {
		c.ConnWindow = defaultConnWindow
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
	if c.InitialRTT == 0 {
		c.InitialRTT = 300 * time.Millisecond
	}
	if c.MaxPacket == nil {
		c.MaxPacket = func() int { return 1200 }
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
	ackEvery      = 8 // acknowledge at once after this many packets that ask for one
	inQueue       = 4096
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

	in     chan inPkt
	wake   chan struct{}
	done   chan struct{}
	closeO sync.Once
	accept chan *Stream

	mu      sync.Mutex // guards streams, nextID, closed
	streams map[uint64]*Stream
	nextID  uint64
	closed  bool

	// Everything below belongs to the connection's goroutine.
	pn       uint64
	unacked  []*sentPacket // the numbered packets sent, from the far end's settled mark up, in order
	listed   int           // their bytes
	settled  uint64        // the bytes of those that were below it
	inflight int           // listed, less what the far end says has arrived of them

	srtt, rttvar    time.Duration
	latestRTT       time.Duration
	minRTT          time.Duration
	ptoCount        int
	lastEliciting   time.Time
	probesDue       int
	delivered       uint64
	deliveredAt     time.Time
	firstSentAt     time.Time
	appLimitedUntil uint64
	cc              *bbr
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
	fed          []*Stream  // streams this turn took bytes from: their writers are woken at its end
	lostBytes    uint64     // of packets found lost
	trace        [24]string // the latest notable events, for Dump
	traceN       int
	outq         [][]byte  // packets built and waiting for SendBatch
	flushBufs    []*pktBuf // pooled report-only buffers to return after SendBatch flush
	reportBuf    []byte    // reusable scratch slice for appendReport/appendSeen
	parseBuf     []frame   // reusable scratch slice for onPacket
	rebuiltBuf   []frame   // reusable scratch slice for onRebuilt (avoids aliasing during recursive onRepair)
	tallyScratch tally     // reusable tally struct for onPacket
	headLen      int       // the bytes of the packet being built that every packet begins with
	sendErrAt    time.Time // when a failed Send was last logged
	sendErrCount int

	loss         lossShare                   // the share of packets lost lately
	seenSaid     int                         // numbered packets arrived since the tunnel's count last went back
	seenOnce     bool                        // it has gone back at least once
	told         lossShare                   // the share of this end's packets the far end last said never reached it
	tunnel       [2]struct{ got, of uint64 } // the tunnel's count of what arrived here, a while ago and before that (appendSeen)
	standIn      lossShare                   // the other direction's loss, while nothing is known of this one (sizing)
	cr           careful
	spurious     uint64        // packets the far end counted missing that arrived after all
	dgOut        []outDatagram // datagrams queued to go (datagram.go), under mu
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
	store     recvStore
	sets      []*recvSet
	arr       arrivals // the account of what has arrived, as the reports say it (tally.go)
	far       farState // and the far end's, as its last report said it
	tellWhole int      // reports still to go by themselves after a stripe became whole (reportsSent)
	rebuilt   uint64   // packets rebuilt from repairs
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
// RecvBufSize is the capacity of a pooled RecvBuf.
const RecvBufSize = pktBufSize

// RecvBuf is a pooled receive buffer that callers can decrypt stream packets
// into and hand to Conn.ReceivePooled, avoiding per-packet heap allocations.
type RecvBuf struct {
	B [pktBufSize]byte
}

var recvBufPool = sync.Pool{New: func() any { return new(RecvBuf) }}

func GetRecvBuf() *RecvBuf { return recvBufPool.Get().(*RecvBuf) }

func PutRecvBuf(b *RecvBuf) {
	if b != nil {
		recvBufPool.Put(b)
	}
}

type inPkt struct {
	data []byte
	buf  *RecvBuf
}

const pktBufSize = 2048

type pktBuf struct {
	b [pktBufSize]byte
}

var (
	pktBufPool     = sync.Pool{New: func() any { return new(pktBuf) }}
	sentPacketPool = sync.Pool{New: func() any { return new(sentPacket) }}
)

type sentPacket struct {
	pn          uint64
	at          time.Time
	size        int
	frames      []sentFrame
	frameBuf    [4]sentFrame
	delivered   uint64
	deliveredAt time.Time
	firstSentAt time.Time
	appLimited  bool
	phase       uint8 // the congestion controller's, when it was sent
	cycle       uint8 // and its gain cycle (bbr.cycleID)

	mark   uint64  // the watermark it carried
	st     *stripe // the stripe it is of, or is a repair of
	repair bool    // a repair of st
	b      []byte  // the packet as it went, until st has it laid out for coding or is whole
	buf    *pktBuf // pooled backing storage for b, returned when refs reaches 0
	refs   uint8   // references held by c.unacked and/or stripe (members/reps)
	must   bool    // something in it has to arrive
	in     bool    // the far end has it: below the number nothing is missing under, or its stripe is whole
}

func (p *sentPacket) release() {
	if p.refs == 0 {
		return
	}
	p.refs--
	if p.refs == 0 {
		if p.buf != nil {
			pktBufPool.Put(p.buf)
		}
		*p = sentPacket{}
		sentPacketPool.Put(p)
	}
}

type sentFrame struct {
	typ      byte
	id       uint64
	off, len uint64
	fin      bool
	max      uint64
	code     byte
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
		in:          make(chan inPkt, inQueue),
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
	}
	if cfg.Client {
		c.nextID = 1
	} else {
		c.nextID = 2
	}
	mss := cfg.MaxPacket()
	if mss < 1200 {
		mss = 1200 // not known yet: a typical path's
	}
	c.cc = newBBR(mss)
	c.ackThresh, c.ackDelay = ackEvery, cfg.MaxAckDelay
	c.crStart(cfg.Resume)
	return c
}

// Receive hands the connection a packet that arrived, and p with it: the
// caller must not touch p again. It does not block: when the connection is
// this far behind, the packet is dropped, as the path would.
func (c *Conn) Receive(p []byte) {
	c.ReceivePooled(p, nil)
}

// ReceivePooled hands the connection a packet backed by a pooled RecvBuf; the
// connection owns buf and returns it via PutRecvBuf once no longer needed.
func (c *Conn) ReceivePooled(p []byte, buf *RecvBuf) {
	select {
	case c.in <- inPkt{data: p, buf: buf}:
	default:
		PutRecvBuf(buf)
	}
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
	_ = c.cfg.Send(reportPart(nil, []byte{fGone}))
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
	fmt.Fprintf(&b, "bbr round %d filled %v app-limited until %d (delivered %d)\n", c.cc.round, c.cc.filled, c.appLimitedUntil, c.delivered)
	fmt.Fprintf(&b, "pn %d inflight %d cwnd %d unacked %d srtt %v minrtt %v pto#%d probes %d ping %v bbr %d bw %.0f nextSend %v lastRecv %v ago lossTime %v ackDue %v ctrl %d conn sent %d/%d recv %d/%d",
		c.pn, c.inflight, c.cc.cwnd(), len(c.unacked), c.srtt, c.minRTT, c.ptoCount, c.probesDue, c.pingDue, c.cc.mode, c.cc.bw.get(),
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
	// Lost counts packets found lost; PTOs, probe timeouts.
	Lost, PTOs uint64
	// Spurious counts packets found lost that were acknowledged after all
	// (reordering taken for loss).
	Spurious uint64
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
	// packet; LostBytes, the bytes of packets found lost; DeliveredBytes, of
	// packets acknowledged.
	SentBytes, SentPackets, LostBytes, DeliveredBytes uint64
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
}

// Stats reads the estimates as the connection last published them.
func (c *Conn) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snap
}

// publish refreshes what Stats returns; the loop calls it.
func (c *Conn) publish() {
	st := Stats{SRTT: c.srtt, MinRTT: c.minRTT, Bandwidth: c.cc.bw.get(), Cwnd: c.cc.cwnd(), Inflight: c.inflight,
		Repairs: c.repairsSent, Repaired: c.repaired, Rebuilt: c.rebuilt,
		RepairsIn: c.repairsIn, RepairsLate: c.repairsLate, RepairsOver: c.repairsOver,
		Stripes: c.stripesClosed, StripePackets: c.stripePackets,
		Lost: c.lostCount, PTOs: c.ptoTotal,
		Filled: c.cc.filled, Loss: -1, Resume: c.cr.outcome, Spurious: c.spurious,
		DatagramsRecv: c.dgRecv, DatagramsOverrun: c.dgOverrun,
		SentBytes: c.sentBytes, SentPackets: c.sentPackets, LostBytes: c.lostBytes, DeliveredBytes: c.delivered,
		Turns: c.turns, Flushes: c.flushes,
		Mode: c.cc.mode.String(), PacingRate: c.cc.pacingRate(c.srtt), LossFactor: c.cc.lossFactor(),
		LossBelow: c.cc.lossDown, LossAt: c.cc.lossUp, Overdriven: c.cc.congested, Knee: c.cc.knee, PathRTT: c.cc.minRTT,
		PacketLoss: c.loss.share}
	if c.cc.fateRuns > 0 {
		st.Loss = c.cc.lossDown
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
	for {
		select {
		case pkt := <-c.in:
			c.turns[0]++
			now := time.Now()
			c.onPacketPooled(pkt.data, pkt.buf, now)
			for i := 0; i < 64; i++ { // take what else is waiting before replying
				select {
				case pkt := <-c.in:
					// It was here by now: the clock read again would only add
					// to its round trip the time the others took.
					c.onPacketPooled(pkt.data, pkt.buf, now)
					continue
				default:
				}
				break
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
		c.onTimers(now)
		c.sendAll(now)
		c.reap()
		c.publish()
		t.Reset(c.nextDeadline(time.Now()))
	}
}

// ---- receiving ----

func (c *Conn) onPacket(p []byte, now time.Time) {
	c.onPacketPooled(p, nil, now)
}

func (c *Conn) onPacketPooled(p []byte, buf *RecvBuf, now time.Time) {
	if buf != nil {
		defer func() {
			if buf != nil {
				PutRecvBuf(buf)
			}
		}()
	}
	pn, below, frames, err := parsePacketIntoWithTally(p, c.parseBuf, &c.tallyScratch)
	if err != nil || below > pn {
		return
	}
	c.parseBuf = frames[:0]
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
		return
	}
	c.recvAdvance(pn - below)
	// A packet with a number asks to be reported. One that says it is of a stripe is kept, to rebuild
	// the stripe's others with.
	eliciting := false
	var repair *frame
	of, index := memberOf(pn, frames)
	for i := range frames {
		switch frames[i].typ {
		case fTally, fMember, fSeen:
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
			return
		}
		var keep []byte
		var keepBuf *RecvBuf
		if isMember {
			keep = ownPart(p) // as its stripe has it
			keepBuf = buf
		}
		if !c.store.put(pn, keep, keepBuf, of, index) {
			return
		}
		if keepBuf != nil && pn >= c.store.base {
			buf = nil // ownership transferred to recvStore slot
		}
		if isMember {
			c.setOf(of).got++
		}
	}
	// The sender waits to hear of a number given up, and of one it was told
	// was missing that came after all. Of a packet that is only out of
	// order, within the wait, there is nothing to tell it.
	top, settled := c.arr.top, c.arr.settled
	c.arr.add(pn, len(p), now, !dup)
	c.seenSaid++
	if pn > top {
		if c.arr.settle(now) {
			c.ackNow = true
		}
	} else if eliciting && pn < settled {
		c.ackNow = true
	}
	if eliciting {
		c.elicitedNoAk++
		if c.elicitedNoAk >= c.ackThresh {
			c.ackNow = true
		} else if c.ackDue.IsZero() {
			c.ackDue = now.Add(c.ackDelay)
		}
	}
	if dup {
		return
	}
	c.onFrames(frames, now)
	if isMember && len(c.sets) > 0 {
		c.setsOnData(of, now)
	}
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
	pn, _, frames, err := parsePacketIntoWithTally(b, c.rebuiltBuf, nil)
	if err != nil || c.store.got(pn) || !c.store.put(pn, nil, nil, 0, 0) { // its stripe is whole: where it was in it no longer matters
		return
	}
	c.rebuiltBuf = frames[:0]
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
		case fSeen:
			if f.max > 0 {
				c.told = lossShare{share: float64(f.off) / float64(f.max), seen: int(min(f.max, lossSpan))}
			}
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
				if f.max > s.peerMax || !s.peerTold {
					s.peerMax = f.max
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
	if end > s.recvHigh {
		c.connRecvd += end - s.recvHigh
		s.recvHigh = end
	}
	if end > s.recvNext && len(data) > 0 {
		if off > s.recvNext {
			s.keepSegment(off, data) // ahead of a gap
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
			}
			if len(s.segs) == 0 {
				s.segs = nil
			}
		}
	}
	s.wakeLocked()
}

func (c *Conn) updateRTT(sample, ackDelay time.Duration) {
	if sample <= 0 {
		return
	}
	c.latestRTT = sample
	if c.minRTT == 0 || sample < c.minRTT {
		c.minRTT = sample
	}
	if ackDelay > c.cfg.MaxAckDelay {
		ackDelay = c.cfg.MaxAckDelay
	}
	adj := sample
	if sample-ackDelay >= c.minRTT {
		adj = sample - ackDelay
	}
	if c.srtt == 0 {
		c.srtt, c.rttvar = adj, adj/2
		return
	}
	d := c.srtt - adj
	if d < 0 {
		d = -d
	}
	c.rttvar = (3*c.rttvar + d) / 4
	c.srtt = (7*c.srtt + adj) / 8
}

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
	if c.srtt == 0 {
		return
	}
	every := ackEveryFor(c.cc.cwnd(), c.cfg.MaxPacket())
	delay := min(max(c.srtt/4, time.Millisecond), c.cfg.MaxAckDelay)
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
	srtt, v := c.srtt, c.rttvar
	if srtt == 0 {
		srtt, v = c.cfg.InitialRTT, c.cfg.InitialRTT/2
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
	if c.inflight > 0 && !c.lastEliciting.IsZero() && !now.Before(c.lastEliciting.Add(c.pto())) {
		// Nothing has been heard for a probe timeout: send probes, which go out
		// whatever the window says, and wait twice as long for the next.
		c.ptoCount++
		c.ptoTotal++
		c.note("probe timeout #%d, inflight %d", c.ptoCount, c.inflight)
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
		c.ackNow = true // a number waited for is now taken as lost: the sender waits to hear it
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
	if c.inflight > 0 && !c.lastEliciting.IsZero() {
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
	if c.cfg.Keepalive <= 0 || c.inflight != 0 {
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
	w := c.cc.cwnd()
	if len(c.supply) > 0 && c.supply[0].tail && c.cc.mode != bbrProbeRTT {
		w *= 2 // (not in ProbeRTT, which is there to empty the path)
	}
	return c.inflight+size <= w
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
	for _, s := range c.streams {
		s.mu.Lock()
		w := s.hasSendable(c.connPeerMax > c.connSent)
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
	}()
	c.crCheck(now)
	c.stripesReview(now)
	if c.backlog == 0 && c.inflight > 0 {
		// All sent, the window full or not: the burst has ended as far as new
		// data goes, and waiting for room in the window to notice would hold
		// its last repairs back a round trip.
		c.quiet(now, false)
	}
	if c.inflight == 0 && c.backlog > 0 && c.backlog <= maxShortBurst && c.burstLeft <= 0 {
		srtt := c.srtt
		if srtt == 0 {
			srtt = c.cfg.InitialRTT
		}
		c.burstLeft = int(c.backlog)
		c.burstRate = float64(c.backlog) / (srtt / 4).Seconds()
	}
	// What is waiting to go: the streams' data, and a packet at least for
	// each stripe being sent repairs.
	waiting := c.backlog + uint64(len(c.supply))*uint64(c.cfg.MaxPacket())
	if bdp := c.cc.bdp(); (c.cc.bw.get() > 0 && uint64(c.inflight)+waiting < uint64(bdp)) ||
		(c.cc.bw.get() == 0 && waiting < uint64(c.cfg.MaxPacket()) && c.inflight < c.cc.cwnd()) {
		// What is in flight and waiting cannot fill the pipe: a burst shorter
		// than the path's worth measures how fast it was sent, not how fast
		// the path is, and its rate samples must not lower the estimate.
		// Before there is an estimate, Linux's rule: less than a packet
		// waiting, and room in the window. The first sample otherwise came
		// from a lone datagram or a short request, a few hundred bytes a
		// second, and was taken for a measure of the path.
		c.appLimitedUntil = max(c.appLimitedUntil, c.delivered+uint64(c.inflight)+waiting+1)
	}
	for i := 0; i < 1024; i++ {
		mp := c.cfg.MaxPacket()
		if mp < minPacketBytes {
			return
		}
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
				c.appLimitedUntil = c.delivered + uint64(c.inflight) + 1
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
		if i&15 == 15 {
			now = time.Now()
		}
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
		ack := c.appendSeen(c.appendReport(c.reportBuf[:0], now))
		c.reportBuf = ack[:0]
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
	// The tunnel's count of what arrived here rides with whatever else goes,
	// once there is more to it than was last said.
	saw := hasAck
	if n := before(seenRoom); !hasAck && (c.seenSaid >= seenEvery || !c.seenOnce) && (rep == nil || n+repairHeader+len(sym) <= maxPacket) &&
		(need == 0 || n+need <= maxPacket-memberRoom) {
		reports = c.appendSeen(c.reportBuf[:0])
		c.reportBuf = reports[:0]
		saw = len(reports) > 0
	}
	var pb *pktBuf
	var b []byte
	if maxPacket <= pktBufSize {
		pb = pktBufPool.Get().(*pktBuf)
		b = reportPart(pb.b[:0], reports)
	} else {
		b = reportPart(make([]byte, 0, maxPacket), reports)
	}
	own := len(b) // where the packet's own content begins
	b = binary.AppendUvarint(binary.AppendUvarint(b, pn), pn-mark)
	p := sentPacketPool.Get().(*sentPacket)
	frames := p.frameBuf[:0]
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
	if len(frames) == 0 && (!hasAck || ackRides) {
		c.pn--
		if pb != nil {
			pktBufPool.Put(pb)
		}
		*p = sentPacket{}
		sentPacketPool.Put(p)
		return false, false
	}
	if hasAck {
		c.ackNow, c.ackDue, c.elicitedNoAk = false, time.Time{}, 0
		c.reportsSent(now)
	}
	if saw {
		c.seenSaid, c.seenOnce = 0, true
	}
	if len(frames) == 0 {
		// Reports alone: they go without a number, and the one taken for
		// this packet is the next packet's.
		c.pn--
		*p = sentPacket{}
		sentPacketPool.Put(p)
		if pb != nil && c.cfg.SendBatch != nil {
			c.flushBufs = append(c.flushBufs, pb)
		}
		c.emit(now, 0, b[:own])
		if pb != nil && c.cfg.SendBatch == nil {
			pktBufPool.Put(pb)
		}
		return true, false
	}
	c.emit(now, pn, b)
	c.pingDue = false
	c.lastSendAt = now
	if c.inflight == 0 {
		c.firstSentAt, c.deliveredAt = now, now
	}
	// A packet with neither data nor a repair in it (a ping, a window update)
	// was not sent because there was something to send: what its delivery
	// measures is the sender's pause, not the path's rate. Nor does one sent
	// in ProbeRTT, where the sender holds itself to half the path's worth on
	// purpose.
	carries := rep != nil
	for _, f := range frames {
		if f.typ == fStream || f.typ == fDatagram {
			carries = true
			break
		}
	}
	limited := c.appLimitedUntil > 0 || !carries || c.cc.mode == bbrProbeRTT
	p.pn, p.at, p.size, p.frames = pn, now, len(b), frames
	p.delivered, p.deliveredAt, p.firstSentAt = c.delivered, c.deliveredAt, c.firstSentAt
	p.appLimited, p.phase, p.cycle, p.mark = limited, c.crPhaseNow(limited), c.cc.cycleID(limited), mark
	p.buf, p.refs = pb, 1
	if rep != nil {
		p.st, p.repair = rep, true
		p.refs++
		rep.reps = append(rep.reps, p)
		rep.poke = max(rep.poke-1, 0)
		rep.repFly++
		c.repairsSent++
	} else if isMember {
		p.refs++
		c.stripeAdd(of, p, b[own:], must)
	}
	if p.phase == crPhase {
		c.cr.sent += float64(p.size)
	}
	if p.deliveredAt.IsZero() {
		p.deliveredAt = now
	}
	c.unacked = append(c.unacked, p)
	c.listed += len(b)
	c.inflight += len(b)
	c.lastEliciting = now
	srtt := c.srtt
	if srtt == 0 {
		srtt = c.cfg.InitialRTT
	}
	rate := c.cc.pacingRate(srtt)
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
		gap := time.Duration(float64(len(b)) / rate * float64(time.Second))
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

// emit sends a built packet, now or with the turn's batch.
func (c *Conn) emit(now time.Time, pn uint64, b []byte) {
	c.sentBytes += uint64(len(b))
	c.sentPackets++
	if c.cfg.SendBatch != nil {
		c.outq = append(c.outq, b)
		if len(c.outq) >= maxBatch {
			c.flush(now)
		}
	} else if err := c.cfg.Send(b); err != nil {
		c.sendFailed(now, 1, err)
	}
}

// flush hands SendBatch what is waiting.
func (c *Conn) flush(now time.Time) {
	if len(c.outq) == 0 {
		return
	}
	c.flushes++
	if err := c.cfg.SendBatch(c.outq); err != nil {
		c.sendFailed(now, len(c.outq), err)
	}
	clear(c.outq)
	c.outq = c.outq[:0]
	for i, pb := range c.flushBufs {
		c.flushBufs[i] = nil
		pktBufPool.Put(pb)
	}
	c.flushBufs = c.flushBufs[:0]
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
		s.wakeLocked()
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
func (c *Conn) queueWindowUpdates(now time.Time) {
	c.backlog = 0
	rtt := c.srtt
	if rtt == 0 {
		rtt = c.cfg.InitialRTT
	}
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
		if limit := s.recvLimit(); !s.finRecv && !s.resetRecv && !s.resetSent && limit >= s.recvMax+s.window()/windowStep {
			s.recvMax = limit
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
	if c.connConsumed+c.cfg.ConnWindow >= c.connRecvMax+c.cfg.ConnWindow/windowStep {
		c.connRecvMax = c.connConsumed + c.cfg.ConnWindow
		c.ctrl = append(c.ctrl, ctrlFrame{typ: fMaxData, id: 0, max: c.connRecvMax})
	}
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
		frames = append(frames, sentFrame{typ: f.typ, id: f.id, max: f.max, off: f.off, code: f.code})
		c.ctrl = c.ctrl[1:]
	}
	b, frames = c.fillDatagrams(b, maxPacket, frames)
	c.mu.Lock()
	ss := make([]*Stream, 0, len(c.streams))
	for _, s := range c.streams {
		ss = append(ss, s)
	}
	c.mu.Unlock()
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
		end := s.finOff()
		limit := s.peerMax
		if cl := s.sendNext + (c.connPeerMax - c.connSent); c.connPeerMax > c.connSent && cl < limit {
			limit = cl
		} else if c.connPeerMax <= c.connSent {
			limit = s.sendNext
		}
		if end > limit {
			end = limit
		}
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
		frames = append(frames, sentFrame{typ: fStream, id: s.id, off: off, len: n, fin: fin})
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
