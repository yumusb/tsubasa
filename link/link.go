// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package link binds the layers -- sizing (how big each datagram may be), frame
// (the inner format with hidden padding), fec (loss recovery) and crypto (the
// AEAD session) -- into one object that turns an application datagram into wire
// datagrams and back. Everything above this layer (the relays in cmd/) deals
// only in application payloads and control events.
package link

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/cc"
	"github.com/AFK-in-RL/tsubasa/internal/fec"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// fecReserve is the extra wire budget a repair needs over the largest source
// it covers; reserving it from the source MTU keeps repairs from fragmenting.
func (l *Link) fecReserve() int { return l.heads().repair - l.heads().source + fec.SymOverhead }

// heads is how long the header of a DATA is, of a FECDATA and of a FECREPAIR.
type heads struct{ data, source, repair int }

func (l *Link) heads() heads {
	if l.along != nil {
		return heads{frame.DataShort, frame.SourceHdr, frame.RepairHdr}
	}
	if l.sess.Has(crypto.Cap312) {
		return heads{frame.DataShort, frame.FecDataShort, frame.FecRepairShort}
	}
	return heads{frame.DataHdr, frame.FecDataHdr, frame.FecRepairHdr}
}

// HARQ bounds.
const (
	harqKeepGens = 4096                  // generations a sender keeps, and a receiver keeps open, at most
	harqBurst    = 256                   // repairs HARQ may spend at once before new sources refill the budget
	harqSparePPM = 30000                 // egress loss (3%) from which an answer carries a spare repair
	harqCopyGap  = 20 * time.Millisecond // the second copy of a NACK follows the first by at least this
	harqMinWait  = 60 * time.Millisecond // shortest wait for an answer before asking again
	harqSettle   = 50 * time.Millisecond // HARQConfig.Settle, by default
	nackScanMax  = 256                   // generations considered per scan
	nackPerFrame = 32                    // entries per NACK frame, well under any MTU
)

// repairItem is a sealed-ready repair symbol awaiting a data carrier.
type repairItem struct {
	fec.RepairMeta
	coded []byte
}

// heldRepair is one that goes later than those before it.
type heldRepair struct {
	at time.Time
	repairItem
}

// EventType classifies what Decode recovered from a wire datagram.
type EventType int

const (
	EventNone      EventType = iota // keepalive, or a fragment that didn't complete a message
	EventData                       // a complete application datagram (Data)
	EventProbeReq                   // peer wants probes (Gen, Specs)
	EventProbe                      // a probe arrived (Gen, ProbeSize)
	EventShapeCfg                   // peer asks us to shape our outbound (Win, MaxWire)
	EventFecCfg                     // peer asks us to use this redundancy (Redundancy, LossPPM)
	EventHops                       // a relay said how the hops beyond it are doing (Hops): all of them, in place of what it said before
	EventNack                       // the peer is short of symbols for generations (Nacks): answer with AnswerNack
	EventKeepalive                  // the peer's keepalive: nothing to deliver, but it is there
	EventReply                      // datagrams to send back to the peer at once (Reply): the post-quantum exchange
	EventStream                     // a packet of the reliable stream layer (Data) for stream connection Token
	EventCarry                      // a client says the most paths that may carry traffic at once (Carry), and whether it is to be the one apart (Apart): a server says its ports (SayPorts)
	EventPorts                      // the peer's ports (Ports)
	EventAddrs                      // the inner networks the peer holds, of one family (Addrs, Six): all of them
	EventPlace                      // the peer's session takes the place of another (InPlaceOf, to be shown to that one: MovedTo)
	EventMap                        // what the peer tells of the network both are nodes of (Data)
	EventHave                       // the digest of all the peer holds of it is another (Had)
	EventVia                        // a datagram (Data) by way of the peer, or to go on from here (Node, How)
	EventFrom                       // where the peer sees this end come from is another (SeenFrom)
	EventAnswer                     // the peer asked what has arrived, or declared something: send TellOn(Path) now, after the events before this one are dealt with
)

// HopStatus is one chain segment's measured quality. Hop counts segments upstream
// of the emitter: 0 is the emitter's own upstream link, 1 the segment beyond that,
// and so on. A middle node forwards a received status with Hop incremented; the
// originating client adds its own base offset to place each segment in the chain.
type HopStatus struct {
	Hop    int
	MinRTT time.Duration
	Loss   float64       // 0..1, the segment's return-path loss (toward the client)
	BtlBw  float64       // bytes/sec
	Win    sizing.Window // the wire window this segment shapes to
}

// Event is one decoded result. A single wire datagram may yield several (a
// repair can reconstruct multiple lost datagrams at once).
type Event struct {
	Type EventType
	Data []byte
	// EventData only: Seq is the sender's per-link application datagram order.
	Seq        uint32
	Gen        uint32
	ProbeSize  int
	Specs      []frame.ProbeSpec
	Win        sizing.Window
	MaxWire    int
	Redundancy int
	LossPPM    int
	Hops       []HopStatus       // EventHops
	Nacks      []frame.NackEntry // EventNack
	Reply      [][]byte          // EventReply: sealed, ready for the wire
	Token      uint32            // EventStream: the client's stream connection
	// EventPlace: a datagram of the session this one takes the place of, to
	// be shown to it (MovedTo).
	InPlaceOf []byte
	Ports     []uint16       // EventPorts
	Carry     int            // EventCarry
	Alone     bool           // EventCarry
	Few       bool           // EventCarry
	Addrs     []netip.Prefix // EventAddrs
	Six       bool           // EventAddrs: the sixteen-byte family's, not the four-byte one's
	Path      uint8          // EventAnswer: the path to answer on
	Node      [8]byte        // EventVia
	How       uint8          // EventVia: frame.Via*
}

// pathState is what a link knows about one path: what it measured of its own
// sending there from the peer's reports, and what it has received there to
// report in turn.
type pathState struct {
	est   *cc.Estimator // this end's sending on the path: its account, from the peer's reports, and its rate
	fates fates         // and what becomes of the packets, where repairs go by that (along)
	reach reach         // and how long they may be

	// Received on the path.
	high     uint64    // highest counter
	highAt   time.Time // and when it arrived
	pkts     uint64
	bytes    uint64
	in       cc.Tally  // how much of what the peer sent on it arrived: what the peer measures from this end's reports
	dataAt   time.Time // when something of the application's last arrived on it: the peer sends its traffic here
	toldAt   time.Time // when the peer was last told what has arrived on it
	toldPkts uint64    // and how many had by then, and bytes
	toldB    uint64
	came     [2]uint64 // which of the last 128 numbers have come, high the lowest bit
	coded    bool      // a frame of along's has since it was last told, or a PROBE

	// Numbers passed over: when that last was, and how late one that came
	// after all has been. And while it is watched for them (Watch), how many
	// have not come, and since when.
	gapAt  time.Time
	late   lateness
	gone   uint64
	goneAt time.Time
}

// Link is one keyed, size-shaping, optionally FEC-protected channel. Encode and
// Decode may each be called concurrently and may run concurrently with one
// another; Flush may run concurrently with Encode; SetWindow/SetRedundancy from
// any goroutine.
type Link struct {
	sess *crypto.Session
	re   *frame.Reassembler

	decodeMu sync.Mutex // decoder and reassembler are stateful single-consumer components

	pmu          sync.RWMutex
	p            sizing.Params
	baseMaxWire  int      // what the next two, and what arrives, leave (sizeLocked)
	given        int      // MaxWire as the configuration has it, or the peer
	known        int      // and how long a datagram may be by what the system knows of the way; 0: any
	sizedFor     *[]uint8 // the paths that baseMaxWire is by
	fecOn        bool
	obfsOverhead int // extra wire bytes the outer obfuscation adds (0 if off)

	short       bool   // a STREAM frame may be in its short form (streamHdr): not where the tokens are channels
	said, heard tokens // that this end's have named, and the peer's

	mu         sync.Mutex
	nextMsgID  uint16
	enc        *fec.Encoder
	dec        *fec.Decoder
	maxGen     int
	redundancy int
	wanted     bool   // the peer has said how many (SetRedundancy)
	along      *along // set before use: repairs go among the packets, and there is no enc, dec or redundancy

	symbolsIn atomic.Uint64 // the peer's sources and repairs that have arrived (SymbolsArrived)
	hsRTT     atomic.Int64  // the handshake's round trip, at the end that made it (SetHandshakeRTT)
	rest      atomic.Bool   // the peer has asked this end to rest: to repair only where it costs little (frame.FecCfgRest)
	wide      atomic.Bool   // the peer lets this end widen its generations (frame.FecCfgWide, or the rest)
	egressPPM atomic.Int64  // the loss the peer last reported on our egress
	viaRoom   int           // how much longer than the link's own a datagram of another session makes one (BetweenNodes)
	had       struct {      // the digest of the peer's map, and its half of a name (Had), and where the peer sees this end (SeenFrom)
		sync.Mutex
		v    [8]byte
		half uint32
		said bool
		from netip.AddrPort
	}

	// HARQ, off unless EnableHARQ. harqOn and harq are set before use; answered and
	// harqTokens are guarded by mu, nacks by decodeMu.
	harqOn     bool
	harq       HARQConfig
	peerHARQ   atomic.Bool    // the peer has said it answers NACKs
	answered   map[uint32]int // per generation: tries of the peer's requests answered
	harqTokens float64        // repairs HARQ may still spend

	// What this end sends in a flush interval, for what to do while the peer
	// has it rest (Encode): the count of the one under way, begun at tallyAt,
	// and the average.
	sinceFlush int
	perFlush   float64
	tallyAt    time.Time
	// When the open generation had its first source, and when the last one of all
	// went; and the longest between two since a pause, lately. Under mu.
	genFrom, genLast time.Time
	alone            time.Time    // when what went with repairs of its own would have gone, at aloneRate
	held             []heldRepair // of those, what goes a flush interval behind them
	genGap           time.Duration
	flushEvery       time.Duration
	nacks            map[uint32]nackState // per generation: what this end has asked for
	genLate          lateness             // how late a symbol has come after two later generations had begun; under decodeMu
	nNacks           atomic.Uint64        // NACK entries sent
	nAnswered        atomic.Uint64        // fresh repairs sent in answer to the peer's NACKs

	// One state per path of the session. A link that was given one wire uses
	// path 0 alone.
	paths [crypto.MaxPaths]*pathState
	ps    pathSet    // which paths this end sends on
	ctl   control    // what the ends tell each other beside the traffic (fields.go)
	epoch time.Time  // zero of the clock this end reports arrivals on
	rmu   sync.Mutex // guards every path's receive side (for the ACKs we send)
	// retold is the paths the layer above last had reports go on with its
	// own (ReportNow): they go there again when it says its last again.
	// Under rmu.
	retold uint32

	nDelivered atomic.Uint64 // application datagrams handed up (received + reconstructed)
	nRecovered atomic.Uint64 // of those, rebuilt from FEC repairs (loss masked)
	nSent      atomic.Uint64 // datagrams the peer has sent, by the highest number of one that came
	nRebuilt   atomic.Uint64 // the peer's packets rebuilt from repairs, whatever they held (Rebuilt)
	timed      atomic.Bool   // what this end sends is reported on: its sends are recorded (sealOn)
	onReport   atomic.Pointer[[]*func()]
	useGot     atomic.Uint64 // with several paths: packets that arrived on the paths the peer's traffic comes by
	useOf      atomic.Uint64 // and how many numbers the peer used on them meanwhile (Arrived)
	watch      atomic.Int64  // from when on, since epoch, somebody waits to hear of a missing packet (Watch)
	responder  bool          // Answered
	unheard    atomic.Bool   // and nothing of the peer's has come yet
	words      atomic.Int32  // PadWords
	greet      atomic.Uint32 // the paths nothing has gone on by itself yet (greeting), a bit each
	vanished   atomic.Int32  // Vanished
	reachNews  atomic.Int32  // Reached
	probed     atomic.Bool   // a PROBE has come: the next report says which packets have
	asking     atomic.Bool   // some path is asked how long a datagram may be, or has said (reach)
	wantThen   atomic.Int64  // WantReportsOfData
	offers     atomic.Bool   // the account is told of the datagrams before they go (Offer)

	nGensSealed    atomic.Uint64 // egress generations closed with repairs
	nSourcesSealed atomic.Uint64 // the sources in them
	nRepairsMade   atomic.Uint64 // the repairs generated for them

	sendSeq atomic.Uint32 // monotonic per-link DATA send-order number, for receive-side resequencing

	pq *pqState // the post-quantum exchange; nil on a session whose ends did not both announce it

	alarm alarm // when the session has something to do next (round.go)
}

// New builds a Link over an established session.
func New(sess *crypto.Session, win sizing.Window, maxWire int, policy sizing.Policy) (*Link, error) {
	if sess == nil {
		return nil, fmt.Errorf("link: session is required")
	}
	p := sizing.Params{
		Overhead: sess.Overhead(),
		DataHdr:  frame.DataHdr,
		FragHdr:  frame.FragHdr,
		MaxWire:  maxWire,
		Win:      win,
		Policy:   policy,
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	l := &Link{sess: sess, p: p, baseMaxWire: maxWire, given: maxWire, re: frame.NewReassembler(0), epoch: time.Now(),
		short: sess.Has(crypto.Cap312) && !sess.Has(crypto.CapCarry)}
	for i := range l.paths {
		// One clock zero for every path: their one-way delays are compared (choose).
		l.paths[i] = &pathState{est: cc.NewAt(l.epoch)}
		l.paths[i].est.Sizes(maxWire)
	}
	l.Watch(time.Time{})
	l.alarm.init(l.epoch)
	l.ps.init()
	l.ps.alarm = &l.alarm
	// The exchange that gives a session its second keys runs on a session that
	// announced it and does not have them yet. A session of the hybrid handshake
	// was born with them: there is nothing to exchange, and nothing to wait for.
	if sess.Has(crypto.CapPQ) && !sess.Upgraded() {
		l.pq = &pqState{}
	}
	return l, nil
}

// EnableFEC turns on forward error correction. It must be called before Encode/
// Decode/Flush are used (i.e. during setup, before the relay goroutines start).
// maxGen is the sources per generation; redundancy the initial repairs per
// generation (later retuned via SetRedundancy from loss feedback).
func (l *Link) EnableFEC(maxGen, redundancy int) {
	if maxGen < 1 {
		maxGen = 8
	} else if maxGen > fec.MaxGenK {
		maxGen = fec.MaxGenK
	}
	if l.sess.Has(crypto.Cap312) {
		maxGen = min(maxGen, 1<<8) // a source's place in it is a byte of the short header
	}
	if redundancy < 0 {
		redundancy = 0
	} else if redundancy > maxGen {
		redundancy = maxGen
	}
	if l.sess.Has(crypto.CapAlong) {
		l.along = &along{}
		l.harq.Share, l.harqTokens = 0.5, harqBurst
	}
	l.pmu.Lock()
	l.fecOn = true
	l.p.Overhead = l.around() + l.heads().source
	l.p.MaxWire = l.baseMaxWire - l.fecReserve()
	l.pmu.Unlock()
	if l.along != nil {
		return
	}

	l.mu.Lock()
	l.enc = fec.NewEncoder()
	l.dec = fec.NewDecoder(0)
	l.maxGen = maxGen
	l.redundancy = redundancy
	l.flushEvery = 25 * time.Millisecond
	l.harq.Settle = harqSettle
	l.mu.Unlock()
}

// FlushEvery sets how long a generation is given to fill, from its first source.
func (l *Link) FlushEvery(d time.Duration) {
	l.mu.Lock()
	l.flushEvery = d
	l.mu.Unlock()
}

// HARQConfig tunes retransmitted repairs. Zero fields take the defaults.
type HARQConfig struct {
	// Deadline is how long a receiver keeps asking for a generation it cannot
	// decode (default 400ms).
	Deadline time.Duration
	// Settle is how long a generation must have been quiet before it is asked
	// for, while no later generation has shown up (default 50ms, two flushes).
	Settle time.Duration
	// Tries is how many times a generation is asked for (default 3).
	Tries int
	// KeepBytes bounds the source bytes a sender keeps to answer (default 8 MiB).
	KeepBytes int
	// Share bounds retransmitted repairs to this fraction of the sources sent
	// (default 0.5), so a storm of requests cannot multiply the egress.
	Share float64
}

// lateness is how late what came out of order has been: the most of the last few
// hundred arrivals. For so long and an eighth more (RFC 9002, 6.1.2) what is
// missing may only have been overtaken; on a path that keeps the order, for no
// time at all.
type lateness struct {
	most, was time.Duration // in this span of arrivals, and in the one before
	n         int
}

const lateSpan = 512

func (l *lateness) arrived() {
	if l.n++; l.n >= lateSpan {
		l.was, l.most, l.n = l.most, 0, 0
	}
}

func (l *lateness) by(d time.Duration) { l.most = max(l.most, d) }

func (l *lateness) wait() time.Duration { return max(l.most, l.was) * 9 / 8 }

// nackState is what a receiver has asked for one generation.
type nackState struct {
	try  int       // the try being sent; a later try asks again
	sent int       // copies of this try sent: each try goes out twice
	last time.Time // when the latest copy went out
}

// EnableHARQ lets this link ask the peer for fresh repairs for generations it
// cannot decode, and answer the peer's own requests. Call it after EnableFEC and
// before use. A peer without HARQ never asks, and is never asked: this end
// sends NACKs only once the peer has said it answers them (frame.FecCfgHARQ).
func (l *Link) EnableHARQ(cfg HARQConfig) {
	if cfg.Deadline <= 0 {
		cfg.Deadline = 400 * time.Millisecond
	}
	if cfg.Settle <= 0 {
		cfg.Settle = harqSettle
	}
	if cfg.Tries <= 0 {
		cfg.Tries = 3
	}
	if cfg.KeepBytes <= 0 {
		cfg.KeepBytes = 8 << 20
	}
	if cfg.Share <= 0 {
		cfg.Share = 0.5
	}
	l.mu.Lock()
	if l.enc == nil {
		l.mu.Unlock()
		return // FEC is off: there is nothing to retransmit
	}
	l.harqOn, l.harq = true, cfg
	// Keep a sealed generation only while an answer can still help: the receiver gives
	// up on a generation Deadline after its first symbol and drops repairs for it from
	// then on, so twice the deadline covers the request's flight and a flush's delay.
	l.enc.SetRetention(harqKeepGens, cfg.KeepBytes, 2*cfg.Deadline)
	l.answered = make(map[uint32]int)
	l.harqTokens = harqBurst
	dec := l.dec
	l.mu.Unlock()

	l.decodeMu.Lock()
	dec.SetRetention(harqKeepGens, cfg.Deadline)
	l.nacks = make(map[uint32]nackState)
	l.decodeMu.Unlock()
}

// EnableObfs reserves overhead bytes for the outer obfuscation layer, in place of what
// it had, so that the sized wire datagram still dodges the window with what goes ahead
// of it.
func (l *Link) EnableObfs(overhead int) {
	l.pmu.Lock()
	l.p.Overhead += overhead - l.obfsOverhead
	l.obfsOverhead = overhead
	l.pmu.Unlock()
}

// ID returns the underlying session id (used by the server to demultiplex).
func (l *Link) ID() uint32 { return l.sess.ID() }

// Params returns a snapshot of the current sizing parameters.
func (l *Link) Params() sizing.Params {
	l.pmu.RLock()
	defer l.pmu.RUnlock()
	return l.p
}

// SetWindow atomically updates the forbidden window (and MaxWire, if > 0),
// preserving the FEC overhead/MTU adjustments. Nothing longer than arrives goes
// all the same (reach).
func (l *Link) SetWindow(win sizing.Window, maxWire int) error {
	l.pmu.Lock()
	defer l.pmu.Unlock()
	was := l.given
	if maxWire > 0 {
		l.given = maxWire
	}
	if err := l.setLocked(win, l.mostLocked()); err != nil {
		l.given = was
		return err
	}
	return nil
}

// SetRedundancy sets the repairs emitted per generation.
func (l *Link) SetRedundancy(n int) {
	l.mu.Lock()
	if n < 0 {
		n = 0
	} else if n > l.maxGen {
		n = l.maxGen
	}
	l.redundancy, l.wanted = n, true
	l.mu.Unlock()
}

// SetEgressLoss feeds back the loss the peer measures on our egress (ppm).
func (l *Link) SetEgressLoss(ppm int) {
	l.egressPPM.Store(int64(ppm))
}

// InheritFEC takes from old what old's peer last asked of it: the repairs to a
// generation, whether to rest, and the loss of its egress. It is for a session
// made in old's place, to the same peer over the same path, which would
// otherwise send with the least until its peer had counted enough of it to
// ask again: up to an adapt interval of a lossy path with one repair to a
// generation.
func (l *Link) InheritFEC(old *Link) {
	if l.along != nil {
		for i, p := range l.paths {
			p.fates.inherit(&old.paths[i].fates)
		}
		return
	}
	old.mu.Lock()
	r := old.redundancy
	old.mu.Unlock()
	l.SetRedundancy(r)
	l.SetEgressLoss(int(old.egressPPM.Load()))
	l.rest.Store(old.rest.Load())
	l.wide.Store(old.wide.Load())
}

// InheritRate has the path the link's streams keep to start from what old's
// account measured of its path, carefully (cc.Estimator.Resume): a session
// made in old's place, to the same peer, found the rate again from the
// initial window, under streams that went on across it. A round trip unlike
// the remembered one says the path is another, and a jump that loses or
// grows a queue retreats.
func (l *Link) InheritRate(old *Link) {
	var best cc.Resume
	for _, p := range old.paths {
		if r, ok := p.est.Retained(); ok && r.Bandwidth > best.Bandwidth {
			best = r
		}
	}
	if best.Bandwidth > 0 {
		l.Steady().Resume(best)
	}
}

// seal encrypts a frame and records the send for delivery-rate/RTT estimation.
func (l *Link) seal(pl []byte) []byte {
	return l.sealOn(l.ps.pick(), pl)
}

// sealOn is seal on a path of the caller's choosing.
func (l *Link) sealOn(path uint8, pl []byte) []byte { return l.sealWith(path, pl, 0, true) }

// sealWith is sealOn with flags on the datagram's first byte. traffic: the
// datagram is something of this end's own going -- not an answer -- so what
// waits for a datagram to ride goes behind it, and it counts as sent and
// awaiting a report.
func (l *Link) sealWith(path uint8, pl []byte, flags byte, traffic bool) []byte {
	carries := false
	switch frame.TypeOf(pl) {
	case frame.TypeData, frame.TypeFrag, frame.TypeFecData, frame.TypeFecRepair, frame.TypeSource, frame.TypeRepair, frame.TypeStream:
		carries = true
	}
	out, _ := l.sealAs(nil, path, pl, flags, traffic, !carries, time.Time{})
	return out
}

// sealAs is sealWith for a datagram the caller knows the kind of. filler: it
// goes without there having been anything to send, so the path's rate is
// not measured by it (cc.Estimator.OnSend). It is sealed onto dst: pl may lie
// where it goes (crypto.Session.AppendSealed), and is spent then. now is when
// it goes, or zero: the clock is then read, where that is asked for. ctr is its number.
func (l *Link) sealAs(dst []byte, path uint8, pl []byte, flags byte, traffic, filler bool, now time.Time) (out []byte, ctr uint64) {
	timed := l.timed.Load()
	if timed && now.IsZero() {
		now = time.Now()
	}
	if traffic {
		if c := &l.ctl; (c.owed.Load() != 0 || c.due.Load() != 0) && !l.PQPending() {
			at := now
			if at.IsZero() {
				at = time.Now()
			}
			if room := l.roomBehind(len(pl)); room > 0 {
				if fields := l.gather(path, at, room, false); len(fields) > 0 {
					pl = frame.Join(pl, fields)
				}
			}
		}
	}
	kind := cc.Offered
	switch {
	case filler:
		kind = cc.Filler
	case frame.TypeOf(pl) != frame.TypeStream && !l.offers.Load():
		kind = cc.Unsaid
	}
	first, asks := pl[0], !filler && frame.TypeOf(pl) == frame.TypeStream
	pl[0] |= flags
	out, ctr = l.sess.AppendSealed(dst, path, pl)
	if dst == nil {
		pl[0] = first
	}
	wire := out[len(dst):]
	if !timed {
		// No report is asked of what this end sends: a record of when each
		// packet went would be kept for nobody, at a clock read a packet.
		// What it asks is followed up all the same.
		if flags&frame.FlagWant != 0 {
			l.asked(path, time.Now())
		}
		return out, ctr
	}
	l.paths[path].est.OnSend(ctr, len(wire), now, kind, asks)
	if l.along != nil && l.along.wants.Load() {
		l.paths[path].fates.went(crypto.ParseCounter(ctr).Number, now)
	}
	if traffic {
		l.ps.noteSend(path, len(wire), now)
	}
	if flags&frame.FlagWant != 0 {
		l.asked(path, now)
	}
	return out, ctr
}

// MinRTT and BtlBw expose the path estimates (for the scorecard / CC pacer).
// Over the paths that carry the traffic: the shortest round trip of any, and
// the sum of their rates.
func (l *Link) MinRTT() time.Duration {
	var m time.Duration
	for _, p := range l.activeStates() {
		if r := p.est.MinRTT(); r > 0 && (m == 0 || r < m) {
			m = r
		}
	}
	return m
}

func (l *Link) BtlBw() float64 {
	var sum float64
	for _, p := range l.activeStates() {
		sum += p.est.BtlBw()
	}
	return sum
}

// slowestRTT is the longest of the active paths' shortest round trips: how long
// to wait before deciding that something sent has not arrived.
func (l *Link) slowestRTT() time.Duration {
	var m time.Duration
	for _, p := range l.activeStates() {
		if r := p.est.MinRTT(); r > m {
			m = r
		}
	}
	return m
}

// Secured reports whether the session is under the keys of the post-quantum
// exchange: after that exchange, or from the start on a session of the hybrid
// handshake.
func (l *Link) Secured() bool { return l.sess.Upgraded() }

// Encode turns one application datagram into the wire datagrams to transmit.
func (l *Link) Encode(app []byte) ([][]byte, error) {
	if len(app) > 0xFFFF {
		return nil, fmt.Errorf("link: datagram %d B exceeds 65535", len(app))
	}
	if l.PQPending() {
		return nil, ErrNotReady // nothing of the application's goes out under the first keys
	}
	if d := l.wantThen.Load(); d != 0 && l.wantThen.CompareAndSwap(d, 0) {
		l.WantReports(time.Duration(d))
	}
	l.pmu.RLock()
	p := l.p
	fecOn := l.fecOn
	l.pmu.RUnlock()
	var now time.Time
	if l.ps.watched() || fecOn {
		now = time.Now()
	}
	if l.ps.watched() {
		l.crosses(now)
	}

	chunks, short, err := planned(p, l.heads().data, len(app))
	if err != nil {
		return nil, err
	}
	room := 0
	if l.along != nil {
		room = frame.SourceHdr
	}
	inners, err := l.buildInners(app, chunks, short, room)
	if err != nil {
		return nil, err
	}
	if l.along != nil {
		return l.encodeAlong(inners, now), nil
	}
	limit := 0 // the generation's size, when it is not the usual one
	if fecOn {
		l.mu.Lock()
		l.tallyLocked(len(inners), now)
		if l.wide.Load() {
			// The path has lost nothing for long, and the peer has said so.
			// An end that sends busyAt packets and more in a flush interval
			// makes its generations as large as the interval fills, up to
			// wideGen, with the repairs asked for: one packet in a hundred
			// of a full stream, not one in sixteen; and the packet that is
			// lost after all is rebuilt within the interval, before the far
			// end's resequencing gives it up, so that a TCP inside never
			// learns of it. An end that sends less keeps to its generations;
			// or, asked to rest, sends its datagrams as it would with no
			// error correction at all, a repair being a large part of the
			// little it sends. (Sent as the sources of generations that get
			// no repair, they could not be told complete at the far end,
			// which then asked for a repair of every one of them: more on the
			// wire than the repair it had been spared.)
			if l.perFlush >= busyAt {
				limit = max(wideGen, l.maxGen)
			} else if l.rest.Load() {
				fecOn = l.enc.Pending() > 0
			}
		}
		l.mu.Unlock()
	}
	if !fecOn {
		out := make([][]byte, len(inners))
		for i, f := range inners {
			out[i] = l.seal(f)
		}
		return out, nil
	}

	out := make([][]byte, 0, len(inners)+1)
	l.mu.Lock()
	if limit == 0 {
		limit = l.maxGen
	}
	if gap := now.Sub(l.genLast); gap < l.flushEvery {
		l.genGap = max(gap, l.genGap-l.genGap/16)
	} else {
		l.genGap = 0 // a pause: nothing is known yet of what comes after it
	}
	l.genLast = now
	alone := limit <= l.maxGen && l.aloneLocked(len(app), now)
	for _, f := range inners {
		if l.enc.Pending() == 0 {
			l.genFrom = now
		}
		gen, idx := l.enc.AddSource(f)
		if l.heads().source == frame.FecDataShort {
			out = append(out, l.seal(frame.BuildFecDataShort(gen, uint8(idx), f)))
		} else {
			out = append(out, l.seal(frame.BuildFecData(gen, uint16(idx), f)))
		}
		// Seal the moment the generation is full, mid-message if need be. A split
		// datagram contributes one source per fragment, so deferring this to the
		// end of the message overfills the generation past maxGen and emits source
		// indices (and a repair K) larger than the generation size the peer's
		// decoder expects. Fragments may straddle generations; the reassembler
		// tolerates that, and each fragment stays protected either way.
		if l.enc.Pending() >= limit {
			out = append(out, l.dispatchRepairsLocked(l.closeGenLocked(0), p.Win)...)
		}
	}
	switch {
	case l.enc.Pending() == 0:
	case alone:
		// Its repairs go with it, and one more a flush interval behind: a line that
		// loses everything for a moment loses all that goes in it.
		items := l.closeGenLocked(1)
		if last := len(items) - 1; last >= 0 {
			l.held = append(l.held, heldRepair{now.Add(l.flushEvery), items[last]})
			l.By(l.held[0].at)
			items = items[:last]
		}
		out = append(out, l.dispatchRepairsLocked(items, p.Win)...)
	case !now.Add(l.genGap).Before(l.genFrom.Add(l.flushEvery)):
		// The next is not to be expected before the generation has to close:
		// it closes behind this one.
		out = append(out, l.dispatchRepairsLocked(l.closeGenLocked(0), p.Win)...)
	default:
		l.By(l.genDue())
	}
	l.mu.Unlock()
	return out, nil
}

// Whole says whether an application's datagram of n bytes goes in one of the link's, uncut.
func (l *Link) Whole(n int) bool {
	l.pmu.RLock()
	p := l.p
	l.pmu.RUnlock()
	chunks, _, err := planned(p, l.heads().data, n)
	return err == nil && len(chunks) == 1 && !chunks[0].Frag
}

// aloneRate is how many bytes a second go with repairs of their own, sent with them, and
// aloneRoom how far ahead of that they may be: all that a call or a game sends, and next to
// nothing of what a download does.
//
// Two packets of a call to a generation spare a third of the repairs. But the first of them, if
// it is lost, is there when the second has gone: with 30 % lost each way one in ten came back
// 20 ms late, and one in a hundred 33. With repairs of their own 99 in a hundred are on time.
const (
	aloneRate = 64 << 10
	aloneRoom = 100 * time.Millisecond
)

// aloneLocked says whether a datagram of n bytes, that goes now, is to have repairs of its own.
// Caller must hold l.mu.
func (l *Link) aloneLocked(n int, now time.Time) bool {
	at := l.alone
	if at.Before(now) {
		at = now
	}
	at = at.Add(time.Duration(n) * time.Second / aloneRate)
	if at.After(now.Add(aloneRoom)) {
		return false
	}
	l.alone = at
	return true
}

// genDue is when the open generation closes if nothing more goes: when the next
// source is more than a little late, or a flush interval from the first. Caller
// must hold l.mu.
func (l *Link) genDue() time.Time {
	at := l.genFrom.Add(l.flushEvery)
	if quiet := l.genLast.Add(max(l.flushEvery/2, l.genGap*5/4)); quiet.Before(at) {
		return quiet
	}
	return at
}

// wideGen is the most sources a generation takes while the peer lets this end
// widen: the path is clean, the one repair is for the odd packet, and the
// generation is as large as a flush interval fills. More would save little
// (a repair in 128 is under one in a hundred) and leave two losses in one
// generation likelier.
const wideGen = 128

// busyAt is how many packets in a flush interval make an end widen its
// generations, and a resting end keep its repairs: from there on one repair
// to the interval is a sixteenth of what is sent or less, what a full
// generation of the usual size has always cost.
const busyAt = 16

// Has says whether both ends of the session announced a capability.
func (l *Link) Has(c crypto.Caps) bool { return l.sess.Has(c) }

// PeerAnnounced reports whether the peer announced any capability in c.
func (l *Link) PeerAnnounced(c crypto.Caps) bool { return l.sess.PeerAnnounced(c) }

// Rebuilt counts the peer's packets that never arrived and were rebuilt from
// repairs. It only grows.
func (l *Link) Rebuilt() uint64 { return l.nRebuilt.Load() }

// Arrived is the session's count of the peer's packets: how many arrived, of
// how many the peer had sent by the highest of them (crypto.Session.Arrived).
//
// With several paths it is the count on the paths the peer's traffic comes
// by, from when there were several. The others carry keepalives, and are the
// others because they lose more: a keepalive lost on a path that carries
// nothing is not a loss of the session's traffic, and counted as one it kept
// a session on a clean path from ever being told so. The count begins again
// from nothing at that moment, which those who read it take for a new
// session's.
func (l *Link) Arrived() (got, of uint64) {
	if l.ps.watched() {
		return l.useGot.Load(), l.useOf.Load()
	}
	return l.sess.Arrived()
}

// Watch has the alarm go off when a packet of the peer's is Missing, from at on; at the zero
// time, not at all.
func (l *Link) Watch(at time.Time) {
	from := int64(math.MaxInt64)
	if !at.IsZero() {
		from = int64(at.Sub(l.epoch))
	}
	l.watch.Store(from)
}

// Missing reports, once, that a packet is missing which, had it only been
// overtaken, would have come.
func (l *Link) Missing(now time.Time) (yes bool) {
	l.rmu.Lock()
	defer l.rmu.Unlock()
	for _, p := range l.paths {
		if p.gone == 0 {
			continue
		}
		if at := p.goneAt.Add(p.late.wait()); now.Before(at) {
			l.By(at)
			continue
		}
		p.gone, yes = 0, true
	}
	return yes
}

// SetHandshakeRTT notes the round trip the handshake that made the session
// took; HandshakeRTT gives it back. It is the one round trip a session knows
// of when it measures none (MinRTT needs the acknowledgements of -cc or the
// measurements), and every path goes by it until it has one of its own: the
// paths to one place are more alike than any is to 300 ms.
func (l *Link) SetHandshakeRTT(d time.Duration) {
	l.hsRTT.Store(int64(d))
	for _, p := range l.paths {
		p.est.Seed(d)
	}
}

// trip has the end that answered the handshake know a round trip too, from the first
// that comes for the answer, by whichever path: it is this end that sends the pages.
// (Without one its first flight went as over 300 ms, a packet every 3.2 ms: over 65 ms the
// first page of a session took a round trip more than it had to.)
func (l *Link) trip(now time.Time) {
	if l.responder {
		l.SetHandshakeRTT(now.Sub(l.epoch))
	}
}

// HandshakeRTT is the round trip of the session's handshake; 0 at the end that answered
// until something has come of it.
func (l *Link) HandshakeRTT() time.Duration { return time.Duration(l.hsRTT.Load()) }

// around is what goes round a frame on the wire: the header it is sealed under, the
// tag, and what the obfuscation adds. The caller holds pmu.
func (l *Link) around() int { return l.sess.Overhead() + l.obfsOverhead }

// wholeParams is the sizing for a frame with hdr bytes of a header that is never coded
// for FEC: the whole datagram the path takes is its own.
func (l *Link) wholeParams(hdr int) sizing.Params {
	l.pmu.RLock()
	defer l.pmu.RUnlock()
	p := l.p
	p.MaxWire, p.Overhead, p.DataHdr = l.baseMaxWire, l.around(), hdr
	return p
}

// streamHdr is how long the header of a STREAM frame of token's is. The short one names
// the token by its last byte: to a peer that has said it, and so knows the rest.
func (l *Link) streamHdr(token uint32) int {
	if l.short && l.heard.has(token) {
		return frame.StreamShort
	}
	return frame.StreamHdr
}

// tokens is the last few there were of the tokens of stream connections. A client has one
// at a time, and of those it has one after another the last bytes count up.
type tokens struct{ of atomic.Pointer[[8]uint32] } // the latest first

func (t *tokens) has(token uint32) bool {
	of := t.of.Load()
	return of != nil && slices.Contains(of[:], token)
}

func (t *tokens) add(token uint32) {
	for !t.has(token) {
		was, now := t.of.Load(), &[8]uint32{token}
		if was != nil {
			copy(now[1:], was[:])
		}
		t.of.CompareAndSwap(was, now)
	}
}

// ending is the latest of them whose last byte is last.
func (t *tokens) ending(last byte) (token uint32, ok bool) {
	if of := t.of.Load(); of != nil {
		for _, token := range of {
			if byte(token) == last && token != 0 {
				return token, true
			}
		}
	}
	return 0, false
}

// errToken is a short STREAM frame that names no token this end has said.
var errToken = errors.New("link: a stream frame of no connection this end knows")

// StreamOverhead is what the datagram of a stream-layer packet adds to it: sealed, which is
// what the account of its path counts, and as it goes on the wire.
func (l *Link) StreamOverhead() (sealed, wire int) {
	hdr := frame.StreamHdr
	if l.short {
		hdr = frame.StreamShort
	}
	l.pmu.RLock()
	defer l.pmu.RUnlock()
	return l.sess.Overhead() + hdr, l.around() + hdr
}

// StreamWireLimit excludes the extra reservation made for non-stream FEC.
func (l *Link) StreamWireLimit() int {
	l.pmu.RLock()
	defer l.pmu.RUnlock()
	return l.baseMaxWire
}

// MaxStreamPayload is the largest stream-layer packet of the connection token names that
// one datagram carries.
func (l *Link) MaxStreamPayload(token uint32) int { return l.MaxStreamPayloadAt(token, 0) }

// MaxStreamPayloadAt also respects a locally measured UDP payload ceiling.
// Keep the peer's own limit intact so a later route change can raise ours.
func (l *Link) MaxStreamPayloadAt(token uint32, ceiling int) int {
	return l.payloadAt(l.streamHdr(token), ceiling)
}

func (l *Link) mostIn(hdr int) int {
	return l.payloadAt(hdr, 0)
}

func (l *Link) payloadAt(hdr, ceiling int) int {
	p := l.wholeParams(hdr)
	top := p.MaxWire
	if ceiling > 0 && ceiling < top && (ceiling > p.Win.Hi || p.Win.Lo > p.Overhead+hdr+256) {
		top = ceiling
	}
	if p.Win.Hi >= p.Win.Lo && p.Win.Hi > 0 && p.Win.Hi >= top {
		top = p.Win.Lo - 1
	}
	return top - p.Overhead - hdr
}

// Owed is the room that the reports owed take behind a packet that leaves it to them. Behind
// one that does not they go by themselves.
func (l *Link) Owed() int {
	if owed := l.ctl.owed.Load(); owed != 0 {
		n := 2 + frame.AckLen
		if l.along != nil || l.probed.Load() {
			n += frame.CameLen
		}
		return n*bits.OnesCount32(owed) + 2
	}
	return 0
}

// EncodeStream seals one stream-layer packet as a single datagram, its size
// clear of the forbidden window. It bypasses FEC and the resequencing of
// application datagrams: the stream layer repairs and orders its own.
// filler: the packet has nothing in it that was waiting to be sent.
func (l *Link) EncodeStream(token uint32, pkt []byte, filler bool) ([]byte, error) {
	path := l.ps.pickSteady()
	if l.ps.doubt.Load()>>path&1 != 0 {
		path = l.ps.pick()
	}
	return l.AppendStream(nil, path, token, pkt, filler, time.Now())
}

// AppendStream is EncodeStream onto dst, of a packet that goes on path at now:
// where dst has the room, the packet is built and sealed there, copied once.
func (l *Link) AppendStream(dst []byte, path uint8, token uint32, pkt []byte, filler bool, now time.Time) ([]byte, error) {
	if l.PQPending() {
		return nil, ErrNotReady
	}
	chunks, short, err := planned(l.wholeParams(frame.StreamHdr), l.streamHdr(token), len(pkt))
	if err != nil {
		return nil, err
	}
	if len(chunks) != 1 || chunks[0].Frag {
		return nil, fmt.Errorf("link: stream packet of %d B does not fit one datagram", len(pkt))
	}
	l.said.add(token)
	at := len(dst) + l.sess.HeaderSize()
	dst = slices.Grow(dst, l.sess.Overhead()+max(chunks[0].PadTo, frame.StreamHdr+len(pkt)))
	var f []byte
	if short {
		f = frame.AppendStreamShort(dst[:at], token, pkt)
	} else if f, err = frame.AppendStream(dst[:at], token, pkt, chunks[0].PadTo); err != nil {
		return nil, err
	}
	if !filler && l.ps.watched() {
		l.crosses(now)
		l.ps.send[path].dataAt.Store(now.UnixNano())
	}
	out, _ := l.sealAs(dst, path, f[at:], 0, true, filler, now)
	return out, nil
}

// MaxMap is the most EncodeMap takes, which seals messages for the peer's
// mesh.Map as one datagram, its size clear of the forbidden window.
func (l *Link) MaxMap() int { return l.mostIn(frame.MapHdr) }

func (l *Link) EncodeMap(msgs []byte) ([]byte, error) {
	if l.PQPending() {
		return nil, ErrNotReady
	}
	chunks, err := l.wholeParams(frame.MapHdr).Plan(len(msgs))
	if err != nil {
		return nil, err
	}
	if len(chunks) != 1 || chunks[0].Frag {
		return nil, fmt.Errorf("link: %d B for the map do not fit one datagram", len(msgs))
	}
	return l.seal(frame.BuildMap(msgs, chunks[0].PadTo)), nil
}

// MaxVia is the longest datagram EncodeVia takes, which seals one that goes on by
// way of the peer, or comes by way of this end: on a path to the peer itself, or
// two nodes with no other way to each other than by a third would send it
// round for ever.
func (l *Link) MaxVia() int { return l.mostIn(frame.ViaHdr) + l.viaRoom }

// BetweenNodes says that the link is one of two nodes. Its datagrams, which may go
// by way of another and are room longer there, leave EncodeVia's that much. And how long each
// of its paths is, which may be anything, is asked as it begins: what goes first is to go by
// the shortest. Set before use.
func (l *Link) BetweenNodes(room int) {
	l.viaRoom = room
	l.ps.toTime.Store(1)
}

func (l *Link) EncodeVia(node [8]byte, how uint8, datagram []byte) ([]byte, error) {
	if l.PQPending() {
		return nil, ErrNotReady
	}
	path, ok := l.ps.pickDirect()
	if !ok {
		return nil, ErrNoWay
	}
	p := l.wholeParams(frame.ViaHdr)
	p.MaxWire += l.viaRoom
	chunks, err := p.Plan(len(datagram))
	if err != nil {
		return nil, err
	}
	if len(chunks) != 1 || chunks[0].Frag {
		return nil, fmt.Errorf("link: a datagram of %d B to go on does not fit one", len(datagram))
	}
	head := l.sess.HeaderSize()
	b := make([]byte, head, l.sess.Overhead()+max(chunks[0].PadTo, frame.ViaHdr+len(datagram)))
	f, err := frame.AppendVia(b, node, how, datagram, chunks[0].PadTo)
	if err != nil {
		return nil, err
	}
	// It does not make this a link in use (noteData), whose further paths are kept
	// measured: some go by way of other nodes, whose links would be in use for
	// that, and so on, and none ever at rest.
	out, _ := l.sealAs(b[:0], path, f[head:], 0, true, false, time.Now())
	return out, nil
}

// ErrNoWay is of a datagram to go by a path that ends at the peer, when none does.
var ErrNoWay = errors.New("link: no path to the peer but by way of another node")

// planned is p.Plan of n bytes for a frame whose header is p's or, in its short form, hdr
// long: in that one, unless it is to be padded, which only the other tells from data.
func planned(p sizing.Params, hdr, n int) (chunks []sizing.Chunk, short bool, err error) {
	long := p.DataHdr
	if p.DataHdr = hdr; hdr < long {
		if chunks, err = p.Plan(n); err != nil || len(chunks) != 1 || chunks[0].Frag || chunks[0].PadTo == hdr+n {
			return chunks, true, err
		}
		p.DataHdr = long
	}
	chunks, err = p.Plan(n)
	return chunks, false, err
}

// buildInners turns sizing chunks into inner DATA/FRAG frames, each behind so much room.
func (l *Link) buildInners(app []byte, chunks []sizing.Chunk, short bool, room int) ([][]byte, error) {
	behind := func(f []byte) []byte {
		if room == 0 {
			return f
		}
		return append(make([]byte, room, room+len(f)), f...)
	}
	seq := l.sendSeq.Add(1) - 1 // 0-based per-link application datagram sequence
	if len(chunks) == 1 && !chunks[0].Frag {
		if short {
			return [][]byte{frame.AppendDataShort(make([]byte, room, room+frame.DataShort+len(app)), app, seq)}, nil
		}
		f, err := frame.BuildData(app, seq, chunks[0].PadTo)
		if err != nil {
			return nil, err
		}
		return [][]byte{behind(f)}, nil
	}
	l.mu.Lock()
	mid := l.nextMsgID
	l.nextMsgID++
	l.mu.Unlock()
	total := uint16(len(app))
	out := make([][]byte, 0, len(chunks))
	for _, c := range chunks {
		f, err := frame.BuildFrag(mid, seq, uint16(c.Off), total, app[c.Off:c.Off+c.Len], c.PadTo)
		if err != nil {
			return nil, err
		}
		out = append(out, behind(f))
	}
	return out, nil
}

// Flush closes the open generation, however few its sources, and returns its
// repairs.
func (l *Link) Flush() [][]byte {
	after := time.Hour
	if l.along != nil {
		after = alongLater // the packets are kept, to answer for
	}
	return l.flush(time.Now().Add(after), new(due))
}

// flush returns the repairs of the open generation if it has had its time to
// fill, and else has d told when it will have.
func (l *Link) flush(now time.Time, d *due) [][]byte {
	l.pmu.RLock()
	fecOn := l.fecOn
	win := l.p.Win
	l.pmu.RUnlock()
	if !fecOn {
		return nil
	}
	if l.along != nil {
		return l.flushAlong(now, d)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.harqOn { // let go of sources no request can still use, traffic or not
		if at := l.enc.Expire(); !at.IsZero() {
			d.by(at)
		}
	}
	var out [][]byte
	for len(l.held) > 0 && !now.Before(l.held[0].at) {
		out = append(out, l.sealRepairLocked(l.held[0].repairItem, win))
		l.held = l.held[1:]
	}
	if len(l.held) > 0 {
		d.by(l.held[0].at)
	}
	if l.enc.Pending() == 0 {
		return out
	}
	at := l.genDue()
	if now.Before(at) {
		d.by(at)
		return out
	}
	return append(out, l.dispatchRepairsLocked(l.closeGenLocked(0), win)...)
}

// tallyLocked counts n more packets sent, and what was sent in a flush interval
// over the last few of them. Caller must hold l.mu.
func (l *Link) tallyLocked(n int, now time.Time) {
	for i := 0; now.Sub(l.tallyAt) >= l.flushEvery; i++ {
		if i == 32 { // nothing for so long that none of the average is left
			l.perFlush, l.tallyAt = 0, now
			break
		}
		l.perFlush += (float64(l.sinceFlush) - l.perFlush) / 4
		l.sinceFlush, l.tallyAt = 0, l.tallyAt.Add(l.flushEvery)
	}
	l.sinceFlush += n
}

// SparseGen is the most sources in a generation of an end that sends little. What such a one's
// repairs take is next to nothing, and what it takes to do without them is a round trip.
const SparseGen = 4

// firstRepairs is what it has before the peer has asked for any. With the one of a full
// generation a third of the first second of a call came late, with 30 % lost each way.
const firstRepairs = 3

// closeGenLocked closes the open generation and returns its repair symbols (not
// yet sealed), more of them than were asked for. Caller must hold l.mu.
func (l *Link) closeGenLocked(more int) []repairItem {
	k, r := l.enc.Pending(), l.redundancy
	if !l.wanted && k <= SparseGen {
		r = max(r, firstRepairs)
	}
	metas, coded := l.enc.Seal(r + more)
	if l.harqOn { // every source sent earns HARQ a share of a repair, up to a burst
		if l.harqTokens += l.harq.Share * float64(k); l.harqTokens > harqBurst {
			l.harqTokens = harqBurst
		}
	}
	if len(metas) == 0 {
		return nil
	}
	l.nGensSealed.Add(1)
	l.nSourcesSealed.Add(uint64(k))
	l.nRepairsMade.Add(uint64(len(metas)))
	items := make([]repairItem, len(metas))
	for i, m := range metas {
		items[i] = repairItem{m, coded[i]}
	}
	return items
}

// dispatchRepairsLocked seals a closed generation's repairs, each a datagram
// of its own that goes now. (Where the peer lost more than three packets in
// a thousand they were held to ride in the padding of the data that followed,
// and one too large for that -- any repair of a full packet -- went at the
// next flush, up to a flush interval after the generation it repairs.)
// Caller must hold l.mu.
func (l *Link) dispatchRepairsLocked(items []repairItem, win sizing.Window) [][]byte {
	out := make([][]byte, 0, len(items))
	for _, it := range items {
		out = append(out, l.sealRepairLocked(it, win))
	}
	return out
}

// sealRepairLocked sizes one repair to dodge the window (under the MTU) and seals
// it as a standalone datagram. Caller must hold l.mu.
func (l *Link) sealRepairLocked(it repairItem, win sizing.Window) []byte {
	l.pmu.RLock()
	base, ov := l.baseMaxWire, l.around()
	l.pmu.RUnlock()
	rp := sizing.Params{
		Overhead: ov,
		DataHdr:  frame.FecRepairHdr,
		FragHdr:  frame.FecRepairHdr,
		MaxWire:  base,
		Win:      win,
		Policy:   sizing.PadUp,
	}
	hdr := l.heads().repair
	if it.R > math.MaxUint8 {
		hdr = frame.FecRepairHdr
	}
	plan, short, err := planned(rp, hdr, int(it.E))
	if short {
		return l.seal(frame.BuildFecRepairShort(it.Gen, it.K, uint8(it.R), it.coded))
	}
	padTo := 0
	if err == nil && len(plan) == 1 {
		padTo = plan[0].PadTo
	}
	return l.seal(frame.BuildFecRepair(it.Gen, it.K, it.E, it.Seed, it.coded, padTo))
}

// EncodeProbe seals a PROBE padded so that, after the outer obfuscation layer
// adds its nonce, the datagram is exactly targetWire bytes as the on-path filter
// sees it.
func (l *Link) EncodeProbe(gen uint32, targetWire int) ([]byte, error) {
	if targetWire > 0xFFFF {
		targetWire = 0xFFFF
	}
	l.pmu.RLock()
	ov := l.around()
	l.pmu.RUnlock()
	plain := targetWire - ov
	if plain < 0 {
		return nil, fmt.Errorf("link: probe target %d below overhead %d", targetWire, ov)
	}
	return l.sealWith(l.ps.pick(), frame.BuildProbe(gen, uint16(targetWire), plain), 0, false), nil // a size, which nothing rides
}

// EncodeProbeReq seals a (small) PROBEREQ asking the peer to emit probes.
func (l *Link) EncodeProbeReq(gen uint32, specs []frame.ProbeSpec) ([]byte, error) {
	pl, err := frame.BuildProbeReq(gen, specs, 0)
	if err != nil {
		return nil, err
	}
	return l.seal(pl), nil
}

// EncodeShapeCfg asks the peer to shape what it sends (AskShape) and returns
// the datagram that says so now; nil where that is what it was asked already.
func (l *Link) EncodeShapeCfg(win sizing.Window, maxWire int) []byte {
	if !l.AskShape(win, maxWire) {
		return nil
	}
	return l.tellOn(l.ps.pick())
}

// EncodeFecCfg asks the peer for redundancy repairs to a generation and
// returns the datagram that says so now; nil where nothing in it has changed.
func (l *Link) EncodeFecCfg(redundancy, lossPPM int) []byte {
	return l.encodeFEC(redundancy, lossPPM, 0)
}

// EncodeFecWide is EncodeFecCfg on a path that has lost nothing for long:
// the peer may widen its generations (Encode).
func (l *Link) EncodeFecWide(redundancy, lossPPM int) []byte {
	return l.encodeFEC(redundancy, lossPPM, frame.FecCfgWide)
}

// EncodeFecRest asks the peer to rest, until it is asked otherwise: to send
// repairs only where they cost little (Encode).
func (l *Link) EncodeFecRest(redundancy int) []byte {
	return l.encodeFEC(redundancy, 0, frame.FecCfgRest)
}

// EncodeFecKeep is what an end that has counted nothing of its peer's on this
// session yet asks: it says whether this end answers NACKs, ends a rest, and
// leaves the peer sending the repairs it sends -- which, on a session made in
// place of another, are those the other was asked for (InheritFEC) -- unless
// that is fewer than least, the fewest this end will have. wide says the path
// has earned wider generations all the same (a session in place of another).
func (l *Link) EncodeFecKeep(least int, wide bool) []byte {
	flags := frame.FecCfgKeep
	if wide {
		flags |= frame.FecCfgWide
	}
	return l.encodeFEC(least, 0, flags)
}

func (l *Link) encodeFEC(redundancy, lossPPM int, flags uint8) []byte {
	if !l.AskFEC(redundancy, lossPPM, flags) {
		return nil
	}
	return l.tellOn(l.ps.pick())
}

// Resting says whether the peer has asked this end to rest for now.
func (l *Link) Resting() bool { return l.rest.Load() }

// SegmentStatus snapshots this link's own upstream segment quality (Hop 0). A
// relay tells it to the session below when asked; the client counts it as
// the next hop of the chain.
func (l *Link) SegmentStatus() HopStatus {
	return HopStatus{
		Hop:    0,
		MinRTT: l.MinRTT(),
		Loss:   l.Loss(),
		BtlBw:  l.BtlBw(),
		Win:    l.Params().Win,
	}
}

func u16Clamp(n int) uint16 {
	if n <= 0 {
		return 0
	}
	if n > 0xFFFF {
		return 0xFFFF
	}
	return uint16(n)
}

func lossPPMToQ16(ppm int) uint16 {
	if ppm <= 0 {
		return 0
	}
	if ppm >= 1_000_000 {
		return 0xFFFF
	}
	return uint16((int64(ppm)*0xFFFF + 500_000) / 1_000_000)
}

func lossQ16ToPPM(q uint16) int {
	return int((int64(q)*1_000_000 + 0x7FFF) / 0xFFFF)
}

// Loss returns the receiver-side rolling loss estimate (0..1) from the FEC
// decoder, or 0 if FEC is off.
func (l *Link) Loss() float64 {
	if l.along != nil {
		return l.lossIn()
	}
	if l.dec == nil {
		return 0
	}
	return l.dec.Loss()
}

// InboundLossSample is the inbound loss estimate together with how many source
// symbols it rests on, for sizing the redundancy asked of the peer.
func (l *Link) InboundLossSample() (loss float64, symbols int) {
	if l.dec == nil {
		return 0, 0
	}
	return l.dec.LossSample()
}

// SymbolsArrived counts the peer's sources and repairs that have arrived. It
// only grows: an end that reads the same count twice has had nothing arrive
// in between that a report on its inbound loss could be about.
func (l *Link) SymbolsArrived() uint64 { return l.symbolsIn.Load() }

// PeerGenerationSize is the size of the generation a typical inbound source
// travels in (0 until a repair has arrived). At low packet rates the flush timer
// closes generations long before they fill, and redundancy sized for a full
// generation would then be several times what is needed.
func (l *Link) PeerGenerationSize() float64 {
	if l.dec == nil {
		return 0
	}
	return l.dec.SourceK()
}

// Redundancy is the repairs per generation this end currently emits.
func (l *Link) Redundancy() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.redundancy
}

// RepairStats counts the egress generations closed with repairs, the sources in
// them and the repairs generated for them, so the redundancy the peer asked for
// can be checked against what went out, and what it cost.
func (l *Link) RepairStats() (gens, sources, repairs uint64) {
	return l.nGensSealed.Load(), l.nSourcesSealed.Load(), l.nRepairsMade.Load()
}

// HARQStats counts the NACK entries this end has sent, and the fresh repairs it
// has sent in answer to the peer's.
func (l *Link) HARQStats() (nacks, answered uint64) {
	return l.nNacks.Load(), l.nAnswered.Load()
}

// AnswerNack produces fresh repair symbols for generations the peer is still short
// of, sealed and ready to send. Each try of a request is answered once, so the
// duplicate copy the peer sends costs nothing. An answer carries what the peer
// lacks, plus a spare when its reported loss is high or it had to ask again, and
// HARQ never spends more than its share of the sources sent.
func (l *Link) AnswerNack(entries []frame.NackEntry) [][]byte {
	if l.along != nil {
		return l.answerAlong(entries)
	}
	l.pmu.RLock()
	win := l.p.Win
	l.pmu.RUnlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.harqOn {
		return nil
	}
	spare := 0
	if l.egressPPM.Load() >= harqSparePPM {
		spare = 1
	}
	var out [][]byte
	for _, e := range entries {
		if int(e.Try) < l.answered[e.Gen] {
			continue // a copy of a request already answered
		}
		k, kept := l.enc.Kept(e.Gen)
		if !kept {
			continue // its sources are gone
		}
		n := k - int(e.Have) + spare
		if e.Try > 0 {
			n++ // asked again: the last answer fell short or was lost
		}
		if n < 1 {
			n = 1 // holds k symbols yet cannot solve: one more equation
		}
		if budget := int(l.harqTokens); n > budget {
			n = budget
		}
		if n <= 0 {
			break // spent until more sources go out
		}
		metas, coded := l.enc.MoreRepairs(e.Gen, n)
		l.answered[e.Gen] = int(e.Try) + 1
		l.harqTokens -= float64(len(metas))
		l.nAnswered.Add(uint64(len(metas)))
		for i, m := range metas {
			out = append(out, l.sealRepairLocked(repairItem{m, coded[i]}, win))
		}
	}
	if len(l.answered) > harqKeepGens {
		for g := range l.answered {
			if _, kept := l.enc.Kept(g); !kept {
				delete(l.answered, g)
			}
		}
	}
	return out
}

// NackScan is nackScan, for whoever comes round by the clock.
func (l *Link) NackScan() [][]byte {
	return l.nackScan(time.Now(), new(due))
}

// nackScan asks the peer for fresh repairs for the generations this end still
// cannot decode, and returns the sealed NACK datagrams to send: none while HARQ is
// off here or the peer has not said it answers. A generation is asked for once a
// later one has begun arriving, or once it has been quiet for Settle. Each try
// goes out twice, a moment apart, so a lost NACK does not cost a try, and the next
// try waits about two round trips for the answer. d is told when a generation
// will be asked for, or again.
func (l *Link) nackScan(now time.Time, d *due) [][]byte {
	if l.along != nil {
		return l.askAlong(now, d)
	}
	if !l.harqOn || !l.peerHARQ.Load() {
		return nil
	}
	wait := 2 * l.slowestRTT()
	if wait < harqMinWait {
		wait = harqMinWait
	}
	var entries []frame.NackEntry
	l.decodeMu.Lock()
	if at := l.dec.Expire(); !at.IsZero() {
		d.by(at)
	}
	short := l.dec.Shortfalls(nackScanMax)
	newest, _ := l.dec.Newest()
	live := make(map[uint32]struct{}, len(short))
	for _, s := range short {
		live[s.Gen] = struct{}{}
		if newest-s.Gen < 2 && (s.Unseen || s.Idle < l.harq.Settle) {
			if !s.Unseen {
				d.by(now.Add(l.harq.Settle - s.Idle))
			}
			continue // may still be arriving, or its repairs are still in flight
		}
		if at, ok := l.dec.Begun(s.Gen + 2); ok && now.Before(at.Add(l.genLate.wait())) {
			d.by(at.Add(l.genLate.wait()))
			continue // may only have been overtaken
		}
		st := l.nacks[s.Gen]
		switch {
		case st.sent == 1 && now.Sub(st.last) < harqCopyGap:
			d.by(st.last.Add(harqCopyGap))
			continue // the second copy follows a moment later
		case st.sent >= 2 && now.Sub(st.last) < wait:
			d.by(st.last.Add(wait))
			continue // give the answer time to arrive
		case st.sent >= 2:
			st.try, st.sent = st.try+1, 0 // unanswered, or not enough: ask again
		}
		if st.try >= l.harq.Tries {
			l.nacks[s.Gen] = st
			continue
		}
		entries = append(entries, frame.NackEntry{Gen: s.Gen, Have: u16Clamp(s.Have), Try: uint8(st.try)})
		st.sent++
		st.last = now
		l.nacks[s.Gen] = st
		if st.sent == 1 {
			d.by(now.Add(harqCopyGap))
		} else {
			d.by(now.Add(wait))
		}
	}
	for g := range l.nacks {
		if _, ok := live[g]; !ok {
			delete(l.nacks, g) // decoded, or given up on
		}
	}
	l.decodeMu.Unlock()

	if len(entries) == 0 {
		return nil
	}
	l.nNacks.Add(uint64(len(entries)))
	var out [][]byte
	for len(entries) > 0 {
		n := len(entries)
		if n > nackPerFrame {
			n = nackPerFrame
		}
		if w := l.sealNack(entries[:n]); w != nil {
			out = append(out, w)
		}
		entries = entries[n:]
	}
	return out
}

// sealNack seals a NACK padded, like a repair, to dodge the drop window.
func (l *Link) sealNack(entries []frame.NackEntry) []byte {
	l.pmu.RLock()
	win, base, ov := l.p.Win, l.baseMaxWire, l.around()
	l.pmu.RUnlock()
	payload := frame.NackEntryLen * len(entries)
	rp := sizing.Params{
		Overhead: ov,
		DataHdr:  frame.NackHdr,
		FragHdr:  frame.NackHdr,
		MaxWire:  base,
		Win:      win,
		Policy:   sizing.PadUp,
	}
	padTo := frame.NackHdr + payload
	if plan, err := rp.Plan(payload); err == nil && len(plan) == 1 {
		padTo = plan[0].PadTo
	}
	pl, err := frame.BuildNack(entries, padTo)
	if err != nil {
		return nil
	}
	return l.seal(pl)
}

// Decode authenticates one wire datagram and returns the resulting events.
func (l *Link) Decode(wire []byte) ([]Event, error) {
	evs, _, err := l.decode(nil, wire, time.Now(), false)
	return evs, err
}

// DecodeInto is Decode of a datagram that came at now, with the events in
// room, where they fit: one is what most datagrams make. The datagram is
// spent: a stream packet is read where it lay in it, and is there until wire
// is written to again.
func (l *Link) DecodeInto(room []Event, wire []byte, now time.Time) ([]Event, error) {
	evs, _, err := l.decode(room[:0], wire, now, true)
	return evs, err
}

// DecodeOn is DecodeInto that also says which path the datagram came on, and
// whether it is the newest to have come on that path: where a path's packets
// come from is taken from the newest, so that one that was overtaken on the
// way does not move the path back to a flow it has left.
func (l *Link) DecodeOn(room []Event, wire []byte, now time.Time) (evs []Event, path uint8, newest bool, err error) {
	evs, pk, err := l.decode(room[:0], wire, now, true)
	return evs, pk.Path, pk.newest, err
}

// arrival is what decode learned of a datagram besides its events.
type arrival struct {
	crypto.Packet
	newest bool // no later packet of its path had arrived
}

func (l *Link) decode(room []Event, wire []byte, now time.Time, in bool) ([]Event, arrival, error) {
	l.decodeMu.Lock()
	defer l.decodeMu.Unlock()
	open := (*crypto.Session).OpenPacket
	if in {
		open = (*crypto.Session).OpenPacketIn
	}
	pl, opened, err := open(l.sess, wire)
	pk := arrival{Packet: opened}
	if err != nil {
		return nil, pk, err
	}
	if in && frame.TypeOf(pl) != frame.TypeStream {
		pl = append([]byte(nil), pl...) // what is made of any other frame may be kept
	}
	return l.opened(room, pl, opened, wire, now)
}

// opened takes a datagram whose plaintext is pl; the caller holds decodeMu.
func (l *Link) opened(room []Event, pl []byte, packet crypto.Packet, wire []byte, now time.Time) ([]Event, arrival, error) {
	pk := arrival{Packet: packet}
	pl, fields, want, perr := frame.Split(pl)
	var f frame.Frame
	if perr == nil {
		f, perr = frame.Parse(pl)
	}
	if perr == nil {
		perr = l.expand(&f)
	}
	if f.Type == frame.TypeStream && perr == nil {
		l.heard.add(f.Token)
		if l.ctl.every.Load() == 0 {
			// A connection of the stream layer goes by reports. The word that says so went with
			// its first packet, and is lost with it: a page's first 300 ms went without any.
			l.ctl.every.CompareAndSwap(0, int64(ReportEvery))
		}
	}
	if l.pq != nil {
		// On a session that does the post-quantum exchange, its frames are all that
		// the first keys carry and the first keys are all that carry them.
		isKEM := perr == nil && f.Type == frame.TypeKEM
		if isKEM != !pk.Upgraded {
			return nil, pk, ErrFirstKeys
		}
		if isKEM {
			l.trip(now)
			if reply := l.pqHandle(f); len(reply) > 0 {
				return []Event{{Type: EventReply, Reply: reply}}, pk, nil
			}
			return nil, pk, nil
		}
		l.pq.confirm()
	}
	if l.unheard.Load() && l.unheard.CompareAndSwap(true, false) {
		l.trip(now)
		l.ctl.round.CompareAndSwap(0, int64(now.Sub(l.epoch))) // the handshake's answer went, and this came for it
		l.By(now.Add(lateAtLeast))                             // for what no answer to this takes along
	}
	answer := want
	// A stream connection answers in a moment, and what this end has to say goes with that: but
	// for a report of data, which the peer's rate control waits for. A keepalive that asks
	// nothing goes while there is traffic, and what is to be said of it can go with that.
	soon, waits, idle := false, false, false
	{ // record delivery for the ACKs we send back to the peer
		ctr := packet.Counter
		traffic := false
		idle = perr == nil && f.Type == frame.TypeKeepalive
		soon = idle || perr == nil && f.Type == frame.TypeStream && stream.AckEliciting(f.Data)
		if perr == nil {
			switch f.Type {
			case frame.TypeData, frame.TypeFrag, frame.TypeFecData, frame.TypeFecRepair, frame.TypeSource, frame.TypeRepair:
				traffic = true
			case frame.TypeStream: // a ping and its report leave a link at rest
				traffic = len(f.Data) > 200 || !stream.Idle(f.Data)
			}
		}
		l.rmu.Lock()
		p := l.paths[pk.Path]
		ahead := uint64(0) // how many numbers the path's highest moved on by
		if p.pkts == 0 || ctr > p.high {
			ahead = 1
			if p.pkts > 0 {
				ahead = crypto.ParseCounter(ctr).Number - crypto.ParseCounter(p.high).Number
			}
			p.high, p.highAt = ctr, now
			p.come(ahead)
			pk.newest = true
		} else if d := crypto.ParseCounter(p.high).Number - crypto.ParseCounter(ctr).Number; d < 128 {
			p.came[d/64] |= 1 << (d % 64)
		}
		if perr == nil && f.Type == frame.TypeProbe && l.sess.Has(crypto.CapProbed) {
			p.coded = true
			l.probed.Store(true)
		}
		p.coded = p.coded || perr == nil && (f.Type == frame.TypeSource || f.Type == frame.TypeRepair)
		p.late.arrived()
		switch {
		case ahead > 1:
			p.gapAt = now
			if int64(now.Sub(l.epoch)) >= l.watch.Load() {
				if p.gone == 0 {
					p.goneAt = now
					l.By(now.Add(p.late.wait()))
				}
				p.gone += ahead - 1
			}
		case ahead == 0 && !p.gapAt.IsZero(): // it had been overtaken
			p.late.by(now.Sub(p.gapAt))
			p.gone = max(p.gone, 1) - 1
		}
		p.pkts++
		p.bytes += uint64(len(wire))
		// A report is owed, under the lock one is made under so that neither
		// loses the other's: to an end that asks now, and to one that wants
		// them every so often, when that long has passed. Not for a
		// datagram of fields and no frame, which is what carries a report
		// when nothing else goes. A keepalive is a frame, and counts: it is
		// how a path with no traffic on it is measured.
		if want || perr == nil && f.Type != frame.TypeNone && worthTelling(now.Sub(p.toldAt), l.ctl.every.Load(), p.bytes-p.toldB) {
			l.ctl.owed.Or(1 << pk.Path)
			answer = answer || !idle
			waits = !answer
		}
		// What of the peer's sending on the path arrives: what a question
		// asked there is answered by (questionTerms), and what the peer
		// chooses its paths by.
		p.in.Add(crypto.ParseCounter(p.high).Number, p.pkts, now)
		multi := l.ps.watched()
		if multi {
			if traffic {
				p.dataAt = now
			}
			if !p.dataAt.IsZero() && now.Sub(p.dataAt) < busyFor {
				// A path the peer's traffic comes by: what arrives on it, and
				// what does not, is what Arrived counts.
				l.useGot.Add(1)
				l.useOf.Add(ahead)
			}
		}
		l.rmu.Unlock()
		l.pathHeard(pk.Path)
		if traffic && multi {
			// The peer's traffic makes this a link in use as much as this end's
			// own does: what this end sends back for it -- repairs, requests for
			// repairs, how much redundancy to add -- should go on good paths too.
			l.crosses(now)
		}
		if on := uint32(1) << pk.Path; l.ps.doubt.Load()&on != 0 {
			l.ps.doubt.And(^on)
		}
	}
	if perr != nil {
		return nil, pk, perr
	}
	var newest uint32
	coded := l.dec != nil && (f.Type == frame.TypeFecData || f.Type == frame.TypeFecRepair)
	if coded {
		l.overtaken(f.FecGen, f.Type == frame.TypeFecRepair, now)
		newest, _ = l.dec.Newest()
	}
	var evs []Event
	if f.Type == frame.TypeSource || f.Type == frame.TypeRepair {
		if l.along != nil {
			evs = l.routeAlong(f, now)
		}
	} else {
		evs = l.route(room, f)
	}
	if f.Type == frame.TypeStream {
		evs[len(evs)-1].Path = pk.Path
	}
	if coded {
		l.symbolCame(f.FecGen, newest, now)
	}
	if len(fields) > 0 {
		more, fresh, repeat := l.told(fields, pk.Path, now, f.Type != frame.TypeStream)
		evs = append(evs, more...)
		// What it had been told already, and is told again behind every
		// datagram until its naming gets there, is named with what next
		// goes -- unless it came by itself, from an end with nothing going.
		answer = answer || fresh && !soon || repeat && f.Type == frame.TypeNone
		waits = waits || fresh
	}
	if waits && !answer {
		l.By(now.Add(lateAtLeast)) // for what no answer takes along
	}
	if answer {
		// Asked, told something new, or due a report: answered at once, not
		// when something next goes.
		evs = append(evs, Event{Type: EventAnswer, Path: pk.Path})
	}
	return evs, pk, nil
}

// symbolCame sets the alarm for the generations short of symbols (nackScan): for
// one that two later ones have now begun behind, once what was only overtaken
// would have come; for gen, whose symbol this was, once it has been quiet for
// Settle. newest is the newest there was before. Caller holds decodeMu.
func (l *Link) symbolCame(gen, newest uint32, now time.Time) {
	if at, _ := l.dec.Newest(); at > newest {
		for g, n := max(newest, 1)-1, 0; g+2 <= at; g, n = g+1, n+1 {
			if n == 64 || l.dec.Short(g) { // of so many begun at once some are
				l.By(now.Add(l.genLate.wait()))
				break
			}
		}
	}
	if l.dec.Short(gen) {
		l.By(now.Add(l.harq.Settle))
	}
}

// overtaken notes how late a symbol of gen is, which is about to be taken: how long
// two later generations have begun. Not of a repair that was asked for, nor of
// one of a generation made good without it. Caller holds decodeMu.
func (l *Link) overtaken(gen uint32, repair bool, now time.Time) {
	l.genLate.arrived()
	if newest, any := l.dec.Newest(); !any || gen+2 > newest || !l.dec.Short(gen) || repair && l.nacks[gen].sent > 0 {
		return
	}
	if at, ok := l.dec.Begun(gen + 2); ok {
		l.genLate.by(now.Sub(at))
	}
}

func (l *Link) route(room []Event, f frame.Frame) []Event {
	switch f.Type {
	case frame.TypeData:
		l.came(f.Seq)
		l.nDelivered.Add(1)
		return append(room, Event{Type: EventData, Data: f.Data, Seq: f.Seq})
	case frame.TypeFrag:
		evs := l.routeData(f)
		l.count(evs, false)
		return evs
	case frame.TypeProbeReq:
		return []Event{{Type: EventProbeReq, Gen: f.Gen, Specs: f.Specs}}
	case frame.TypeProbe:
		return []Event{{Type: EventProbe, Gen: f.Gen, ProbeSize: int(f.ProbeSize)}}
	case frame.TypeNack:
		return []Event{{Type: EventNack, Nacks: f.Nacks}}
	case frame.TypeKeepalive:
		ev := Event{Type: EventKeepalive}
		switch f.Keep {
		case frame.KeepMoved:
			ev.Token = f.Token
		case frame.KeepOver:
			l.ps.anew.Store(f.Token == 1)
			l.Over()
		}
		return []Event{ev}
	case frame.TypeStream:
		return append(room, Event{Type: EventStream, Data: f.Data, Token: f.Token})
	case frame.TypeMap:
		return []Event{{Type: EventMap, Data: f.Data}}
	case frame.TypeVia:
		return append(room, Event{Type: EventVia, Data: f.Data, Node: f.Node, How: uint8(f.How)})
	case frame.TypeFecData:
		if l.dec == nil {
			evs := l.routeInner(f.Data)
			l.count(evs, false)
			return evs
		}
		if int(f.FecIdx) >= fec.MaxGenK {
			return nil
		}
		var evs []Event
		l.symbolsIn.Add(1)
		for _, r := range l.dec.AddSource(f.FecGen, int(f.FecIdx), f.Data) {
			e := l.routeInner(r.Payload)
			l.count(e, r.Reconstructed)
			evs = append(evs, e...)
		}
		return evs
	case frame.TypeFecRepair:
		if l.dec == nil {
			return nil
		}
		if int(f.FecK) > fec.MaxGenK {
			return nil
		}
		var evs []Event
		l.symbolsIn.Add(1)
		for _, r := range l.dec.AddRepair(fec.RepairMeta{Gen: f.FecGen, K: f.FecK, E: f.FecE, Seed: f.FecSeed}, f.Data) {
			e := l.routeInner(r.Payload)
			l.count(e, r.Reconstructed)
			evs = append(evs, e...)
		}
		return evs
	default:
		return nil
	}
}

// count tallies delivered application datagrams (and FEC-reconstructed ones).
func (l *Link) count(evs []Event, reconstructed bool) {
	if reconstructed {
		l.nRebuilt.Add(1)
	}
	for _, ev := range evs {
		if ev.Type == EventData {
			l.came(ev.Seq)
			l.nDelivered.Add(1)
			if reconstructed {
				l.nRecovered.Add(1)
			}
		}
	}
}

// PacingRate is the byte rate the paths that carry the traffic are sent on
// at, or 0 ("no limit") until each has been measured. The relay's pacer
// treats 0 as send-freely.
func (l *Link) PacingRate() float64 {
	var sum float64
	for _, p := range l.activeStates() {
		if p.est.MinRTT() == 0 {
			return 0 // a path that carries traffic and is not measured yet: no limit to divide
		}
		sum += p.est.PacingRate()
	}
	return sum
}

// Offer tells the paths that carry the traffic that an application
// datagram goes now, of a sender that cannot say what waits behind it
// (cc.Estimator.Offer); Held, that their rate has held one back.
func (l *Link) Offer(now time.Time) {
	l.offers.Store(true)
	for _, p := range l.activeStates() {
		p.est.Offer(-1, now)
	}
}

func (l *Link) Held(now time.Time) {
	for _, p := range l.activeStates() {
		p.est.Held(now)
	}
}

// Steady is the account of the path a stream connection's packets go on:
// what the connection sends by.
func (l *Link) Steady() *cc.Estimator { return l.paths[l.ps.pickSteady()].est }

// SteadyPath is that path.
func (l *Link) SteadyPath() uint8 { return l.ps.pickSteady() }

// LastRTT is the most recent RTT sample; Delivery reports total application
// datagrams handed up and how many of those FEC reconstructed (loss masked).
func (l *Link) LastRTT() time.Duration { return l.activeStates()[0].est.LastRTT() }
func (l *Link) Delivery() (delivered, recovered uint64) {
	return l.nDelivered.Load(), l.nRecovered.Load()
}

// PeerSent is how many application datagrams the peer has sent, as far as
// what has come of them says: it numbers them. Those not among the delivered
// are on their way, waited for by repair, or lost.
func (l *Link) PeerSent() uint64 { return l.nSent.Load() }

// came notes that the datagram numbered seq has.
func (l *Link) came(seq uint32) {
	for {
		now := l.nSent.Load()
		next := now + uint64(int64(int32(seq+1-uint32(now)))) // the numbers go round at 2^32
		if int64(next-now) <= 0 || l.nSent.CompareAndSwap(now, next) {
			return
		}
	}
}

// routeData delivers a (non-FEC) DATA, or reassembles a FRAG.
func (l *Link) routeData(f frame.Frame) []Event {
	switch f.Type {
	case frame.TypeData:
		return []Event{{Type: EventData, Data: append([]byte(nil), f.Data...), Seq: f.Seq}}
	case frame.TypeFrag:
		if msg, done := l.re.Push(f); done {
			return []Event{{Type: EventData, Data: msg, Seq: f.Seq}}
		}
	}
	return nil
}

// routeInner parses an inner frame recovered/received via FEC and routes it.
func (l *Link) routeInner(inner []byte) []Event {
	f, err := frame.Parse(inner)
	if err != nil || l.expand(&f) != nil {
		return nil
	}
	return l.routeData(f)
}

// expand finds the whole of the numbers of which a frame in its short form gives the last
// bytes: the one nearest to the latest there has been, or of a token the one this end said.
func (l *Link) expand(f *frame.Frame) error {
	if !f.Short {
		return nil
	}
	near := func(at, last uint32, bits int) uint32 { return at + uint32(int32((last-at)<<(32-bits))>>(32-bits)) }
	switch f.Type {
	case frame.TypeStream:
		var ok bool
		if f.Token, ok = l.said.ending(byte(f.Token)); !ok {
			return errToken
		}
	case frame.TypeData:
		f.Seq = near(uint32(l.nSent.Load()), f.Seq, 24)
	case frame.TypeFecData, frame.TypeFecRepair:
		if l.dec != nil {
			newest, _ := l.dec.Newest()
			f.FecGen = near(newest, f.FecGen, 16)
			f.FecSeed = fec.RepairSeed(f.FecGen, int(f.FecIdx))
		}
	}
	return nil
}

// Keepalive returns a keepalive: a datagram of nothing, which asks what has
// arrived on its path and so is answered. It carries whatever is due to be
// told as well.
func (l *Link) Keepalive() []byte { return l.KeepaliveOn(l.ps.pick()) }

// Rest lets go of what is remembered of traffic, on the paths where there was none for a
// while.
func (l *Link) Rest(now time.Time) {
	for _, p := range l.paths {
		p.est.Rest(now)
	}
}

// KeepOpen returns the keepalive, if one is due, that holds a session at rest open, and
// in how long to come for the next: it goes on the quickest of the paths the peer's traffic
// last came by, once nothing has gone out there for so long. What the peer sends next,
// unasked, comes that way (doubtPaths), and a translator on it lets in what comes back for
// what went out lately. To a peer that would send by any of those each has one, one after
// the other and not at once.
func (l *Link) KeepOpen(now time.Time, every time.Duration) (w []byte, again time.Duration) {
	var latest time.Time
	var ways []uint8
	l.rmu.Lock()
	for _, p := range l.paths {
		if p.dataAt.After(latest) {
			latest = p.dataAt
		}
	}
	for i, p := range l.paths {
		if !p.dataAt.IsZero() && latest.Sub(p.dataAt) < busyFor {
			ways = append(ways, uint8(i))
		}
	}
	l.rmu.Unlock()
	l.ps.mu.Lock()
	ways = slices.DeleteFunc(ways, func(p uint8) bool { return !l.ps.send[p].open || l.ps.deadLocked(int(p), now) })
	l.ps.mu.Unlock()
	ways = l.ps.goingOn(ways)
	if len(ways) > 1 && l.Has(crypto.Cap312) { // and has all that came with it
		ways = []uint8{l.nearest(ways)}
	}
	if len(ways) == 0 {
		ways = append(ways, l.ps.pick())
	}
	again = every
	for _, p := range ways {
		switch quiet := now.Sub(onClock(now, l.ps.send[p].lastSend.Load())); {
		case quiet < every:
			again = min(again, every-quiet)
		case w == nil:
			l.Rest(now)
			w = l.KeepaliveOn(p)
		default:
			again = min(again, every/8)
		}
	}
	return w, again
}

// nearest is the quickest of the paths, there and back: the one this end last sent on, unless
// another is quicker by more than a round trip is measured to.
func (l *Link) nearest(paths []uint8) uint8 {
	trip := func(p uint8) time.Duration {
		if t := l.paths[p].est.MinRTT(); t > 0 {
			return t
		}
		return time.Hour
	}
	best := paths[0]
	for _, p := range paths {
		if l.ps.send[p].lastSend.Load() > l.ps.send[best].lastSend.Load() {
			best = p
		}
	}
	for _, p := range paths {
		if trip(p)+rttMove < trip(best) {
			best = p
		}
	}
	return best
}

// SentAt is when this end last sent something of its own on any path --
// not a report or an answer alone -- as an end that measures its sending
// keeps it; zero before anything was.
func (l *Link) SentAt() time.Time {
	var n int64
	for i := range l.ps.send {
		n = max(n, l.ps.send[i].lastSend.Load())
	}
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// KeepaliveInPlaceOf is a keepalive on l that says l takes the place of old, a
// session of the same end with the same peer (SayInPlaceOf).
func (l *Link) KeepaliveInPlaceOf(old *Link) []byte {
	l.SayInPlaceOf(old)
	return l.Keepalive()
}

// MovedTo says whether datagram is one of this session's that says its
// sender has moved to session sid: what a KeepaliveInPlaceOf carries.
func (l *Link) MovedTo(datagram []byte, sid uint32) bool {
	evs, err := l.Decode(datagram)
	if err != nil {
		return false
	}
	for _, ev := range evs {
		if ev.Type == EventKeepalive && ev.Token == sid && sid != 0 {
			return true
		}
	}
	return false
}

// EncodePortsAsk tells a server the most paths that may carry traffic at once
// (0: no limit), which it answers with its ports, and returns the datagram
// that says so now; nil where that is what it was told already. A peer with
// ports to draw flows from keeps to that in its own sending, as this end
// then does in its own (Carry).
func (l *Link) EncodePortsAsk(carry int) []byte {
	if !l.SayCarry(carry) {
		return nil
	}
	return l.tellOn(l.ps.pick())
}

// KeepaliveOn is a keepalive for one path of the session.
func (l *Link) KeepaliveOn(path uint8) []byte {
	least, _ := l.greeting(path)
	l.pmu.RLock()
	pad := max(least-l.around()-1, 0)
	l.pmu.RUnlock()
	return l.sealWith(path, keepalive(pad), frame.FlagWant, true)
}
