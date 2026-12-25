// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package link binds the layers -- sizing (how big each datagram may be), frame
// (the inner format with hidden padding), fec (loss recovery) and crypto (the
// AEAD session) -- into one object that turns an application datagram into wire
// datagrams and back. Everything above this layer (the relays in cmd/) deals
// only in application payloads and control events.
package link

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/cc"
	"github.com/AFK-in-RL/tsubasa/internal/fec"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// fecMTUReserve is the extra wire budget a repair needs over the largest source
// it covers; reserving it from the source MTU keeps repairs from fragmenting.
const fecMTUReserve = (frame.FecRepairHdr - frame.FecDataHdr) + fec.SymOverhead

// HARQ bounds.
const (
	harqKeepGens = 4096                  // generations a sender keeps, and a receiver keeps open, at most
	harqBurst    = 256                   // repairs HARQ may spend at once before new sources refill the budget
	harqSparePPM = 30000                 // egress loss (3%) from which an answer carries a spare repair
	harqCopyGap  = 20 * time.Millisecond // the second copy of a NACK follows the first by at least this
	harqMinWait  = 60 * time.Millisecond // shortest wait for an answer before asking again
	nackScanMax  = 256                   // generations considered per scan
	nackPerFrame = 32                    // entries per NACK frame, well under any MTU
)

// repairItem is a sealed-ready repair symbol awaiting a data carrier.
type repairItem struct {
	gen   uint32
	k, e  uint16
	seed  uint32
	coded []byte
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
	EventCarry                      // a client says the most paths that may carry traffic at once (Carry): a server says its ports (SayPorts)
	EventPorts                      // the peer's ports (Ports)
	EventAddrs                      // the inner networks the peer holds, of one family (Addrs, Six): all of them
	EventPlace                      // the peer's session takes the place of another (InPlaceOf, to be shown to that one: MovedTo)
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
	Addrs     []netip.Prefix // EventAddrs
	Six       bool           // EventAddrs: the sixteen-byte family's, not the four-byte one's
	Path      uint8          // EventAnswer: the path to answer on
}

// pathState is what a link knows about one path: what it measured of its own
// sending there from the peer's reports, and what it has received there to
// report in turn.
type pathState struct {
	est *cc.Estimator // this end's sending on the path: its account, from the peer's reports, and its rate

	// Received on the path.
	high     uint64    // highest counter
	highAt   time.Time // and when it arrived
	pkts     uint64
	bytes    uint64
	in       cc.Tally  // how much of what the peer sent on it arrived: what the peer measures from this end's reports
	dataAt   time.Time // when something of the application's last arrived on it: the peer sends its traffic here
	toldAt   time.Time // when the peer was last told what has arrived on it
	toldPkts uint64    // and how many had by then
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
	baseMaxWire  int
	fecOn        bool
	obfsOverhead int // extra wire bytes the outer obfuscation adds (0 if off)

	mu         sync.Mutex
	nextMsgID  uint16
	enc        *fec.Encoder
	dec        *fec.Decoder
	maxGen     int
	redundancy int

	symbolsIn atomic.Uint64 // the peer's sources and repairs that have arrived (SymbolsArrived)
	hsRTT     atomic.Int64  // the handshake's round trip, at the end that made it (SetHandshakeRTT)
	rest      atomic.Bool   // the peer has asked this end to rest: to repair only where it costs little (frame.FecCfgRest)
	wide      atomic.Bool   // the peer lets this end widen its generations (frame.FecCfgWide, or the rest)
	egressPPM atomic.Int64  // the loss the peer last reported on our egress

	// HARQ, off unless EnableHARQ. harqOn and harq are set before use; answered and
	// harqTokens are guarded by mu, nacks by decodeMu.
	harqOn     bool
	harq       HARQConfig
	peerHARQ   atomic.Bool    // the peer has said it answers NACKs
	answered   map[uint32]int // per generation: tries of the peer's requests answered
	harqTokens float64        // repairs HARQ may still spend

	// What this end sends in a flush interval, for what to do while the peer
	// has it rest (Encode): the count since the last Flush, and its average.
	sinceFlush int
	perFlush   float64
	nacks      map[uint32]nackState // per generation: what this end has asked for
	nNacks     atomic.Uint64        // NACK entries sent
	nAnswered  atomic.Uint64        // fresh repairs sent in answer to the peer's NACKs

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
	onReport   atomic.Pointer[[]func()]
	useGot     atomic.Uint64 // with several paths: packets that arrived on the paths the peer's traffic comes by
	useOf      atomic.Uint64 // and how many numbers the peer used on them meanwhile (Arrived)

	nGensSealed    atomic.Uint64 // egress generations closed with repairs
	nSourcesSealed atomic.Uint64 // the sources in them
	nRepairsMade   atomic.Uint64 // the repairs generated for them

	sendSeq atomic.Uint32 // monotonic per-link DATA send-order number, for receive-side resequencing

	pq *pqState // the post-quantum exchange; nil on a session whose ends did not both announce it
}

// New builds a Link over an established session.
func New(sess *crypto.Session, win sizing.Window, maxWire int, policy sizing.Policy) (*Link, error) {
	if sess == nil {
		return nil, fmt.Errorf("link: session is required")
	}
	p := sizing.Params{
		Overhead: crypto.Overhead,
		DataHdr:  frame.DataHdr,
		FragHdr:  frame.FragHdr,
		MaxWire:  maxWire,
		Win:      win,
		Policy:   policy,
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	l := &Link{sess: sess, p: p, baseMaxWire: maxWire, re: frame.NewReassembler(0), epoch: time.Now()}
	for i := range l.paths {
		// One clock zero for every path: their one-way delays are compared (choose).
		l.paths[i] = &pathState{est: cc.NewAt(l.epoch)}
		l.paths[i].est.Sizes(maxWire)
	}
	l.ps.init()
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
	if redundancy < 0 {
		redundancy = 0
	} else if redundancy > maxGen {
		redundancy = maxGen
	}
	l.pmu.Lock()
	l.fecOn = true
	l.p.Overhead = crypto.Overhead + frame.FecDataHdr
	l.p.MaxWire = l.baseMaxWire - fecMTUReserve
	l.pmu.Unlock()

	l.mu.Lock()
	l.enc = fec.NewEncoder()
	l.dec = fec.NewDecoder(0)
	l.maxGen = maxGen
	l.redundancy = redundancy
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
		cfg.Settle = 50 * time.Millisecond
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

// EnableObfs reserves overhead bytes for the outer obfuscation layer so that the
// sized wire datagram still dodges the window once the obfuscator prepends its
// nonce. Call after EnableFEC (it adds to the current overhead).
func (l *Link) EnableObfs(overhead int) {
	l.pmu.Lock()
	l.obfsOverhead = overhead
	l.p.Overhead += overhead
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
// preserving the FEC overhead/MTU adjustments.
func (l *Link) SetWindow(win sizing.Window, maxWire int) error {
	l.pmu.Lock()
	defer l.pmu.Unlock()
	baseMaxWire := l.baseMaxWire
	if maxWire > 0 {
		baseMaxWire = maxWire
	}
	np := l.p
	np.Win = win
	np.MaxWire = baseMaxWire
	if l.fecOn {
		np.MaxWire -= fecMTUReserve
	}
	if err := np.Validate(); err != nil {
		return err
	}
	l.baseMaxWire = baseMaxWire
	for _, p := range l.paths {
		if p != nil {
			p.est.Sizes(baseMaxWire)
		}
	}
	l.p = np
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
	l.redundancy = n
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
	switch frame.Type(pl[0]) {
	case frame.TypeData, frame.TypeFrag, frame.TypeFecData, frame.TypeFecRepair, frame.TypeStream:
		carries = true
	}
	return l.sealAs(nil, path, pl, flags, traffic, !carries, time.Time{})
}

// sealAs is sealWith for a datagram the caller knows the kind of. filler: it
// goes without there having been anything to send, so the path's rate is
// not measured by it (cc.Estimator.OnSend). It is sealed onto dst: pl may lie
// where it goes (crypto.Session.AppendSealed), and is spent then. now is when
// it goes, or zero: the clock is then read, where that is asked for.
func (l *Link) sealAs(dst []byte, path uint8, pl []byte, flags byte, traffic, filler bool, now time.Time) []byte {
	timed := l.timed.Load()
	if timed && now.IsZero() {
		now = time.Now()
	}
	if traffic {
		if c := &l.ctl; (c.owed.Load()&(1<<path) != 0 || c.due.Load() != 0) && !l.PQPending() {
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
	first := pl[0]
	pl[0] |= flags
	out := l.sess.AppendSealed(dst, path, pl)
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
		return out
	}
	l.paths[path].est.OnSend(binary.BigEndian.Uint64(wire[4:12]), len(wire), now, filler)
	if traffic {
		l.ps.noteSend(path, now)
	}
	if flags&frame.FlagWant != 0 {
		l.asked(path, now)
	}
	return out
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
	if l.ps.watched() {
		l.ps.lastData.Store(time.Now().UnixNano())
	}
	l.pmu.RLock()
	p := l.p
	fecOn := l.fecOn
	l.pmu.RUnlock()

	chunks, err := p.Plan(len(app))
	if err != nil {
		return nil, err
	}
	inners, err := l.buildInners(app, chunks)
	if err != nil {
		return nil, err
	}
	limit := 0 // the generation's size, when it is not the usual one
	if fecOn {
		l.mu.Lock()
		l.sinceFlush += len(inners)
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
	for _, f := range inners {
		gen, idx := l.enc.AddSource(f)
		out = append(out, l.seal(frame.BuildFecData(gen, uint16(idx), f)))
		// Seal the moment the generation is full, mid-message if need be. A split
		// datagram contributes one source per fragment, so deferring this to the
		// end of the message overfills the generation past maxGen and emits source
		// indices (and a repair K) larger than the generation size the peer's
		// decoder expects. Fragments may straddle generations; the reassembler
		// tolerates that, and each fragment stays protected either way.
		if l.enc.Pending() >= limit {
			out = append(out, l.dispatchRepairsLocked(l.closeGenLocked(), p.Win)...)
		}
	}
	l.mu.Unlock()
	return out, nil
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

// SetHandshakeRTT notes the round trip the handshake that made the session
// took; HandshakeRTT gives it back, 0 at the end that answered. It is the
// one round trip a session knows of when it measures none (MinRTT needs the
// acknowledgements of -cc or the measurements).
func (l *Link) SetHandshakeRTT(d time.Duration) {
	l.hsRTT.Store(int64(d))
	l.paths[0].est.Seed(d) // the path the handshake took: what is sent first goes by its round trip
}

// HandshakeRTT is the round trip of the session's handshake, if this end made it.
func (l *Link) HandshakeRTT() time.Duration { return time.Duration(l.hsRTT.Load()) }

// streamParams is the sizing for a STREAM frame: never coded for FEC, so the
// whole datagram the path takes is its own.
func (l *Link) streamParams() sizing.Params {
	l.pmu.RLock()
	p := l.p
	p.MaxWire = l.baseMaxWire
	p.Overhead = crypto.Overhead + l.obfsOverhead // not the FEC wrapper's
	l.pmu.RUnlock()
	p.DataHdr = frame.StreamHdr
	return p
}

// StreamOverhead is what the datagram of a stream-layer packet adds to it.
func (l *Link) StreamOverhead() int {
	p := l.streamParams()
	return p.Overhead + frame.StreamHdr
}

// MaxStreamPayload is the largest stream-layer packet one datagram carries:
// up to the path's MTU, or below the forbidden window when the window reaches it.
func (l *Link) MaxStreamPayload() int {
	p := l.streamParams()
	top := p.MaxWire
	if p.Win.Hi >= p.Win.Lo && p.Win.Hi > 0 && p.Win.Hi >= top {
		top = p.Win.Lo - 1
	}
	if l.ctl.owed.Load() != 0 {
		top -= 2 + frame.AckLen + 2 // a report is owed: the packet leaves it room behind
	}
	return top - p.Overhead - frame.StreamHdr
}

// EncodeStream seals one stream-layer packet as a single datagram, its size
// clear of the forbidden window. It bypasses FEC and the resequencing of
// application datagrams: the stream layer repairs and orders its own.
// filler: the packet has nothing in it that was waiting to be sent.
func (l *Link) EncodeStream(token uint32, pkt []byte, filler bool) ([]byte, error) {
	return l.AppendStream(nil, token, pkt, filler, time.Now())
}

// AppendStream is EncodeStream onto dst, of a packet that goes at now: where
// dst has the room, the packet is built and sealed there, copied once.
func (l *Link) AppendStream(dst []byte, token uint32, pkt []byte, filler bool, now time.Time) ([]byte, error) {
	if l.PQPending() {
		return nil, ErrNotReady
	}
	p := l.streamParams()
	chunks, err := p.Plan(len(pkt))
	if err != nil {
		return nil, err
	}
	if len(chunks) != 1 || chunks[0].Frag {
		return nil, fmt.Errorf("link: stream packet of %d B does not fit one datagram", len(pkt))
	}
	at := len(dst) + crypto.HeaderSize
	dst = slices.Grow(dst, crypto.Overhead+max(chunks[0].PadTo, frame.StreamHdr+len(pkt)))
	f, err := frame.AppendStream(dst[:at], token, pkt, chunks[0].PadTo)
	if err != nil {
		return nil, err
	}
	if l.ps.watched() {
		l.ps.lastData.Store(now.UnixNano())
	}
	return l.sealAs(dst, l.ps.pickSteady(), f[at:], 0, true, filler, now), nil
}

// buildInners turns sizing chunks into inner DATA/FRAG frames.
func (l *Link) buildInners(app []byte, chunks []sizing.Chunk) ([][]byte, error) {
	seq := l.sendSeq.Add(1) - 1 // 0-based per-link application datagram sequence
	if len(chunks) == 1 && !chunks[0].Frag {
		f, err := frame.BuildData(app, seq, chunks[0].PadTo)
		if err != nil {
			return nil, err
		}
		return [][]byte{f}, nil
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
		out = append(out, f)
	}
	return out, nil
}

// Flush emits repair symbols for the partially-filled generation (called on a
// timer so latency-sensitive flows don't wait for a generation to fill).
func (l *Link) Flush() [][]byte {
	l.pmu.RLock()
	fecOn := l.fecOn
	win := l.p.Win
	l.pmu.RUnlock()
	if !fecOn {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.perFlush += (float64(l.sinceFlush) - l.perFlush) / 4 // over the last few intervals
	l.sinceFlush = 0
	if l.harqOn {
		l.enc.Expire() // let go of sources no request can still use, traffic or not
	}
	var out [][]byte
	if l.enc.Pending() > 0 {
		out = append(out, l.dispatchRepairsLocked(l.closeGenLocked(), win)...)
	}
	return out
}

// closeGenLocked closes the open generation and returns its repair symbols (not
// yet sealed). Caller must hold l.mu.
func (l *Link) closeGenLocked() []repairItem {
	k := l.enc.Pending()
	metas, coded := l.enc.Seal(l.redundancy)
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
		items[i] = repairItem{gen: m.Gen, k: m.K, e: m.E, seed: m.Seed, coded: coded[i]}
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
	base := l.baseMaxWire
	obfsOv := l.obfsOverhead
	l.pmu.RUnlock()
	rp := sizing.Params{
		Overhead: crypto.Overhead + obfsOv,
		DataHdr:  frame.FecRepairHdr,
		FragHdr:  frame.FecRepairHdr,
		MaxWire:  base,
		Win:      win,
		Policy:   sizing.PadUp,
	}
	padTo := frame.FecRepairHdr + int(it.e)
	if plan, err := rp.Plan(int(it.e)); err == nil && len(plan) == 1 {
		padTo = plan[0].PadTo
	}
	return l.seal(frame.BuildFecRepair(it.gen, it.k, it.e, it.seed, it.coded, padTo))
}

// EncodeProbe seals a PROBE padded so that, after the outer obfuscation layer
// adds its nonce, the datagram is exactly targetWire bytes as the on-path filter
// sees it.
func (l *Link) EncodeProbe(gen uint32, targetWire int) ([]byte, error) {
	if targetWire > 0xFFFF {
		targetWire = 0xFFFF
	}
	l.pmu.RLock()
	obfsOv := l.obfsOverhead
	l.pmu.RUnlock()
	plain := targetWire - crypto.Overhead - obfsOv
	if plain < 0 {
		return nil, fmt.Errorf("link: probe target %d below overhead %d", targetWire, crypto.Overhead+obfsOv)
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
		if len(metas) == 0 {
			continue // its k+8 repairs are already out
		}
		l.answered[e.Gen] = int(e.Try) + 1
		l.harqTokens -= float64(len(metas))
		l.nAnswered.Add(uint64(len(metas)))
		for i, m := range metas {
			out = append(out, l.sealRepairLocked(repairItem{gen: m.Gen, k: m.K, e: m.E, seed: m.Seed, coded: coded[i]}, win))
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

// NackScan asks the peer for fresh repairs for the generations this end still
// cannot decode, and returns the sealed NACK datagrams to send: none while HARQ is
// off here or the peer has not said it answers. A generation is asked for once a
// later one has begun arriving, or once it has been quiet for Settle. Each try
// goes out twice, a moment apart, so a lost NACK does not cost a try, and the next
// try waits about two round trips for the answer.
func (l *Link) NackScan() [][]byte {
	if !l.harqOn || !l.peerHARQ.Load() {
		return nil
	}
	now := time.Now()
	wait := 2 * l.slowestRTT()
	if wait < harqMinWait {
		wait = harqMinWait
	}
	var entries []frame.NackEntry
	l.decodeMu.Lock()
	l.dec.Expire()
	short := l.dec.Shortfalls(nackScanMax)
	newest, _ := l.dec.Newest()
	live := make(map[uint32]struct{}, len(short))
	for _, s := range short {
		live[s.Gen] = struct{}{}
		if newest-s.Gen < 2 && (s.Unseen || s.Idle < l.harq.Settle) {
			continue // may still be arriving, or its repairs are still in flight
		}
		st := l.nacks[s.Gen]
		switch {
		case st.sent == 1 && now.Sub(st.last) < harqCopyGap:
			continue // the second copy follows a moment later
		case st.sent >= 2 && now.Sub(st.last) < wait:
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
	win, base, obfsOv := l.p.Win, l.baseMaxWire, l.obfsOverhead
	l.pmu.RUnlock()
	payload := frame.NackEntryLen * len(entries)
	rp := sizing.Params{
		Overhead: crypto.Overhead + obfsOv,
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
	if l.pq != nil {
		// On a session that does the post-quantum exchange, its frames are all that
		// the first keys carry and the first keys are all that carry them.
		isKEM := perr == nil && f.Type == frame.TypeKEM
		if isKEM != !pk.Upgraded {
			return nil, pk, ErrFirstKeys
		}
		if isKEM {
			if reply := l.pqHandle(f); len(reply) > 0 {
				return []Event{{Type: EventReply, Reply: reply}}, pk, nil
			}
			return nil, pk, nil
		}
		l.pq.confirm()
	}
	if len(wire) >= 12 { // record delivery for the ACKs we send back to the peer
		ctr := binary.BigEndian.Uint64(wire[4:12])
		traffic := false
		if perr == nil {
			switch f.Type {
			case frame.TypeData, frame.TypeFrag, frame.TypeFecData, frame.TypeFecRepair, frame.TypeStream:
				traffic = true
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
			pk.newest = true
		}
		p.pkts++
		p.bytes += uint64(len(wire))
		// A report is owed, under the lock one is made under so that neither
		// loses the other's: to an end that asks now, and to one that wants
		// them every so often, when that long has passed. Not for a
		// datagram of fields and no frame, which is what carries a report
		// when nothing else goes. A keepalive is a frame, and counts: it is
		// how a path with no traffic on it is measured.
		if every := l.ctl.every.Load(); want ||
			every > 0 && perr == nil && f.Type != frame.TypeNone && now.Sub(p.toldAt) >= time.Duration(every) {
			l.ctl.owed.Or(1 << pk.Path)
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
			l.ps.lastData.Store(now.UnixNano())
		}
	}
	if perr != nil {
		return nil, pk, perr
	}
	evs := l.route(room, f)
	if len(fields) > 0 || want {
		more, fresh, repeat := l.told(fields, pk.Path, now, f.Type != frame.TypeStream)
		evs = append(evs, more...)
		if want || fresh || repeat && f.Type == frame.TypeNone {
			// Asked, or told something new: answered at once, not when
			// something next goes, so that the end that told learns how
			// long a naming takes. What it had been told already, and
			// is told again behind every datagram until its naming gets
			// there, is named with what next goes -- unless it came by
			// itself, from an end with nothing going.
			evs = append(evs, Event{Type: EventAnswer, Path: pk.Path})
		}
	}
	return evs, pk, nil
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
		if f.Keep == frame.KeepMoved {
			ev.Token = f.Token
		}
		return []Event{ev}
	case frame.TypeStream:
		return append(room, Event{Type: EventStream, Data: f.Data, Token: f.Token})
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
	if err != nil {
		return nil
	}
	return l.routeData(f)
}

// Keepalive returns a keepalive: a datagram of nothing, which asks what has
// arrived on its path and so is answered. It carries whatever is due to be
// told as well.
func (l *Link) Keepalive() []byte { return l.KeepaliveOn(l.ps.pick()) }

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
	return l.sealWith(path, []byte{byte(frame.TypeKeepalive)}, frame.FlagWant, true)
}
