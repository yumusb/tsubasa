// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/due"
)

// A flight this server does not answer is carried to the real site instead, by a ProbeRelay:
// whoever sent it talks to the site. The relay keeps to the limit RFC 9000 section 8.1 sets a
// server for an address it has not validated, three times what the prober has sent, as the
// site's own server would. That bounds reflection and does not prevent it.
//
// The limit ends as a QUIC server's does, when the address is validated. The relay has no keys of
// the site's, and uses the section's other ground: the prober sends a packet to a connection ID
// that the site chose, of at least 64 bits, which the site sent to the prober's address and
// nowhere else. Without this a relayed download never finishes, and a prober that fetches a page
// learns that this is no ordinary server. An ID that the prober had itself used before the site
// sent it validates nothing: a Version Negotiation packet's is the common case.

// amplificationFactor is RFC 9000's three.
const amplificationFactor = 3

// The relay's defaults. A flow with no datagram either way for probeIdle ends;
// there are at most probeMaxFlows at once; a flow holds at most probeMaxHeld bytes
// that are waiting for room.
const (
	probeIdle     = 30 * time.Second
	probeMaxFlows = 1024
	probeMaxHeld  = 64 << 10
	// probeMaxReadErrors is how many errors in a row a flow's socket may report
	// before the flow ends.
	probeMaxReadErrors = 16
)

// ErrTooManyProbes is a new prober the relay has no flow left for.
var ErrTooManyProbes = errors.New("mimic: the probe relay has as many flows as it allows")

// ErrProbeRelayClosed is a datagram offered to a relay that has been closed.
var ErrProbeRelayClosed = errors.New("mimic: the probe relay is closed")

// minValidatingCID is the shortest connection ID whose use validates an address:
// RFC 9000 section 8.1 asks for 64 bits of entropy.
const minValidatingCID = 8

// probeMaxCIDs is how many connection IDs a flow remembers of each side before
// its address is validated. A prober that uses more of its own than this is not
// validated at all: the relay could no longer tell its IDs from the site's.
const probeMaxCIDs = 4

// amplification is the limit on one address: what is sent to it may not exceed
// the factor times what it has sent.
type amplification struct {
	received, sent uint64
}

func (a *amplification) receive(n int) { a.received += uint64(n) }

// room is how many more bytes may be sent to the address.
func (a *amplification) room() uint64 {
	limit := amplificationFactor * a.received
	if a.sent >= limit {
		return 0
	}
	return limit - a.sent
}

// sendTo accounts for n bytes sent to the address, if they fit, and reports
// whether they did.
func (a *amplification) sendTo(n int) bool {
	if uint64(n) > a.room() {
		return false
	}
	a.sent += uint64(n)
	return true
}

// ProbeConn is the relay's socket to the site. Each prober has one of its own,
// so that what the site sends back is for that prober alone.
type ProbeConn interface {
	Write(b []byte) (int, error)
	Read(b []byte) (int, error)
	Close() error
}

// ProbeRelayConfig says where flights go and how the relay reaches the network.
type ProbeRelayConfig struct {
	Target   netip.AddrPort                                 // the real site; the relay sends nowhere else
	Send     func(to netip.AddrPort, b []byte) error        // the server's own socket, towards a prober
	Dial     func(target netip.AddrPort) (ProbeConn, error) // nil: a UDP socket
	Idle     time.Duration                                  // a flow with no datagram either way for this long ends; zero is probeIdle
	MaxFlows int                                            // flows at once; zero is probeMaxFlows
	Now      func() time.Time                               // nil is time.Now
}

// ProbeRelayStats counts what a relay has done.
type ProbeRelayStats struct {
	Flows      int    // flows opened
	Refused    int    // new probers refused for lack of a flow
	Sent       uint64 // bytes sent to probers from the site
	Held       int    // datagrams from the site held for lack of room
	Validated  int    // probers whose address was validated, and the limit on them ended
	Dropped    int    // datagrams from the site dropped, because the held bytes were full
	SendErrors int    // sends to probers that the network refused
	SiteErrors int    // datagrams to or from the site that the network refused: each is lost, its flow goes on
}

// ProbeRelay carries the flights a server does not answer to the real site, with
// one flow (and one socket to the site) per prober.
type ProbeRelay struct {
	cfg    ProbeRelayConfig
	mu     sync.Mutex
	flows  map[netip.AddrPort]*probeFlow
	closed bool
	stats  ProbeRelayStats
	idle   due.Timer
}

// probeFlow is one prober's flow. Its fields other than client and conn are
// guarded by the relay's mutex.
type probeFlow struct {
	client    netip.AddrPort
	conn      ProbeConn
	amp       amplification
	held      [][]byte
	heldBytes int
	last      time.Time
	// Until the address is validated: the connection IDs the site chose, and the
	// ones the prober sent to before the site had answered with them.
	validated bool
	siteCIDs  [][]byte
	ownCIDs   [][]byte
	tooMany   bool // the prober used more IDs of its own than are remembered
}

// longHeaderCIDs reads the two connection IDs of a long-header packet at the
// start of a datagram.
func longHeaderCIDs(b []byte) (dcid, scid []byte, ok bool) {
	if len(b) < 7 || b[0]&0x80 == 0 {
		return nil, nil, false
	}
	n := int(b[5])
	if len(b) < 6+n+1 {
		return nil, nil, false
	}
	dcid = b[6 : 6+n]
	m := int(b[6+n])
	if len(b) < 7+n+m {
		return nil, nil, false
	}
	return dcid, b[7+n : 7+n+m], true
}

func hasCID(set [][]byte, c []byte) bool {
	for _, x := range set {
		if bytes.Equal(x, c) {
			return true
		}
	}
	return false
}

// fromProber looks at a datagram of a prober not yet validated: whether it is
// sent to a connection ID the site chose, which validates the address, and
// otherwise which ID of its own choosing the prober used.
func (f *probeFlow) fromProber(b []byte) (validates bool) {
	if len(b) == 0 {
		return false
	}
	if b[0]&0x80 == 0 { // a short header: the destination ID follows the first byte, its length known only to the two ends
		for _, c := range f.siteCIDs {
			if len(b) > len(c) && bytes.Equal(b[1:1+len(c)], c) {
				return true
			}
		}
		return false
	}
	dcid, _, ok := longHeaderCIDs(b)
	if !ok {
		return false
	}
	if hasCID(f.siteCIDs, dcid) {
		return true
	}
	if !hasCID(f.ownCIDs, dcid) {
		if len(f.ownCIDs) >= probeMaxCIDs {
			f.tooMany = true
			return false
		}
		f.ownCIDs = append(f.ownCIDs, append([]byte(nil), dcid...))
	}
	return false
}

// fromSite notes the connection ID the site chose, from a long-header packet it
// sent the prober.
func (f *probeFlow) fromSite(b []byte) {
	_, scid, ok := longHeaderCIDs(b)
	if !ok || len(scid) < minValidatingCID || f.tooMany {
		return // a short ID proves too little
	}
	// An ID the prober used first is not the site's choice: a Version Negotiation
	// packet, for one, carries the prober's own.
	if hasCID(f.ownCIDs, scid) || hasCID(f.siteCIDs, scid) || len(f.siteCIDs) >= probeMaxCIDs {
		return
	}
	f.siteCIDs = append(f.siteCIDs, append([]byte(nil), scid...))
}

// NewProbeRelay makes a relay, with the configuration's zero fields given their
// defaults.
func NewProbeRelay(cfg ProbeRelayConfig) (*ProbeRelay, error) {
	if !cfg.Target.IsValid() || cfg.Send == nil {
		return nil, errors.New("mimic: a probe relay needs a target and a send")
	}
	if cfg.Dial == nil {
		cfg.Dial = func(target netip.AddrPort) (ProbeConn, error) {
			return net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(target))
		}
	}
	if cfg.Idle <= 0 {
		cfg.Idle = probeIdle
	}
	if cfg.MaxFlows <= 0 {
		cfg.MaxFlows = probeMaxFlows
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &ProbeRelay{cfg: cfg, flows: make(map[netip.AddrPort]*probeFlow)}, nil
}

// Forward takes a datagram from a prober, at from, that the server did not
// answer, and carries it to the site. What the site sends back reaches the prober
// within the limit; the rest waits, and goes out when the prober's own datagrams
// make room for it.
func (r *ProbeRelay) Forward(from netip.AddrPort, b []byte) error {
	r.mu.Lock()
	f, err := r.flowLocked(from)
	if err != nil {
		r.mu.Unlock()
		return err
	}
	f.amp.receive(len(b))
	f.last = r.cfg.Now()
	if !f.validated && f.fromProber(b) {
		f.validated = true
		f.siteCIDs, f.ownCIDs = nil, nil
		r.stats.Validated++
	}
	out := r.releaseLocked(f)
	conn := f.conn
	r.mu.Unlock()

	r.deliver(from, out)
	if _, err := conn.Write(b); err != nil {
		// The network would not take this datagram (too long for the path to the
		// site, say: a client probing for a larger packet size sends such). It is
		// lost, as it would be on the way to the site itself; the flow is not.
		r.mu.Lock()
		r.stats.SiteErrors++
		r.mu.Unlock()
	}
	return nil
}

// read carries what the site sends on one flow to its prober, within the limit.
func (r *ProbeRelay) read(f *probeFlow) {
	buf := make([]byte, 65535)
	errs := 0
	for {
		n, err := f.conn.Read(buf)
		if err != nil {
			// A connected UDP socket reports here what the network said of a
			// datagram sent earlier: too long for the path, nobody listening. That
			// datagram is lost and the flow goes on. Ending the flow on it left a
			// client that probes for a larger packet size, as browsers do, with a
			// connection that never spoke again.
			r.mu.Lock()
			ended := r.flows[f.client] != f
			if errs++; !ended && errs > probeMaxReadErrors {
				r.endLocked(f.client, f)
				ended = true
			}
			if !ended {
				r.stats.SiteErrors++
			}
			r.mu.Unlock()
			if ended || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		errs = 0
		r.mu.Lock()
		f.last = r.cfg.Now()
		now := r.offerLocked(f, buf[:n])
		r.mu.Unlock()
		if now {
			r.deliver(f.client, [][]byte{buf[:n]})
		}
	}
}

// offerLocked takes a datagram the site sent on f. It reports whether the
// datagram goes out now; otherwise it is held, or dropped when the held bytes are
// full.
func (r *ProbeRelay) offerLocked(f *probeFlow, b []byte) bool {
	if !f.validated {
		f.fromSite(b)
	}
	if f.validated || f.amp.sendTo(len(b)) {
		r.stats.Sent += uint64(len(b))
		return true
	}
	if f.heldBytes+len(b) > probeMaxHeld {
		r.stats.Dropped++
		return false
	}
	f.held = append(f.held, append([]byte(nil), b...))
	f.heldBytes += len(b)
	r.stats.Held++
	return false
}

// releaseLocked takes the held datagrams that now fit within the limit, in the
// order they came.
func (r *ProbeRelay) releaseLocked(f *probeFlow) [][]byte {
	var out [][]byte
	for len(f.held) > 0 && (f.validated || f.amp.sendTo(len(f.held[0]))) {
		d := f.held[0]
		f.held = f.held[1:]
		f.heldBytes -= len(d)
		r.stats.Sent += uint64(len(d))
		out = append(out, d)
	}
	return out
}

// deliver sends datagrams to a prober. It is called without the mutex held.
func (r *ProbeRelay) deliver(to netip.AddrPort, ds [][]byte) {
	for _, d := range ds {
		if err := r.cfg.Send(to, d); err != nil {
			r.mu.Lock()
			r.stats.SendErrors++
			r.mu.Unlock()
		}
	}
}

// flowLocked is the flow of a prober: the one open, or one opened now if there is
// room for it.
func (r *ProbeRelay) flowLocked(from netip.AddrPort) (*probeFlow, error) {
	if r.closed {
		return nil, ErrProbeRelayClosed
	}
	if f, ok := r.flows[from]; ok {
		return f, nil
	}
	if len(r.flows) >= r.cfg.MaxFlows {
		r.sweepLocked()
	}
	if len(r.flows) >= r.cfg.MaxFlows {
		r.stats.Refused++
		return nil, ErrTooManyProbes
	}
	conn, err := r.cfg.Dial(r.cfg.Target)
	if err != nil {
		return nil, err
	}
	f := &probeFlow{client: from, conn: conn, last: r.cfg.Now()}
	r.flows[from] = f
	r.idle.In(r.cfg.Idle, r.Sweep)
	r.stats.Flows++
	go r.read(f)
	return f, nil
}

// sweepLocked ends the flows that have been idle for too long.
func (r *ProbeRelay) sweepLocked() {
	now, first := r.cfg.Now(), r.cfg.Idle // until the first of those left has been
	for addr, f := range r.flows {
		if left := r.cfg.Idle - now.Sub(f.last); left > 0 {
			first = min(first, left)
		} else {
			r.endLocked(addr, f)
		}
	}
	if len(r.flows) > 0 {
		r.idle.In(first, r.Sweep)
	}
}

func (r *ProbeRelay) endLocked(addr netip.AddrPort, f *probeFlow) {
	_ = f.conn.Close()
	delete(r.flows, addr)
}

// Sweep ends the idle flows. The relay does it by itself, when the first has
// been idle for long enough.
func (r *ProbeRelay) Sweep() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sweepLocked()
}

// Close ends every flow, and refuses what comes after.
func (r *ProbeRelay) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.idle.Stop()
	for addr, f := range r.flows {
		r.endLocked(addr, f)
	}
}

// Stats is what the relay has done so far.
func (r *ProbeRelay) Stats() ProbeRelayStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

// Has reports whether an address has a flow: whether it is a prober already,
// whose datagrams go to the site whatever they are.
func (r *ProbeRelay) Has(from netip.AddrPort) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.flows[from]
	return ok
}

// Flows is how many flows are open now.
func (r *ProbeRelay) Flows() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.flows)
}
