// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/mesh"
)

// Peer is a credential of its own for one client of a server, beside or instead
// of the shared Config.PSK. A server that serves several clients over one TUN
// (hub mode) routes replies by inner address, and with only a shared key any
// client can send from another's address and so take over its replies -- one
// packet does it, for good. A peer's key says who the client is, and AllowedIPs
// which inner addresses are its own: the server takes inner packets from a peer
// only from those addresses, and from nobody else from them. Clients need no
// change; each simply uses its own password.
type Peer struct {
	// Name identifies the client in logs. Peers with the same name are the same
	// client under more than one key, and may hold the same addresses.
	Name string
	PSK  []byte
	// AllowedIPs are the inner (tunnel) source addresses this client may use in
	// hub mode. Empty: any address no peer holds, as for the shared key.
	AllowedIPs []netip.Prefix
	// Refuse, if set, turns the key into a tripwire: a handshake under it gets no
	// answer, and the reason is logged. For telling an operator that a client
	// still uses a credential the server no longer takes.
	Refuse string
	// StreamsOnly says, as it must be said, that the client has no inner
	// address: its inner packets are refused, and it is served streams alone
	// (Config.Streams).
	StreamsOnly bool

	node mesh.ID // the key is a node's (Mesh)
}

// MaxClients is how many clients with keys of their own a server takes, and
// maxPeers the keys that makes with the shared one. A datagram that
// authenticates under none of them is tried under each; what that may cost the
// server in all is bounded by trialGate.
const (
	MaxClients = 64
	maxPeers   = MaxClients + 1
)

// serverKey is one key a server accepts, and what a session under it may do.
type serverKey struct {
	name    string         // "" for the shared key
	psk     []byte         // the key itself
	allowed []netip.Prefix // inner addresses the key is bound to; nil: any not held by a peer
	refuse  string         // non-empty: handshakes under this key are refused, with this reason
	streams bool           // streams only: no inner address, and no inner packet taken
	node    mesh.ID        // a node's
	at      int            // its place in the ring

	// What wraps a client's packets under this key, as the client has it
	// (worn.shaper), and those of a session with short headers.
	long, short shapers

	// Since when the key is taken, whether it no longer is (a reload took
	// its client away: users.go), and the bytes its sessions that have
	// ended sent and received.
	since   time.Time
	removed atomic.Bool
	in, out atomic.Uint64
}

// keyring is every key a server accepts: the shared Config.PSK, if there is one,
// then the peers'. A handshake authenticates under exactly one.
type keyring struct {
	// The keys in the places the responder knows them by: a key keeps its
	// place for the life of the ring, one given up stays there removed, and
	// those added come after (update).
	keys     atomic.Pointer[[]*serverKey]
	resp     *crypto.Responder
	look     *mimic.Server                  // the looks' handshakes, under the same keys
	reserved atomic.Pointer[[]netip.Prefix] // every address some peer holds
	mu       sync.Mutex                     // serializes updates

	refused eventLog // handshakes under a refused key
	unowned eventLog // inner packets from addresses the sender does not hold

	gate   trialGate // bounds the time spent trying keys on what authenticates under none
	failed eventLog  // handshakes that did not complete
}

// trialGate bounds the time a server spends trying its keys on datagrams that
// turn out to authenticate under none of them. A datagram from an address the
// server has no session with says nothing about which key it was made under, so
// every key is tried, and anyone can send such datagrams: with a hundred keys
// each costs a tenth of a millisecond, and a few megabits of them a whole core,
// taken from the sessions that are up. (Answering only after the sender proved
// its address, as WireGuard's cookies do, is not open to a server that must stay
// silent to probes.)
//
// The time such trials may take is a budget: trialBudget per second, refilled
// continuously, holding at most one second's worth. While it is spent, datagrams
// that would need the trial are dropped untried. One from an address the server
// already knows the key for needs no trial of every key, and is never dropped.
type trialGate struct {
	mu     sync.Mutex
	credit time.Duration
	at     time.Time
}

// trialBudget is the share of each second that may go into failed key trials: a
// tenth of one core, which leaves a one-core server nine tenths for its sessions.
const trialBudget = 100 * time.Millisecond

// open reports whether a trial may be made at now.
func (g *trialGate) open(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refill(now)
	return g.credit > 0
}

// spent records that a trial which authenticated nothing took d.
func (g *trialGate) spent(d time.Duration, now time.Time) {
	g.mu.Lock()
	g.refill(now)
	g.credit -= d
	g.mu.Unlock()
}

func (g *trialGate) refill(now time.Time) {
	if g.at.IsZero() {
		g.credit = trialBudget
	} else if dt := now.Sub(g.at); dt > 0 {
		g.credit += time.Duration(float64(dt) * float64(trialBudget) / float64(time.Second))
		if g.credit > trialBudget {
			g.credit = trialBudget
		}
	}
	g.at = now
}

// errBusy is a handshake dropped untried: see trialGate.
var errBusy = errors.New("relay: over the time allowed for unauthenticated handshakes; not tried")

// A dress is what a client's datagrams go under. It is the client's to choose:
// the server knows it by the first four bytes inside (unwrap), and answers in
// the same.
type dress uint8

const (
	bare    dress = iota // nothing
	veiled               // the obfuscation
	looking              // a look: QUIC packets, or TLS records under TCP headers
)

// worn is what one client's datagrams are under: a key, and a dress; short, in the form
// it has for the packets of a session with short headers (crypto.Cap312).
type worn struct {
	key   *serverKey
	as    dress
	short bool
}

// shapers is what wraps a client's datagrams under one key: the obfuscation, and the
// obfuscation under TCP headers; a look, and a look under TCP headers.
type shapers struct{ veil, veilTCP, quic, recs wireShaper }

// newServerKey is the key of a client, or the shared one (name ""), at its
// place in the ring.
func newServerKey(cfg Config, p Peer, at int) *serverKey {
	sk := &serverKey{name: p.Name, psk: p.PSK, refuse: p.Refuse, streams: p.StreamsOnly, node: p.node, since: time.Now(), at: at,
		long: shapers{quic: mimic.NewDataShaper(p.PSK, false), recs: mimic.NewRecordShaper(p.PSK)}}
	cfg.Transport = "udp"
	sk.long.veil = obfs.New(p.PSK, cfg.obfsMode())
	cfg.Transport = "faketcp"
	sk.long.veilTCP = obfs.New(p.PSK, cfg.obfsMode())
	sk.short = shapers{shorter(sk.long.veil), shorter(sk.long.veilTCP), shorter(sk.long.quic), shorter(sk.long.recs)}
	if len(p.AllowedIPs) > 0 {
		sk.allowed = append([]netip.Prefix(nil), p.AllowedIPs...)
	}
	return sk
}

// shaper is what wraps the datagrams w is said of, under TCP headers or not.
func (w worn) shaper(underTCP bool) wireShaper {
	if w.as == bare {
		return unwrapped{}
	}
	of := &w.key.long
	if w.short {
		of = &w.key.short
	}
	switch {
	case w.as == veiled && underTCP:
		return of.veilTCP
	case w.as == veiled:
		return of.veil
	case underTCP:
		return of.recs
	}
	return of.quic
}

// unwrapped is the shaper of a client that wraps nothing.
type unwrapped struct{}

func (unwrapped) Overhead() int                       { return 0 }
func (unwrapped) Wrap(pkt []byte) []byte              { return pkt }
func (unwrapped) WrapIn(b []byte, at int) []byte      { return b[at:] }
func (unwrapped) UnwrapIn(pkt []byte) ([]byte, error) { return pkt, nil }
func (unwrapped) PeekSID(pkt []byte) (sid uint32, ok bool) {
	if len(pkt) < 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(pkt), true
}

// wearing is a server's c for a client in d.
func (c Config) wearing(d dress) Config {
	if c.Obfs, c.Look = d == veiled, ""; d == looking {
		c.Look = "quic"
	}
	return c
}

func newKeyring(cfg Config) *keyring {
	k := &keyring{}
	var keys []*serverKey
	if len(cfg.PSK) > 0 || len(cfg.Peers) == 0 {
		keys = append(keys, newServerKey(cfg, Peer{PSK: cfg.PSK}, 0))
	}
	for _, p := range cfg.Peers {
		keys = append(keys, newServerKey(cfg, p, len(keys)))
	}
	k.keys.Store(&keys)
	k.reserve(keys)
	psks := keyPSKs(keys)
	k.resp = crypto.NewMultiResponder(psks)
	caps := cfg.announced(crypto.Capabilities)
	if !cfg.Streams {
		caps &^= crypto.CapStream | crypto.CapDatagram | crypto.CapDatagramPacket | crypto.Cap310 | crypto.CapWaits // a server takes streams only when told to
	}
	if cfg.ClientToClient {
		caps &^= crypto.CapBack // others may have something for a client that is at rest
	}
	k.resp.Announce(caps)
	k.look = mimic.NewServer(psks, mimic.DefaultShape)
	k.look.Responder().Announce(caps)
	return k
}

// list is the ring's keys, in their places.
func (k *keyring) list() []*serverKey { return *k.keys.Load() }

// having is the key that is psk, nil if the ring has none.
func (k *keyring) having(psk []byte) *serverKey {
	for _, sk := range k.list() {
		if !sk.removed.Load() && sk.refuse == "" && bytes.Equal(sk.psk, psk) {
			return sk
		}
	}
	return nil
}

// keyPSKs is what the responder is given of keys: each in its place, nil for
// one removed.
func keyPSKs(keys []*serverKey) [][]byte {
	psks := make([][]byte, len(keys))
	for i, sk := range keys {
		if !sk.removed.Load() {
			psks[i] = sk.psk
		}
	}
	return psks
}

// reserve notes every address some key that is taken holds.
func (k *keyring) reserve(keys []*serverKey) {
	var held []netip.Prefix
	for _, sk := range keys {
		if !sk.removed.Load() {
			held = append(held, sk.allowed...)
		}
	}
	k.reserved.Store(&held)
}

// accept completes a handshake-init under one of the ring's keys (only >= 0: that
// key alone) and returns the key it was made under. A handshake under a refused
// key is reported as a failure, after logging why.
func (k *keyring) accept(cfg Config, pkt []byte, only int, from *net.UDPAddr) (resp [][]byte, sess *crypto.Session, key *serverKey, err error) {
	start := time.Now()
	if only < 0 && !k.gate.open(start) {
		return nil, nil, nil, errBusy
	}
	resp, sess, i, err := k.resp.AcceptKey(pkt, only, placeAt(from).Addr())
	if only < 0 && errors.Is(err, crypto.ErrAuth) {
		k.gate.spent(time.Since(start), time.Now())
	}
	if err != nil {
		// A response beside the error is for a peer that authenticated, and has its answer
		// already but for a piece of it (crypto.ErrMore) or cannot be served (no protocol
		// version in common): it is sent, so that the peer learns why -- unless its key is
		// one this server refuses in silence.
		if keys := k.list(); (resp != nil || errors.Is(err, crypto.ErrMore)) && keys[i].refuse == "" && !keys[i].removed.Load() {
			return resp, nil, keys[i], err
		}
		return nil, nil, nil, err
	}
	key = k.list()[i]
	if key.removed.Load() {
		return nil, nil, nil, crypto.ErrAuth // taken away between the responder's look and this one: as a key it never had
	}
	if key.refuse != "" {
		k.noteRefused(cfg, key, from)
		return nil, nil, nil, fmt.Errorf("relay: handshake under a refused key (%s)", key.who())
	}
	return resp, sess, key, nil
}

// noteRefused logs a handshake under a key this server refuses, no more than
// every so often.
func (k *keyring) noteRefused(cfg Config, key *serverKey, from fmt.Stringer) {
	if n, due := k.refused.count(time.Now()); due {
		cfg.logf("refused %d handshake(s), the latest from %v as %s: %s", n, from, key.who(), key.refuse)
	}
}

func (sk *serverKey) who() string {
	if sk.name == "" {
		return "the shared key"
	}
	return fmt.Sprintf("peer %q", sk.name)
}

// admit reports whether a session under key may send the inner packet pkt in hub
// mode: a peer bound to addresses only from those, and anyone else only from an
// address no peer holds. With no addresses bound at all, everything passes, as it
// did before there were peers. A nil ring admits everything.
func (k *keyring) admit(cfg Config, key *serverKey, pkt []byte) bool {
	if key != nil && key.streams {
		if n, due := k.unowned.count(time.Now()); due {
			cfg.logf("dropped %d inner packet(s) of a client served streams only, the latest from %s", n, key.who())
		}
		return false
	}
	if k == nil || len(*k.reserved.Load()) == 0 {
		return true
	}
	src, _, ok := innerIPs(pkt)
	if ok {
		ok = k.mayHold(key, src)
	} else {
		ok = key.allowed == nil // a bound peer sends only what can be checked
	}
	// What a TUN says unprompted from its link-local address is not an attempt on
	// anyone's address: drop it without a word.
	if !ok && src.IsValid() && !src.IsLinkLocalUnicast() && !src.IsUnspecified() {
		if n, due := k.unowned.count(time.Now()); due {
			cfg.logf("dropped %d inner packet(s) sent from an address the sender does not hold, the latest from %s as %v", n, key.who(), src)
		}
	}
	return ok
}

// mayHold reports whether a session under key may have inner address a: a
// peer bound to addresses only those, and anyone else only one no peer holds.
func (k *keyring) mayHold(key *serverKey, a netip.Addr) bool {
	if key != nil && key.streams {
		return false
	}
	if k == nil {
		return true
	}
	held := *k.reserved.Load()
	if len(held) == 0 {
		return true
	}
	if key.allowed != nil {
		return containsAddr(key.allowed, a)
	}
	return !containsAddr(held, a)
}

// taken is what a server takes of a client's word for the inner addresses it
// holds: those its key may have. Networks wider than an address are not
// taken yet.
func (k *keyring) taken(cfg Config, key *serverKey, said []netip.Prefix) (word []netip.Addr) {
	for _, p := range said {
		if !p.IsSingleIP() || len(word) == maxInnerAddrs {
			continue
		}
		if !k.mayHold(key, p.Addr()) {
			if n, due := k.unowned.count(time.Now()); due {
				cfg.logf("%d inner address(es) declared or sent from that the sender does not hold, the latest by %s: %v", n, key.who(), p.Addr())
			}
			continue
		}
		word = append(word, p.Addr())
	}
	return word
}

func containsAddr(prefixes []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// validatePeers checks Config.Peers against each other and the shared key.
func (c Config) validatePeers() error {
	clients := 0
	for _, p := range c.Peers { // the nodes of a network are its map's to count
		if p.node == (mesh.ID{}) {
			clients++
		}
	}
	if clients > maxPeers {
		return fmt.Errorf("relay config: %d peers, at most %d", clients, maxPeers)
	}
	for i, p := range c.Peers {
		if len(p.PSK) != crypto.PSKSize {
			return fmt.Errorf("relay config: peer %q: PSK must be %d bytes, got %d", p.Name, crypto.PSKSize, len(p.PSK))
		}
		if p.StreamsOnly && len(p.AllowedIPs) > 0 {
			return fmt.Errorf("relay config: peer %q is served streams only and holds inner addresses", p.Name)
		}
		if p.StreamsOnly && !c.Streams && p.node == (mesh.ID{}) {
			return fmt.Errorf("relay config: peer %q is served streams only, and the server takes no streams: it could do nothing", p.Name)
		}
		if bytes.Equal(p.PSK, c.PSK) {
			return fmt.Errorf("relay config: peer %q has the shared key", p.Name)
		}
		for _, pfx := range p.AllowedIPs {
			if !pfx.IsValid() || pfx != pfx.Masked() {
				return fmt.Errorf("relay config: peer %q: %v is not a valid prefix", p.Name, pfx)
			}
		}
		for _, q := range c.Peers[:i] {
			if bytes.Equal(p.PSK, q.PSK) {
				return fmt.Errorf("relay config: peers %q and %q have the same key", q.Name, p.Name)
			}
			if p.Name == q.Name {
				continue // one client under two keys
			}
			for _, a := range p.AllowedIPs {
				for _, b := range q.AllowedIPs {
					if a.Overlaps(b) {
						return fmt.Errorf("relay config: peers %q and %q both hold %v", q.Name, p.Name, a)
					}
				}
			}
		}
	}
	return nil
}

// eventLog counts events and says, at most every ten seconds, that a line about
// them is due and how many it covers.
type eventLog struct {
	mu   sync.Mutex
	n    uint64
	last time.Time
}

func (e *eventLog) count(now time.Time) (n uint64, due bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.n++
	if now.Sub(e.last) < 10*time.Second {
		return 0, false
	}
	n, e.n, e.last = e.n, 0, now
	return n, true
}
