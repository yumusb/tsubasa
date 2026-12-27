// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package crypto is tsubasa's session layer: a one-round-trip authenticated key
// exchange followed by an AEAD-sealed data channel. It is built from audited
// standard-library primitives -- X25519 (crypto/ecdh), HKDF-SHA256
// (crypto/hkdf) and AES-256-GCM (crypto/aes + crypto/cipher) -- but for
// AES-256-GCM on processors with wide AES instructions, which is this
// project's own (internal/vaes).
//
// SECURITY NOTE. The hand-written part is only the *choreography* below (which
// public keys get mixed into which HKDF call, the replay window, the handshake
// framing). That is the part most likely to harbour a bug, so it is kept small
// and commented. The shape is deliberately WireGuard-like (ephemeral X25519 for
// forward secrecy, a pre-shared key mixed into the KDF for authentication and
// to resist a weak ephemeral RNG). If you extend it, get the change reviewed --
// do not, for example, derive two directions' keys without the direction label,
// or advance the replay window before the AEAD has authenticated the packet.
//
//	Handshake-Init  (C->S):  0x00000000 | ephC[32] | nonce[12] | GCM_kinit(ts | fields | pad)        128..HSMax
//	Handshake-Resp  (S->C):               ephS[32] | nonce[12] | GCM_kinit(ts | sid | fields | pad)  128..HSMax
//	Data            (both):  sid[4] | counter[8] | GCM_session(frame)                                (overhead 28)
//	Data, Cap312    (both):  sid[4] | counter's first byte and last three | GCM_session(frame)       (overhead 24)
//
// The counter is a key phase, a path and a packet number: see Session.
//
// The sealed part of a handshake datagram runs to the datagram's end: the padding
// is inside it, and a handshake may be longer than 128 bytes; each is sent at a
// length drawn afresh between HSPadTo and HSMax, so that a session does not open
// with two datagrams of one fixed length. After the fixed
// part come optional fields, each type[1] | length[1] | value, ended by a zero
// type -- that is, by the padding. A field of a type this build does not know is
// skipped. Every one has the protocol versions the sender speaks (Init: its
// lowest and highest; Resp: the one chosen) and its capabilities, and where there is
// room a piece of what the post-quantum keys are made of (pieces.go).
package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net/netip"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/vaes"
	"golang.org/x/crypto/argon2"
)

const (
	// Overhead is the wire bytes a data packet adds on top of the inner frame:
	// sid(4) + counter(8) + GCM tag(16). Of a session with short headers it is less
	// (Session.Overhead).
	Overhead = HeaderSize + tagSize
	// HeaderSize of them come before it.
	HeaderSize = 4 + 8
	// ShortHeader is what goes of the header where both ends announced Cap312: of the
	// packet's number the last three bytes, the rest of which the receiver has from
	// those before it.
	ShortHeader = 4 + 4
	// HSPadTo is the smallest a handshake datagram is sent, and HSMax the largest:
	// each is sent at a length drawn between them. HSMax plus the outer
	// obfuscation's 17 bytes is 297, below the canonical drop window (wire >=
	// 312), so handshakes pass without special shaping at every length drawn.
	HSPadTo = 128
	HSMax   = 280
	// PSKSize is the exact key size expected by the session layer. DerivePSK
	// always returns this many bytes.
	PSKSize = 32

	keySize   = PSKSize
	pubSize   = 32
	nonceSize = 12
	tagSize   = 16
	maxSkewS  = 120 // accepted clock skew for handshake timestamps (seconds)

	hsInitHead = 4 + pubSize + nonceSize // in the clear, before the sealed part
	hsRespHead = pubSize + nonceSize
	hsInitMin  = hsInitHead + 8 + tagSize     // 72: sealed part with the timestamp alone
	hsRespMin  = hsRespHead + 8 + 4 + tagSize // 72: with timestamp and session id
)

// Version is the protocol version this build speaks and MinVersion the oldest it
// still does; two ends settle on the highest both speak. A change to the wire
// that an older peer would misread takes a new version. One an older peer simply
// cannot use takes a capability bit instead.
//
// 2 is generation 310: what the ends tell each other beside the traffic goes
// as fields behind whatever frame is going (frame.FlagFields), and the frames
// that carried it in 1 are gone. An end of 1 would take a datagram with
// fields for one of a type it does not know, so the two do not meet.
const (
	Version    uint8 = 2
	MinVersion uint8 = 2
)

// Caps is a set of capabilities: optional parts of the protocol that a build
// implements and says so in the handshake. A part is used on a session when both
// ends have it (Session.Has).
type Caps uint64

// CapPQ: after the handshake the two ends run a post-quantum key encapsulation
// inside the session and move to keys that need it broken as well
// (Session.Upgrade). Until they have, no application data crosses.
const CapPQ Caps = 1 << 0

// CapStream: the session carries reliable streams (frame.TypeStream), their
// packets in stripes. A client announces it when it can open them; a server,
// only when it is set to take them and open the connections they ask for.
const CapStream Caps = 1 << 3

// CapDatagram: streams may be opened to "udp:host:port" and carry datagrams
// (stream DATAGRAM frames), the server keeping a UDP socket to there. Only
// with CapStream.
const CapDatagram Caps = 1 << 4

// CapCarry: the end carries sessions for others (a relay, the server at a
// chain's end, relay.CarryPort's client) and takes a frame.TypeStream packet as
// a payload to pass on bare, its token the channel, neither repaired nor put
// in order. Used only where both ends announce it.
const CapCarry Caps = 1 << 5

// CapHops: the end is a relay with hops beyond it, and says how they are
// doing when asked (frame.FieldWantHops). A responder's to announce; the
// initiator asks only one that has.
const CapHops Caps = 1 << 6

// Cap310 is two bits of 310.34's, which says with one that it reads a report on more than 32
// stripes, and with the other the frames by which datagrams have stripes of their own. Cap312
// has both. An end that has that announces these for the sake of 310.34, which knows no other
// and would do without either, and reports to one that has them on every stripe. Only with
// CapStream.
const Cap310 Caps = 1<<7 | 1<<8

// CapBack is about the QUIC look, where a flow on which nothing has crossed for half a
// minute is over and another opens as a browser's does that has been to the site before
// (PathJoin.Back). A server that announces it answers such a flow, reads what comes behind
// its hello, and keeps a session at rest for hours. A client that announces it lets its flows
// rest when nothing is open in the session, and comes back.
const CapBack Caps = 1 << 12

// Cap312: the end is of 312 or later, and reads what that began. Of a packet it is not told
// what it knows: the packet has a ShortHeader, which is all of it that the obfuscation then
// hides (obfs.Short), and frames have short forms (frame.TypeStreamShort and those behind
// it). It reads all of the stream layer's (stream.Config.Reads312). It watches the lengths of
// what it sends, by the reports it asks for, and sends a PROBE of run 0 when nothing of some
// length arrives any more: a peer that shapes what this end sends (SHAPECFG) need not look for
// such lengths unasked. And under TCP headers it takes apart what a stack or a card on the way
// up to it has joined of several segments (faketcp): a run of them goes to it as a stack sends
// one.
const Cap312 Caps = 1 << 15

// CapAES128: the data plane uses AES-128-GCM (16-byte keys, 10 rounds) instead
// of AES-256-GCM when both ends announce it, cutting AEAD CPU cost by ~30% on
// AES-NI / ARMv8 hardware while staying 100% compatible with older peers.
// Placed at bit 24 to stay clear of upstream Cap310 (bits 7-8), CapBack (12),
// and Cap312 (15) as well as reserved pre-release bits 9-11 and 13-14.
const CapAES128 Caps = 1 << 24

// CapTwoKeys: a server that announces it takes a look's hello as a browser makes one, where
// the X25519 share and the hybrid one each have a key of their own. Up to 312.25 a server takes
// only a hello that has the same key in both, which no browser's has.
const CapTwoKeys Caps = 1 << 16

// CapAlong: the end has error correction on, and reads repairs that go among the packets
// (frame.TypeSource, TypeRepair): there are no generations then, and it is not asked for
// repairs but says which packets have come (frame.Ack.Came). Used where both ends announce it.
const CapAlong Caps = 1 << 17

// CapWaits: a server that announces it, with CapStream, keeps the session of a client that has
// fallen silent, and what it has open on streams, for a day if it has the room. A client that
// does keeps its end for as long.
const CapWaits Caps = 1 << 18

// CapDatagramPacket: a stream's datagram may come as a packet of the tunnel's own, among the
// others (relay.datagramPacket). Only with CapDatagram, and used where both ends announce it.
const CapDatagramPacket Caps = 1 << 19

// CapAnyCut: a client that announces it reads the answer to its look's hello under TCP headers
// however that is cut into segments, and whatever a stack or a card has joined of them: what is
// sealed for it there ends with the answer's first 1400 bytes at the latest
// (mimic.TLSSegment). It is then sent as a system's TCP sends a server's.
const CapAnyCut Caps = 1 << 20

// CapProbed: the end says in its report on a PROBE which packets have come (frame.Ack.Came).
const CapProbed Caps = 1 << 21

// Bits 1 and 2 are not used: releases that spoke version 1 announced an earlier form of
// streams with them. Nor are 9 to 11, 13 and 14: builds before 312 was released had its parts
// with those, one by one.

// Capabilities is what this build announces.
const Capabilities Caps = CapPQ | CapStream | CapDatagram | Cap310 | CapBack | Cap312 | CapTwoKeys | CapWaits | CapDatagramPacket | CapAnyCut | CapProbed | CapAES128

// Optional handshake fields.
const (
	fieldEnd      = 0
	fieldVersions = 1 // Init: lowest, highest. Resp: the one chosen -- or, beside session id 0, lowest and highest: a refusal
	fieldCaps     = 2 // capability bits, byte k holding bits 8k to 8k+7; bytes past the eighth are for later
	fieldPath     = 3 // Init of a hybrid handshake only: session id (4), path (1). The handshake is for that path of that session, and makes no session. With one byte more, 1, the flow is one come back (PathJoin.Back)
	fieldHere     = 4 // the answer to one come back: 1, the session is there; 0, it is not
	fieldPiece    = 5 // of a value cut in n (1), which (1), and the piece: of the ML-KEM key in an init, of the ciphertext in a response (pieces.go)
)

// VersionError is a handshake that authenticated and found no protocol version
// both ends speak.
type VersionError struct {
	PeerMin, PeerMax uint8 // what the other end speaks
	Min, Max         uint8 // what this one does
}

func (e *VersionError) Error() string {
	return fmt.Sprintf("crypto: no protocol version in common: the peer speaks %d to %d, this build %d to %d",
		e.PeerMin, e.PeerMax, e.Min, e.Max)
}

// putFields writes a handshake's optional fields at the start of b, and returns what is
// behind them; the zeros that follow end them.
func putFields(b []byte, versions []byte, caps Caps) []byte {
	b[0], b[1] = fieldVersions, byte(len(versions))
	n := 2 + copy(b[2:], versions)
	b[n], b[n+1] = fieldCaps, 8
	binary.LittleEndian.PutUint64(b[n+2:], uint64(caps))
	return b[n+10:]
}

// fieldsLen is how long they are.
func fieldsLen(versions int) int { return 2 + versions + 2 + 8 }

// parseFields reads the optional fields, skipping any it does not know. ok is
// false if one runs past the end of b.
func parseFields(b []byte) (versions []byte, caps Caps, ok bool) {
	for len(b) >= 2 && b[0] != fieldEnd {
		t, l := b[0], int(b[1])
		if 2+l > len(b) {
			return nil, 0, false
		}
		v := b[2 : 2+l]
		switch t {
		case fieldVersions:
			versions = v
		case fieldCaps:
			var c [8]byte
			copy(c[:], v)
			caps = Caps(binary.LittleEndian.Uint64(c[:]))
		}
		b = b[2+l:]
	}
	return versions, caps, true
}

var (
	ErrShort        = errors.New("crypto: short packet")
	ErrNotInit      = errors.New("crypto: not a handshake-init")
	ErrAuth         = errors.New("crypto: authentication failed")
	ErrStale        = errors.New("crypto: stale handshake timestamp")
	ErrReplay       = errors.New("crypto: replayed packet")
	ErrWrongSession = errors.New("crypto: wrong session id")
	ErrMalformed    = errors.New("crypto: malformed handshake")
)

// Argon2id parameters for DerivePSK: the second recommended option of RFC 9106
// (section 4), the one for hosts that cannot spare 2 GiB -- three passes over
// 64 MiB with four lanes.
const (
	pskTime    = 3
	pskMemory  = 64 << 10 // KiB
	pskThreads = 4
)

// pskSalt is fixed: the two ends share a password and nothing else, so there is
// nowhere to keep a salt of their own. It still separates these keys from any
// other use of the same password.
var pskSalt = []byte("tsubasa-psk-v1\x00\x00")

// DerivePSK turns a human password into a 32-byte pre-shared key with Argon2id.
// The key authenticates every handshake, and a recorded handshake lets an
// eavesdropper test password guesses offline: each guess must cost real time
// and memory, or a password a person can remember falls to a few GPU-hours.
// It still pays to use a long random one -- this is the sole authenticator,
// there is no PKI.
//
// It takes a fraction of a second and 64 MiB each time; derive once and keep
// the key.
func DerivePSK(password string) []byte { return DerivePSKs(password)[0] }

// DerivePSKs is the key of each password, in the memory of one: what a key
// took is collected before the next. Where something small has come to lie in
// the place it left, the next goes elsewhere, and only a limit has the runtime
// return the one before it takes the other. After the last all of it is
// returned, which the runtime would put off for minutes.
func DerivePSKs(passwords ...string) [][]byte {
	if len(passwords) == 0 {
		return nil
	}
	deriving.Lock()
	defer deriving.Unlock()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	limit := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(limit)
	debug.SetMemoryLimit(min(limit, int64(m.Sys-m.HeapReleased)+pskMemory<<10*5/4))
	keys := make([][]byte, len(passwords))
	for i, p := range passwords {
		if i > 0 {
			runtime.GC()
		}
		keys[i] = argon2.IDKey([]byte(p), pskSalt, pskTime, pskMemory, pskThreads, keySize)
	}
	debug.FreeOSMemory()
	return keys
}

var deriving sync.Mutex // one at a time: the memory, and the limit

// handshakeKey derives a per-handshake AEAD key by binding the in-clear ephemeral
// public key(s) into the HKDF info, so no two handshakes ever seal under the same
// key. That removes the static-key + random-nonce collision horizon the old fixed
// handshake key had: bind is ephC for the Hello, ephC||ephS for the Resp, and the
// peer derives the identical key from the same in-clear ephemerals.
func handshakeKey(psk, bind []byte) []byte {
	k, err := hkdf.Expand(sha256.New, psk, "tsubasa-handshake-v1|"+string(bind), keySize)
	if err != nil {
		panic(err) // unreachable: keySize is far below HKDF's output limit
	}
	return k
}

func concat(a, b []byte) []byte {
	return append(append(make([]byte, 0, len(a)+len(b)), a...), b...)
}

// newGCM is for a handshake's key, which opens or seals one datagram, and which
// a server with many keys makes for each of them to refuse a stranger's: the
// table vaes makes of a session's costs more than it saves here.
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key) // 32-byte key selects AES-256
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func nonceFor(ctr uint64) []byte {
	var n [nonceSize]byte
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n[:]
}

// ---- Session (data plane) -------------------------------------------------

// A data packet's 8-byte counter is three fields:
//
//	bit 63      the key phase: 0 under the keys the handshake made, 1 under the
//	            keys of Upgrade
//	bits 62-56  the path the packet was sent on (0 for a session with one)
//	bits 55-0   the packet's number on that path under that phase, from 0
//
// The whole counter is the nonce, so a key never seals two packets under one
// nonce; and each (phase, path) has a replay window of its own, so packets on a
// slow path are not refused for being behind those on a fast one. A session
// that never upgrades and has one path sends exactly the counters 0, 1, 2...
const (
	phaseBit   = uint64(1) << 63
	pathShift  = 56
	numberMask = uint64(1)<<pathShift - 1

	// MaxPaths is how many paths a session may number.
	MaxPaths = 16
)

// Packet is what the cleartext header of an opened data packet said.
type Packet struct {
	Path     uint8  // the path it was sent on
	Upgraded bool   // sealed under the keys of Upgrade
	Number   uint64 // its number on that path, under that phase
	Counter  uint64 // the three together
}

// ParseCounter splits the 8-byte counter of a data packet into its fields.
func ParseCounter(ctr uint64) Packet {
	return Packet{Path: uint8(ctr >> pathShift & 0x7f), Upgraded: ctr&phaseBit != 0, Number: ctr & numberMask, Counter: ctr}
}

// shortNumbers is how many numbers a ShortHeader tells apart.
const shortNumbers = 1 << 24

// nearest is the packet number that ends in the three bytes of low and is nearest to next,
// the one after the highest that has come: millions would have to be lost in a row for it to
// be another, and that one would not open.
func nearest(next, low uint64) uint64 {
	n := next&^(shortNumbers-1) | low
	switch {
	case n+shortNumbers/2 <= next:
		n += shortNumbers
	case n > next+shortNumbers/2 && n >= shortNumbers:
		n -= shortNumbers
	}
	return n & numberMask
}

// Path is the path that a sealed packet is for, whichever header it has.
func Path(wire []byte) uint8 { return wire[4] & 0x7f }

// keys is one phase's pair of AEADs.
type keys struct {
	send, recv cipher.AEAD
}

// Session is an established, keyed channel. Seal and Open may be called from
// any goroutines.
type Session struct {
	id        uint32
	initiator bool

	version uint8 // the protocol version the handshake settled on
	caps    Caps  // capabilities both ends announced
	peer    Caps  // capabilities the peer announced

	// chain is what Upgrade derives the second phase's keys from, with the secret
	// it is given. Kept only on a session whose ends both announced CapPQ.
	chain []byte

	mu       sync.Mutex
	phase    [2]atomic.Pointer[keys]    // [1] is nil until Upgrade
	sendNum  [2][MaxPaths]atomic.Uint64 // next number, by phase and path
	windows  [2][MaxPaths]*replayWindow // allocated at a path's first packet
	upgraded atomic.Bool                // Upgrade has run: Seal uses phase 1
}

// ID is the 4-byte session identifier carried in every data packet. The server
// uses it to demultiplex; it is random and non-zero.
func (s *Session) ID() uint32 { return s.id }

// Version is the protocol version the two ends settled on.
func (s *Session) Version() uint8 { return s.version }

// HeaderSize is how long the header of the session's packets is, and Overhead what a
// packet adds to the frame in it.
func (s *Session) HeaderSize() int {
	if s.Has(Cap312) {
		return ShortHeader
	}
	return HeaderSize
}

func (s *Session) Overhead() int { return s.HeaderSize() + tagSize }

// Has reports whether both ends announced every capability in c.
func (s *Session) Has(c Caps) bool { return s.caps&c == c }

// PeerAnnounced reports whether the peer announced any capability in c,
// whether this end has it or not.
func (s *Session) PeerAnnounced(c Caps) bool { return s.peer&c != 0 }

// Arrived counts the peer's packets this end has admitted, over every path
// and both sets of keys, and how many numbers the peer had used by the
// highest of them on each. What lies between the two was lost on the way
// here, or is still on it.
func (s *Session) Arrived() (got, of uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ph := range s.windows {
		for _, w := range s.windows[ph] {
			if w != nil && w.init {
				got, of = got+w.got, of+w.last+1
			}
		}
	}
	return got, of
}

// Upgraded reports whether Upgrade has run.
func (s *Session) Upgraded() bool {
	return s.upgraded.Load()
}

// Seal wraps an inner frame into a wire data packet on path 0, under the
// session's current keys.
func (s *Session) Seal(frame []byte) []byte { return s.SealPath(0, frame) }

// SealPath is Seal on a path of the caller's choosing, below MaxPaths.
func (s *Session) SealPath(path uint8, frame []byte) []byte {
	wire, _ := s.seal(nil, path, false, frame)
	return wire
}

// AppendSealed is SealPath onto dst, and gives the packet's counter as well. A frame that
// lies in dst's spare room, HeaderSize bytes on from its end, is sealed where it lies.
func (s *Session) AppendSealed(dst []byte, path uint8, frame []byte) (wire []byte, ctr uint64) {
	return s.seal(dst, path, false, frame)
}

// SealInitial is Seal under the keys the handshake made, whether or not the
// session has been upgraded since: for the frames of the exchange that leads to
// Upgrade, which a peer that has not finished it must still be able to read.
func (s *Session) SealInitial(frame []byte) []byte {
	wire, _ := s.seal(nil, 0, true, frame)
	return wire
}

func (s *Session) seal(dst []byte, path uint8, initial bool, frame []byte) (wire []byte, ctr uint64) {
	if path >= MaxPaths {
		panic("crypto: path out of range")
	}
	ph := 0
	if s.upgraded.Load() && !initial {
		ph = 1
	}
	k := s.phase[ph].Load()
	if k == nil {
		panic("crypto: the session has no keys of that phase") // SealInitial on a session of the hybrid handshake
	}
	num := s.sendNum[ph][path].Add(1) - 1
	if num > numberMask {
		panic("crypto: packet numbers exhausted") // 2^56 packets on one path
	}
	ctr = uint64(ph)<<63 | uint64(path)<<pathShift | num

	if dst == nil {
		dst = make([]byte, 0, len(frame)+Overhead)
	}
	n := len(dst)
	out := binary.BigEndian.AppendUint32(dst, s.id)
	if s.Has(Cap312) {
		out = append(out, byte(ctr>>pathShift), byte(ctr>>16), byte(ctr>>8), byte(ctr))
	} else {
		out = binary.BigEndian.AppendUint64(out, ctr)
	}
	// AAD = the cleartext header, so id+counter are authenticated: what a short one
	// leaves out, by the nonce.
	return k.send.Seal(out, nonceFor(ctr), frame, out[n:]), ctr
}

// Open authenticates and decrypts a wire data packet into its inner frame.
// It rejects replays only after the AEAD has verified the packet, so forged
// counters cannot advance the replay window.
func (s *Session) Open(wire []byte) ([]byte, error) {
	pt, _, err := s.OpenPacket(wire)
	return pt, err
}

// OpenPacket is Open that also says which path the packet came on and which
// keys it was under. A packet under the second phase's keys before Upgrade has
// run does not authenticate: there is nothing to open it with yet.
func (s *Session) OpenPacket(wire []byte) ([]byte, Packet, error) { return s.open(wire, false) }

// OpenPacketIn is OpenPacket with the frame where it lay sealed: wire is
// spent, whatever comes of it.
func (s *Session) OpenPacketIn(wire []byte) ([]byte, Packet, error) { return s.open(wire, true) }

func (s *Session) open(wire []byte, in bool) ([]byte, Packet, error) {
	head := s.HeaderSize()
	if len(wire) < head+tagSize {
		return nil, Packet{}, ErrShort
	}
	if id := binary.BigEndian.Uint32(wire[0:4]); id != s.id {
		return nil, Packet{}, ErrWrongSession
	}
	path, ph := Path(wire), wire[4]>>7
	if path >= MaxPaths {
		return nil, Packet{}, ErrAuth
	}
	s.mu.Lock()
	k, w := s.phase[ph].Load(), s.windows[ph][path]
	var next uint64
	if w != nil && w.init {
		next = w.last + 1
	}
	s.mu.Unlock()
	if k == nil {
		return nil, Packet{}, ErrAuth
	}
	var ctr uint64
	if head == ShortHeader {
		ctr = uint64(wire[4])<<pathShift | nearest(next, uint64(wire[5])<<16|uint64(wire[6])<<8|uint64(wire[7]))
	} else {
		ctr = binary.BigEndian.Uint64(wire[4:12])
	}
	pk := ParseCounter(ctr)
	var to []byte
	if in {
		to = wire[head:head]
	}
	pt, err := k.recv.Open(to, nonceFor(ctr), wire[head:], wire[:head])
	if err != nil {
		return nil, Packet{}, ErrAuth
	}
	s.mu.Lock()
	if w = s.windows[ph][path]; w == nil {
		w = new(replayWindow)
		s.windows[ph][path] = w
	}
	v := w.admit(pk.Number)
	s.mu.Unlock()
	switch v {
	case replayDuplicate:
		return nil, Packet{}, ErrReplay
	case replayTooOld:
		return nil, Packet{}, ErrReplayTooOld
	}
	return pt, pk, nil
}

// ErrNoUpgrade is Upgrade on a session that cannot take one: its ends did not
// both announce CapPQ, or it has been upgraded already.
var ErrNoUpgrade = errors.New("crypto: the session takes no upgrade")

// Upgrade gives the session a second set of keys, derived from the first
// handshake's chain key and from shared -- a secret the two ends have agreed on
// since, inside the session. From here Seal uses the new keys, and Open takes
// packets under either set; the caller decides what it still accepts under the
// old one (OpenPacket says which a packet was under). transcript is the public
// material of that agreement, bound into the keys so that both ends must have
// seen the same exchange.
//
// What this is for: the first keys rest on X25519 and on the pre-shared key.
// Someone who records the session, later learns the pre-shared key, and can
// break X25519 has them. With shared from a post-quantum KEM, the second keys
// need that broken too.
func (s *Session) Upgrade(shared, transcript []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.chain == nil { // never agreed, or used already
		return ErrNoUpgrade
	}
	// The chain key goes in as the salt: without the first handshake's secrets the
	// new secret alone derives nothing.
	prk, err := hkdf.Extract(sha256.New, shared, s.chain)
	if err != nil {
		return err
	}
	h := sha256.Sum256(transcript)
	klen := keySize
	if s.caps&CapAES128 != 0 {
		klen = 16
	}
	k, err := directionalKeys(prk, "pq v1|"+string(h[:]), s.initiator, klen)
	if err != nil {
		return err
	}
	s.phase[1].Store(k)
	s.upgraded.Store(true)
	s.chain = nil
	return nil
}

// directionalKeys expands prk into the two directions' keys and returns them
// the right way round for this end.
func directionalKeys(prk []byte, context string, initiator bool, keyLen int) (*keys, error) {
	kC2S, err := hkdf.Expand(sha256.New, prk, "tsubasa key c2s "+context, keyLen)
	if err != nil {
		return nil, err
	}
	kS2C, err := hkdf.Expand(sha256.New, prk, "tsubasa key s2c "+context, keyLen)
	if err != nil {
		return nil, err
	}
	sendKey, recvKey := kS2C, kC2S
	if initiator {
		sendKey, recvKey = kC2S, kS2C
	}
	mk := newGCM
	if len(sendKey) == vaes.KeySize {
		mk = vaes.NewGCM
	}
	send, err := mk(sendKey)
	if err != nil {
		return nil, err
	}
	recv, err := mk(recvKey)
	if err != nil {
		return nil, err
	}
	return &keys{send: send, recv: recv}, nil
}

// newSession makes the session of a handshake in which this end announced
// mine and the other end peer.
func newSession(psk, dh, ephC, ephS []byte, sid uint32, initiator bool, version uint8, mine, peer Caps) (*Session, error) {
	caps := mine & peer
	// Bind the PSK in as the extract salt: without it an attacker who somehow
	// learned dh still cannot derive the traffic keys.
	prk, err := hkdf.Extract(sha256.New, dh, psk)
	if err != nil {
		return nil, err
	}
	// Bind the full transcript (both ephemeral public keys, and the version
	// settled on) into the expansion.
	transcript := string(ephC) + string(ephS) + string([]byte{version})
	klen := keySize
	if caps&CapAES128 != 0 {
		klen = 16
	}
	k, err := directionalKeys(prk, "v0|"+transcript, initiator, klen)
	if err != nil {
		return nil, err
	}
	s := &Session{id: sid, initiator: initiator, version: version, caps: caps, peer: peer}
	s.phase[0].Store(k)
	if caps&CapPQ != 0 {
		// The capabilities are part of what this key says was agreed, so two ends
		// that disagree about them derive different chains.
		var c [8]byte
		binary.LittleEndian.PutUint64(c[:], uint64(caps))
		if s.chain, err = hkdf.Expand(sha256.New, prk, "tsubasa chain v1|"+transcript+string(c[:]), keySize); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// ---- Handshake: initiator (client) ----------------------------------------

type Initiator struct {
	psk  []byte
	priv *ecdh.PrivateKey

	min, max uint8 // the versions offered
	caps     Caps

	// In pieces (InPieces), and nil if not:
	dk  *mlkem.DecapsulationKey768
	ek  []byte
	out *cut
	by  []byte // the responder's key, with which came
	in  pieces // these of the ciphertext
}

func NewInitiator(psk []byte) (*Initiator, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Initiator{psk: psk, priv: priv, min: MinVersion, max: Version, caps: Capabilities}, nil
}

// Offer sets the protocol versions the initiator offers, in place of the ones
// this build speaks: for a tool that asks a server what it speaks, and for tests.
func (i *Initiator) Offer(min, max uint8) { i.min, i.max = min, max }

// Announce sets the capabilities the initiator announces, in place of this
// build's: for an end that is to do without one of them, and for tests.
func (i *Initiator) Announce(c Caps) { i.caps = c }

// Hello returns the Handshake-Init datagram to send to the server: in pieces, the next.
func (i *Initiator) Hello() ([]byte, error) {
	ephC := i.priv.PublicKey().Bytes()
	aead, err := newGCM(handshakeKey(i.psk, ephC)) // per-handshake key bound to ephC
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	size := handshakeSize(hsInitMin + fieldsLen(2) + i.out.room())
	pt := make([]byte, size-hsInitHead-tagSize) // timestamp, fields, padding
	binary.BigEndian.PutUint64(pt, uint64(time.Now().Unix()))
	i.out.put(putFields(pt[8:], []byte{i.min, i.max}, i.caps))

	out := make([]byte, 0, size)
	out = append(out, 0, 0, 0, 0) // sid=0 marks a handshake-init
	out = append(out, ephC...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, pt, ephC), nil // AAD = ephC
}

// Finish consumes the server's Handshake-Resp and returns the live session; or ErrMore, if it
// is one of the pieces and there are to be more.
func (i *Initiator) Finish(resp []byte) (*Session, error) {
	if len(resp) < hsRespMin {
		return nil, ErrShort
	}
	ephS := resp[0:pubSize]
	nonce := resp[pubSize:hsRespHead]
	ct := resp[hsRespHead:]

	ephC := i.priv.PublicKey().Bytes()
	aead, err := newGCM(handshakeKey(i.psk, concat(ephC, ephS))) // Resp key binds ephC||ephS
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ct, ephS) // AAD = ephS
	if err != nil {
		return nil, ErrAuth
	}
	rawTS := binary.BigEndian.Uint64(pt[0:8])
	if rawTS > math.MaxInt64 {
		return nil, ErrStale
	}
	ts := int64(rawTS)
	now := time.Now().Unix()
	if ts < now-maxSkewS || ts > now+maxSkewS {
		return nil, ErrStale
	}
	sid := binary.BigEndian.Uint32(pt[8:12])
	versions, peerCaps, ok := parseFields(pt[12:])
	if !ok {
		return nil, ErrMalformed
	}
	if sid == 0 { // no session: the responder says which versions it speaks instead
		if len(versions) == 2 {
			return nil, &VersionError{PeerMin: versions[0], PeerMax: versions[1], Min: i.min, Max: i.max}
		}
		return nil, ErrMalformed
	}
	if len(versions) != 1 || versions[0] < i.min || versions[0] > i.max {
		return nil, ErrMalformed // a version that was not offered
	}
	var kemCipher []byte
	if p := field(pt[12:], fieldPiece); p != nil && i.dk != nil {
		if !bytes.Equal(i.by, ephS) { // it began anew
			i.by, i.in = bytes.Clone(ephS), pieces{size: HybridKEMCipherSize}
		}
		i.in.add(p)
		if kemCipher = i.in.whole(); kemCipher == nil {
			return nil, ErrMore
		}
	}

	peer, err := ecdh.X25519().NewPublicKey(ephS)
	if err != nil {
		return nil, err
	}
	dh, err := i.priv.ECDH(peer)
	if err != nil {
		return nil, err
	}
	if kemCipher != nil {
		shared, err := i.dk.Decapsulate(kemCipher)
		if err != nil {
			return nil, ErrMalformed
		}
		return hybridSession(i.psk, dh, ephC, ephS, sid, true, versions[0], i.caps, peerCaps, shared, i.ek, kemCipher)
	}
	return newSession(i.psk, dh, ephC, ephS, sid, true, versions[0], i.caps, peerCaps)
}

// ---- Handshake: responder (server) ----------------------------------------

type Responder struct {
	psks atomic.Pointer[[][]byte] // the keys accepted; a handshake authenticates under exactly one. nil: one given up

	min, max uint8 // the versions spoken
	caps     Caps

	// Here, set before use, says whether a session made under the key at a place is there: for
	// flows that come back (PathJoin.Back). nil: it is.
	Here func(key int, sid uint32) bool

	mu   sync.Mutex
	seen map[[pubSize]byte]taken // by ephC, for handshake replay rejection
}

// taken is a handshake-init that was: when, in unix seconds, and what goes on if it is in
// pieces.
type taken struct {
	at int64
	*began
}

func NewResponder(psk []byte) *Responder { return NewMultiResponder([][]byte{psk}) }

// NewMultiResponder accepts handshakes made under any of psks, and says which
// (see AcceptKey): a server that gives each client its own key learns from the
// handshake which client it is talking to.
func NewMultiResponder(psks [][]byte) *Responder {
	r := &Responder{min: MinVersion, max: Version, caps: Capabilities, seen: make(map[[pubSize]byte]taken)}
	r.SetKeys(psks)
	return r
}

// SetKeys replaces the keys accepted. A key keeps its place for as long as
// the responder lives -- AcceptKey names it by that place -- so one given up
// is left nil, and those added come after the rest.
func (r *Responder) SetKeys(psks [][]byte) {
	ks := append([][]byte(nil), psks...)
	r.psks.Store(&ks)
}

// Speak sets the protocol versions the responder accepts, in place of the ones
// this build speaks: to stop serving an old one, and for tests.
func (r *Responder) Speak(min, max uint8) { r.min, r.max = min, max }

// Announce sets the capabilities the responder announces, in place of this
// build's.
func (r *Responder) Announce(c Caps) { r.caps = c }

// IsInit reports whether a received datagram is a handshake-init (sid prefix 0).
func IsInit(pkt []byte) bool {
	return len(pkt) >= 4 && binary.BigEndian.Uint32(pkt[0:4]) == 0
}

// Accept validates a Handshake-Init and returns the Handshake-Resp to send back
// plus the established session. Errors with ErrNotInit if pkt is not an init.
// With a *VersionError there is a response and no session: the init
// authenticated, the two ends share no protocol version, and the response tells
// the peer so.
func (r *Responder) Accept(pkt []byte) (resp []byte, s *Session, err error) {
	all, s, _, err := r.AcceptKey(pkt, -1, netip.Addr{})
	if len(all) > 0 {
		resp = all[0]
	}
	return resp, s, err
}

// AcceptKey is Accept that also reports which of the responder's keys the
// handshake was made under. only >= 0 tries that key alone -- for a caller that
// already knows which key the datagram belongs to, as the outer obfuscation tells
// a server -- and only < 0 tries each in turn. One in pieces (pieces.go) takes several
// inits, all from the address from, and gives ErrMore for each but the one that makes it
// whole; what there is to answer may be with that as well.
func (r *Responder) AcceptKey(pkt []byte, only int, from netip.Addr) (resp [][]byte, s *Session, key int, err error) {
	if len(pkt) < hsInitMin {
		return nil, nil, 0, ErrShort
	}
	if !IsInit(pkt) {
		return nil, nil, 0, ErrNotInit
	}
	ephC := pkt[4 : 4+pubSize]
	nonce := pkt[4+pubSize : hsInitHead]
	ct := pkt[hsInitHead:]

	if only < 0 { // it need not be found out again
		r.mu.Lock()
		if b := r.seen[[pubSize]byte(ephC)].began; b != nil {
			only = b.key
		}
		r.mu.Unlock()
	}
	var pt []byte
	key = -1
	psks := *r.psks.Load()
	for i, psk := range psks {
		if (only >= 0 && i != only) || psk == nil {
			continue
		}
		openAEAD, err := newGCM(handshakeKey(psk, ephC)) // Hello key binds ephC
		if err != nil {
			return nil, nil, 0, err
		}
		if pt, err = openAEAD.Open(nil, nonce, ct, ephC); err == nil { // AAD = ephC
			key = i
			break
		}
	}
	if key < 0 {
		return nil, nil, 0, ErrAuth
	}
	init, err := readInit(pt)
	if err != nil {
		return nil, nil, 0, err
	}
	version, refused := r.speak(init)
	const both = CapPQ | Cap312 // without the second it is to be as an older one, which knows of no pieces
	if p := field(pt[8:], fieldPiece); p != nil && refused == nil && r.caps&both == both {
		resp, s, err = r.takePiece(key, psks[key], ephC, p, init, version, from)
		return resp, s, key, err
	}
	if _, err := r.once(ephC, init.now, nil); err != nil {
		return nil, nil, 0, err
	}
	one, s, err := r.accept(psks[key], ephC, init, version, refused)
	if one != nil {
		resp = [][]byte{one}
	}
	return resp, s, key, err
}

// initSaid is what an init that authenticated says: the versions its sender speaks, the lowest
// and the highest, and its capabilities; and when it was read, in unix seconds.
type initSaid struct {
	versions []byte
	caps     Caps
	now      int64
}

// readInit reads the plaintext of an init that authenticated: its timestamp is to be within
// the allowed skew, and its fields are to parse.
func readInit(pt []byte) (init initSaid, err error) {
	if len(pt) < 8 {
		return init, ErrMalformed
	}
	rawTS := binary.BigEndian.Uint64(pt[0:8])
	if rawTS > math.MaxInt64 {
		return init, ErrStale
	}
	ts := int64(rawTS)
	init.now = time.Now().Unix()
	if ts < init.now-maxSkewS || ts > init.now+maxSkewS {
		return init, ErrStale
	}
	var ok bool
	if init.versions, init.caps, ok = parseFields(pt[8:]); !ok || len(init.versions) != 2 || init.versions[0] > init.versions[1] {
		return init, ErrMalformed
	}
	return init, nil
}

// once takes the ephemeral key of an init for used, whichever kind of handshake it is of. One
// that was already is refused, but if it is in pieces, as b is, and may go on: that is
// returned then, and else b.
func (r *Responder) once(ephC []byte, now int64, b *began) (*began, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, dup := r.seen[[pubSize]byte(ephC)]; dup {
		if b == nil || t.began == nil {
			return nil, ErrReplay
		}
		return t.began, nil
	}
	for k, t := range r.seen { // opportunistic prune
		if now-t.at > 2*maxSkewS {
			delete(r.seen, k)
		} else if t.began != nil && now-t.at > answeredFor {
			r.seen[k] = taken{at: t.at}
		}
	}
	r.seen[[pubSize]byte(ephC)] = taken{now, b}
	return b, nil
}

// speak is the highest version that both speak, a *VersionError if there is none.
func (r *Responder) speak(init initSaid) (uint8, error) {
	version := min(init.versions[1], r.max)
	if version < init.versions[0] || version < r.min {
		return 0, &VersionError{PeerMin: init.versions[0], PeerMax: init.versions[1], Min: r.min, Max: r.max}
	}
	return version, nil
}

// accept completes a handshake whose init authenticated under psk, or refuses it.
func (r *Responder) accept(psk, ephC []byte, init initSaid, version uint8, refused error) (resp []byte, s *Session, err error) {
	if refused != nil {
		// Say which versions this end speaks, in a response only the holder of the
		// key can read, so that the peer's log names the reason and not a timeout.
		// No session comes of it, so the "ephemeral key" is 32 random bytes.
		none := make([]byte, pubSize)
		if _, err := rand.Read(none); err != nil {
			return nil, nil, err
		}
		resp, err := r.respond(psk, ephC, none, init.now, 0, []byte{r.min, r.max}, nil)
		if err != nil {
			return nil, nil, err
		}
		return resp, nil, refused
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ephS := priv.PublicKey().Bytes()
	peer, err := ecdh.X25519().NewPublicKey(ephC)
	if err != nil {
		return nil, nil, err
	}
	dh, err := priv.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	sid := randSessionID()
	sess, err := newSession(psk, dh, ephC, ephS, sid, false, version, r.caps, init.caps)
	if err != nil {
		return nil, nil, err
	}
	resp, err = r.respond(psk, ephC, ephS, init.now, sid, []byte{version}, nil)
	if err != nil {
		return nil, nil, err
	}
	return resp, sess, nil
}

// respond seals a Handshake-Resp: timestamp, session id, fields, the next piece of of if that
// is not nil, padding.
func (r *Responder) respond(psk, ephC, ephS []byte, now int64, sid uint32, versions []byte, of *cut) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	size := handshakeSize(hsRespMin + fieldsLen(len(versions)) + of.room())
	pt := make([]byte, size-hsRespHead-tagSize)
	binary.BigEndian.PutUint64(pt[0:8], uint64(now))
	binary.BigEndian.PutUint32(pt[8:12], sid)
	of.put(putFields(pt[12:], versions, r.caps))

	aead, err := newGCM(handshakeKey(psk, concat(ephC, ephS))) // Resp key binds ephC||ephS
	if err != nil {
		return nil, err
	}
	resp := make([]byte, 0, size)
	resp = append(resp, ephS...)
	resp = append(resp, nonce...)
	return aead.Seal(resp, nonce, pt, ephS), nil // AAD = ephS
}

// handshakeSize draws the length of one handshake datagram that takes least bytes, from
// HSPadTo to HSMax. The length is not secret; it only must not be the same every time.
func handshakeSize(least int) int {
	least = max(least, HSPadTo)
	return least + mrand.IntN(HSMax-least+1)
}

func randSessionID() uint32 {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		if v := binary.BigEndian.Uint32(b[:]); v != 0 {
			return v
		}
	}
}

// ErrReplayTooOld is returned for an authenticated packet whose counter is older
// than the anti-replay window still tracks. It is not necessarily an attack: a
// path that reorders more deeply than the window produces it too, and those
// packets are then lost exactly as if the path had dropped them. It wraps
// ErrReplay, so existing replay checks keep matching.
var ErrReplayTooOld error = replayTooOldError{}

type replayTooOldError struct{}

func (replayTooOldError) Error() string {
	return "crypto: packet counter older than the replay window"
}
func (replayTooOldError) Unwrap() error { return ErrReplay }

// ---- replay window (anti-replay for the data plane) -----------------------

// The anti-replay window has to be wide enough for the path, not just for an
// attacker. A counter older than the window remembers is refused, and on a path
// that reorders more deeply than the window that refusal throws away ordinary
// traffic that did arrive. A real international path reordered echoed
// datagrams up to 190 packets deep at 10k pps, so the previous 64-counter window
// refused every one of those. 8128 counters leaves two orders of magnitude of
// headroom for 1 KiB per session; every counter is still accepted at most once,
// so replay protection is unchanged — only how late a genuine packet may be.
const (
	replayBlockBits  = 64
	replayRingBlocks = 128
	replayWindowSize = (replayRingBlocks - 1) * replayBlockBits // 8128 counters
)

// replayWindow is an RFC 6479 anti-replay filter: a ring of 64-bit blocks that
// slides by clearing whole blocks, so its cost does not grow with the window. It
// is not goroutine-safe; Session guards it with recvMu.
type replayWindow struct {
	last uint64
	ring [replayRingBlocks]uint64
	init bool
	got  uint64 // counters admitted
}

// replayVerdict says why a counter was or was not admitted, so a packet that
// arrived too late for the window can be told apart from a real duplicate.
type replayVerdict int

const (
	replayAccepted replayVerdict = iota
	replayDuplicate
	replayTooOld
)

func (w *replayWindow) admit(ctr uint64) replayVerdict {
	v := w.verdict(ctr)
	if v == replayAccepted {
		w.got++
	}
	return v
}

func (w *replayWindow) verdict(ctr uint64) replayVerdict {
	if !w.init {
		w.init = true
		w.last = ctr
		w.mark(ctr)
		return replayAccepted
	}
	if ctr > w.last {
		// Slide forward. Every block after the old head, up to and including the
		// new head's block, belongs to counters never seen; clearing at most the
		// whole ring keeps a huge jump bounded.
		cur, next := w.last/replayBlockBits, ctr/replayBlockBits
		for b, n := cur+1, 0; b <= next && n < replayRingBlocks; b, n = b+1, n+1 {
			w.ring[b%replayRingBlocks] = 0
		}
		w.last = ctr
		w.mark(ctr)
		return replayAccepted
	}
	// An accepted old counter is at most replayRingBlocks-1 blocks behind the
	// head, so its block has not been reused by the ring yet.
	if w.last-ctr >= replayWindowSize {
		return replayTooOld
	}
	blk := &w.ring[(ctr/replayBlockBits)%replayRingBlocks]
	bit := uint64(1) << (ctr % replayBlockBits)
	if *blk&bit != 0 {
		return replayDuplicate
	}
	*blk |= bit
	return replayAccepted
}

func (w *replayWindow) mark(ctr uint64) {
	w.ring[(ctr/replayBlockBits)%replayRingBlocks] |= uint64(1) << (ctr % replayBlockBits)
}
