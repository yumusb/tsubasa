// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package obfs is tsubasa's outer obfuscation layer (Tier 0/1). It wraps every
// wire datagram in a PSK-keyed keystream XOR with a fresh per-packet nonce, so
// that:
//
//   - the cleartext session id + counter that the inner format exposes at the
//     front of each datagram (a fixed-position, monotonically-increasing
//     fingerprint) is hidden;
//   - the body is uniform-keyed-random with no fixed prefix, so two packets
//     share no static bytes; and
//   - only a peer holding the PSK can un-obfuscate, so an active prober that
//     replays or injects traffic gets nothing recognizable back.
//
// Keyed, and with no fixed bytes: a datagram looks like nothing in particular.
//
// # Constant overhead, runtime-switchable shaping (Tier 1)
//
// Every wrapped datagram has the SAME layout regardless of mode:
//
//	[prefix:5][nonce:12][body = pkt XOR keystream(nonce)]
//
// The 17-byte overhead never changes; only the CONTENT of the 5-byte prefix
// depends on the mode:
//
//   - ModePlain: 5 random bytes (the whole datagram uniformly random, about
//     four set bits a byte, like any other keyed-random transport).
//   - ModeTLS: a TLS application-data record header (0x17 0x03 0x03 <len16>),
//     so that the datagram begins as a TLS record does, for paths that treat
//     traffic with no recognisable header differently.
//
// Because the overhead is mode-independent and the receiver ALWAYS strips a
// fixed 17 bytes (the prefix content is decorative), the sender can flip modes
// at any time with no re-negotiation, no auto-detection ambiguity, and no
// change to the window-dodging size budget. The adaptive tuner (Tier 1) uses
// this to probe which prefix a given path actually treats better and switch to
// it mid-flow.
//
// The obfuscation key is separate from the data-plane keys; obfs provides no
// confidentiality of its own (the inner AEAD does), only unlinkability + probe
// resistance + entropy shaping.
package obfs

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/AFK-in-RL/tsubasa/internal/vaes"
)

// Wire layout constants. The overhead (prefixLen+nonceLen) is constant across
// all modes so the mode can be switched at runtime without resizing.
const (
	prefixLen = 5  // decorative prefix slot (random in ModePlain, fake TLS header in ModeTLS)
	nonceLen  = 12 // per-packet random nonce: 96-bit keeps the keystream-collision horizon ~2^48 (an 8-byte/64-bit nonce collides near 2^32 packets, which would leak that two flows share a PSK)
	overhead  = prefixLen + nonceLen
)

// Mode selects what goes in the prefix slot. It can be changed at runtime via SetMode; both ends agree on overhead
// (always constant) but only the SENDER's mode affects the bytes a given
// datagram carries -- the receiver is mode-agnostic.
type Mode int32

const (
	ModePlain Mode = iota // random prefix: the whole datagram uniformly random
	ModeTLS               // a TLS application-data record header
)

// String renders a Mode for logs/scorecards.
func (m Mode) String() string {
	switch m {
	case ModePlain:
		return "plain"
	case ModeTLS:
		return "tls"
	default:
		return "mode?"
	}
}

// Obfuscator wraps/unwraps wire datagrams. Safe for concurrent use; the mode
// may be changed concurrently with Wrap/Unwrap.
type Obfuscator struct {
	ctr  *vaes.CTR
	mode atomic.Int32 // Mode
}

// New derives an AES-256 obfuscation key from the PSK (domain-separated from the
// data-plane keys) and returns an Obfuscator using the given initial mode.
func New(psk []byte, mode Mode) *Obfuscator {
	key := sha256.Sum256(append([]byte("tsubasa-obfs-v1\x00"), psk...))
	o := &Obfuscator{ctr: vaes.NewCTR(key[:])}
	o.mode.Store(int32(mode))
	return o
}

// Overhead is the bytes added on the wire per datagram. It is CONSTANT across
// modes, so callers reserve it once from the size budget and mode switches
// never disturb window-dodging.
func (o *Obfuscator) Overhead() int { return overhead }

// Mode reports the current sender shaping.
func (o *Obfuscator) Mode() Mode { return Mode(o.mode.Load()) }

// SetMode changes the sender shaping at runtime. Subsequent Wrap calls use the
// new prefix content; the receiver needs no coordination because Unwrap is
// mode-agnostic and the overhead is unchanged.
func (o *Obfuscator) SetMode(m Mode) { o.mode.Store(int32(m)) }

// Wrap returns the obfuscated datagram: a 5-byte prefix (random, or a fake TLS
// record header in ModeTLS), a fresh random nonce, then pkt XOR keystream(nonce).
// The layout and length are identical in every mode.
func (o *Obfuscator) Wrap(pkt []byte) []byte {
	return o.WrapTo(make([]byte, overhead+len(pkt)), pkt)
}

// WrapTo is Wrap into dst, which has the room.
func (o *Obfuscator) WrapTo(dst, pkt []byte) []byte {
	dst = dst[:overhead+len(pkt)]
	o.wrap(dst, pkt)
	return dst
}

// WrapIn is Wrap of the packet that begins Overhead bytes into b, there.
func (o *Obfuscator) WrapIn(b []byte) { o.wrap(b, b[overhead:]) }

func (o *Obfuscator) wrap(out, pkt []byte) {
	nonce := out[prefixLen : prefixLen+nonceLen]
	body := out[prefixLen+nonceLen:]
	if Mode(o.mode.Load()) == ModeTLS {
		// Fake TLS application-data record header; length covers everything
		// after the 5-byte header (nonce + body), matching a real record.
		rlen := nonceLen + len(pkt)
		out[0], out[1], out[2] = 0x17, 0x03, 0x03
		out[3], out[4] = byte(rlen>>8), byte(rlen)
		mustRand(nonce)
	} else {
		// Random prefix + nonce in one draw: no fixed bytes anywhere.
		mustRand(out[:prefixLen+nonceLen])
	}
	o.xor(nonce, body, pkt)
}

// drawn keeps random bytes for the packets to come, sixty packets' at a time:
// the keystream of a key drawn from the system, which costs less than the
// system's own bytes do and, to who has not the key, is as random as they are.
var drawn = sync.Pool{New: func() any {
	var key [vaes.KeySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		panic("obfs: random bytes: " + err.Error())
	}
	return &draw{from: vaes.NewCTR(key[:])}
}}

type draw struct {
	from *vaes.CTR
	n    uint64 // draws made: the next one's nonce
	b    [60 * (prefixLen + nonceLen)]byte
	left int // of b, unused, at its end
}

func mustRand(b []byte) {
	d := drawn.Get().(*draw)
	defer drawn.Put(d)
	if d.left < len(b) {
		var nonce [nonceLen]byte
		binary.LittleEndian.PutUint64(nonce[:], d.n)
		d.n++
		clear(d.b[:])
		d.from.XOR(d.b[:], d.b[:], &nonce)
		d.left = len(d.b)
	}
	copy(b, d.b[len(d.b)-d.left:])
	d.left -= len(b)
}

// Unwrap reverses Wrap, returning the inner wire datagram. It is mode-agnostic:
// it always strips the constant 5-byte prefix and 12-byte nonce, so it decodes a
// datagram regardless of which mode the sender used when wrapping it.
func (o *Obfuscator) Unwrap(pkt []byte) ([]byte, error) {
	return o.UnwrapTo(make([]byte, max(len(pkt)-overhead, 0)), pkt)
}

// UnwrapIn is Unwrap where the packet lies: pkt is spent.
func (o *Obfuscator) UnwrapIn(pkt []byte) ([]byte, error) {
	return o.UnwrapTo(pkt[min(overhead, len(pkt)):], pkt)
}

// UnwrapTo is Unwrap into dst, as much of the packet as it holds.
func (o *Obfuscator) UnwrapTo(dst, pkt []byte) ([]byte, error) {
	if len(pkt) < overhead {
		return nil, errors.New("obfs: datagram shorter than header")
	}
	body := pkt[overhead:]
	dst = dst[:min(len(dst), len(body))]
	o.xor(pkt[prefixLen:overhead], dst, body[:len(dst)])
	return dst, nil
}

// PeekSID un-obfuscates only the first four bytes of a wrapped datagram: the
// session id of a data packet, or zero for a handshake-init. A server that holds
// several keys uses it to find the one a datagram was wrapped under without
// unwrapping the whole datagram once per key. ok is false for a datagram too
// short to carry one.
func (o *Obfuscator) PeekSID(pkt []byte) (sid uint32, ok bool) {
	if len(pkt) < overhead+4 {
		return 0, false
	}
	var b [4]byte
	o.xor(pkt[prefixLen:prefixLen+nonceLen], b[:], pkt[overhead:overhead+4])
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), true
}

// xor applies the AES-CTR keystream (IV = nonce padded to a block) to src->dst.
func (o *Obfuscator) xor(nonce, dst, src []byte) { o.ctr.XOR(dst, src, (*[nonceLen]byte)(nonce)) }
