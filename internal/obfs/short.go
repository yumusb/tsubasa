// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package obfs

import (
	"encoding/binary"
	"errors"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// Short is an Obfuscator for the packets of a session with short headers: see the
// package's description. A packet is the header and at least sixteen sealed bytes.
type Short struct{ o *Obfuscator }

// Short is o for such packets. The two have one mode.
func (o *Obfuscator) Short() Short { return Short{o} }

const (
	head       = crypto.ShortHeader
	leastShort = head + 16
)

// Overhead is the bytes added on the wire per datagram, as the mode is.
func (s Short) Overhead() int {
	if s.o.Mode() == ModeTLS {
		return prefixLen
	}
	return 0
}

// Wrap returns pkt as it goes on the wire.
func (s Short) Wrap(pkt []byte) []byte {
	return s.WrapIn(append(make([]byte, prefixLen, prefixLen+len(pkt)), pkt...), prefixLen)
}

// WrapIn is Wrap of the packet that begins at bytes into b, five of them or more: the
// datagram is made there.
func (s Short) WrapIn(b []byte, at int) []byte {
	if len(b)-at < leastShort {
		panic("obfs: a packet shorter than its header and tag")
	}
	s.turn(b[at:])
	if s.o.Mode() != ModeTLS {
		return b[at:]
	}
	b = b[at-prefixLen:]
	record(b)
	return b
}

// UnwrapIn returns the packet that a datagram carries, where it lies: pkt is spent.
func (s Short) UnwrapIn(pkt []byte) ([]byte, error) {
	if pkt = behind(pkt); len(pkt) < leastShort {
		return nil, errors.New("obfs: datagram shorter than a packet")
	}
	s.turn(pkt)
	return pkt, nil
}

// PeekSID is the session id of the packet that a datagram carries, which is left as it is.
func (s Short) PeekSID(pkt []byte) (sid uint32, ok bool) {
	if pkt = behind(pkt); len(pkt) < leastShort {
		return 0, false
	}
	return uint32(s.header(pkt) >> 32), true
}

// turn hides a packet's header, or shows it again.
func (s Short) turn(pkt []byte) { binary.BigEndian.PutUint64(pkt, s.header(pkt)) }

// header is what turn makes of it.
func (s Short) header(pkt []byte) uint64 {
	m := s.o.ctr.First((*[nonceLen]byte)(pkt[head:]))
	return binary.BigEndian.Uint64(pkt) ^ binary.BigEndian.Uint64(m[:])
}

// behind is what a datagram has behind its prefix, if it has one: a record's header that
// says how long the datagram is. (One in 2^40 of those without one looks so, and is lost.)
func behind(pkt []byte) []byte {
	if len(pkt) > prefixLen && pkt[0] == 0x17 && pkt[1] == 0x03 && pkt[2] == 0x03 && int(binary.BigEndian.Uint16(pkt[3:])) == len(pkt)-prefixLen {
		return pkt[prefixLen:]
	}
	return pkt
}
