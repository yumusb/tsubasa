// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	mrand "math/rand/v2"
)

// After the handshake a QUIC connection sends packets with a short header: a
// first byte with the top bit clear and the next set, the destination
// connection ID when the peer chose one, a packet number of one to four bytes,
// and the sealed payload. The packet number and the low bits of the first byte
// are masked from a sample of the ciphertext, so that past the connection ID an
// observer sees nothing but bytes that look random.
//
// DataShaper gives a tunnel's data packets that form. A data packet is
// session id (4) | counter (8) | sealed; on the wire it becomes
//
//	client to server:  first byte | connection ID (8) | masked(session id | counter) | sealed
//	server to client:  first byte |                     masked(session id | counter) | sealed
//
// A browser's source connection ID is empty, so what a server sends it carries
// none; what the client sends carries the eight bytes a server would have
// issued. Here the connection ID is a function of the session and the path
// under a key from the password: the same for every packet of a path, as a
// connection ID is, and different from one path of a session to the next, so
// that an observer cannot tell that two paths belong together.
//
// The twelve masked bytes stand where a packet number of at most four would;
// an observer cannot tell, since nothing marks where the number ends and the
// payload begins. The mask is AES of the first sixteen sealed bytes under a key
// from the password, as QUIC's header protection is of a sample under a key of
// the connection.
//
// Like the obfuscation it stands in for, this hides the header from those
// without the password and authenticates nothing: the sealing inside does that.

const (
	// DataOverheadClient and DataOverheadServer are what a DataShaper adds to a
	// packet at each end: the first byte and, at a client, the connection ID.
	// They differ, and an end that shapes its datagrams to exact lengths (to keep
	// out of a range a path drops) must count its own.
	DataOverheadClient = 1 + connIDLen
	DataOverheadServer = 1

	connIDLen     = 8
	shortHdrInner = 12 // the session id and counter that are masked
	shortSample   = 16 // the sealed bytes the mask is made from
)

// ConnID is the connection ID that a client's data packets carry on one path of
// a session, under the password psk. A server gives the one of the session's
// first path as its own connection ID in the packets of its handshake, because a
// QUIC client sends to the ID its server chose: an observer who compares the two
// finds them the same.
func ConnID(psk []byte, sid uint32, path uint8) [connIDLen]byte {
	hdr := []byte{byte(sid >> 24), byte(sid >> 16), byte(sid >> 8), byte(sid), path}
	return NewDataShaper(psk, false).connID(hdr)
}

// ErrNotData is a datagram that is not a data packet in this form.
var ErrNotData = errors.New("mimic: not a short-header data packet of this build")

// DataShaper wraps and unwraps data packets. It is safe for concurrent use.
type DataShaper struct {
	hp     cipher.Block // makes the mask
	cid    cipher.Block // makes connection IDs
	client bool         // a client writes connection IDs and reads packets without; a server the reverse
}

// NewDataShaper makes the shaper of one end for the password psk.
func NewDataShaper(psk []byte, client bool) *DataShaper {
	key := func(label string) cipher.Block {
		k, err := hkdf.Expand(sha256.New, psk, label, 16)
		if err != nil {
			panic(err) // unreachable: 16 bytes is far below HKDF's limit
		}
		b, err := aes.NewCipher(k)
		if err != nil {
			panic(err) // unreachable: 16 bytes is an AES key
		}
		return b
	}
	return &DataShaper{hp: key("tsubasa quic data hp v1"), cid: key("tsubasa quic data cid v1"), client: client}
}

// Overhead is how many bytes this end's Wrap adds to a packet: exactly, since
// the lengths of what goes on the wire are worked out from it.
func (d *DataShaper) Overhead() int {
	if d.client {
		return DataOverheadClient
	}
	return DataOverheadServer
}

// connID is the connection ID of a session's path: the first eight bytes of the
// session id and path number encrypted.
func (d *DataShaper) connID(hdr []byte) [connIDLen]byte {
	var in, out [aes.BlockSize]byte
	copy(in[:4], hdr[:4])
	in[4] = hdr[4] & 0x7f // the path, from the top byte of the counter
	d.cid.Encrypt(out[:], in[:])
	var id [connIDLen]byte
	copy(id[:], out[:])
	return id
}

func (d *DataShaper) mask(sample []byte) [aes.BlockSize]byte {
	var m [aes.BlockSize]byte
	d.hp.Encrypt(m[:], sample[:shortSample])
	return m
}

// Wrap returns pkt as it goes on the wire. pkt must be a data packet: twelve
// bytes of header and at least sixteen sealed.
func (d *DataShaper) Wrap(pkt []byte) []byte {
	return d.WrapTo(make([]byte, 0, DataOverheadClient+len(pkt)), pkt)
}

// WrapTo appends pkt's wire form onto dst[:0] and returns it, avoiding heap
// allocations when callers pass a pooled buffer.
func (d *DataShaper) WrapTo(dst, pkt []byte) []byte {
	if len(pkt) < shortHdrInner+shortSample {
		panic("mimic: a data packet shorter than its header and tag")
	}
	out := dst[:0]
	out = append(out, 0x40|byte(mrand.Uint32())&0x3f) // short header, fixed bit; the rest as if masked
	if d.client {
		id := d.connID(pkt)
		out = append(out, id[:]...)
	}
	at := len(out)
	out = append(out, pkt...)
	m := d.mask(out[at+shortHdrInner:])
	for i := 0; i < shortHdrInner; i++ {
		out[at+i] ^= m[i]
	}
	return out
}

// headerAt is where the masked header begins in a packet this end receives: a
// server reads packets with a connection ID, a client packets without.
func (d *DataShaper) headerAt() int {
	if d.client {
		return 1
	}
	return 1 + connIDLen
}

// Unwrap returns the data packet a wire datagram carries. A datagram that is
// not a short-header packet, is too short, or (at a server) whose connection ID
// is not the one its session and path have, is ErrNotData.
func (d *DataShaper) Unwrap(b []byte) ([]byte, error) {
	at := d.headerAt()
	if len(b) < at+shortHdrInner+shortSample || b[0]&0xc0 != 0x40 {
		return nil, ErrNotData
	}
	out := make([]byte, len(b)-at)
	copy(out, b[at:])
	m := d.mask(out[shortHdrInner:])
	for i := 0; i < shortHdrInner; i++ {
		out[i] ^= m[i]
	}
	if !d.client {
		id := d.connID(out)
		if subtle.ConstantTimeCompare(id[:], b[1:1+connIDLen]) != 1 {
			return nil, ErrNotData
		}
	}
	return out, nil
}

// UnwrapInPlace unmasks b in place and returns b[at:], avoiding per-packet
// allocations when the caller owns b.
func (d *DataShaper) UnwrapInPlace(b []byte) ([]byte, error) {
	at := d.headerAt()
	if len(b) < at+shortHdrInner+shortSample || b[0]&0xc0 != 0x40 {
		return nil, ErrNotData
	}
	out := b[at:]
	m := d.mask(out[shortHdrInner:])
	for i := 0; i < shortHdrInner; i++ {
		out[i] ^= m[i]
	}
	if !d.client {
		id := d.connID(out)
		if subtle.ConstantTimeCompare(id[:], b[1:1+connIDLen]) != 1 {
			return nil, ErrNotData
		}
	}
	return out, nil
}

// PeekSID is the session id of a wire datagram, without unwrapping the rest: for
// a server with several passwords to find the one a datagram is under. At a
// server the connection ID is checked too, so a datagram under another password
// says so here.
func (d *DataShaper) PeekSID(b []byte) (sid uint32, ok bool) {
	at := d.headerAt()
	if len(b) < at+shortHdrInner+shortSample || b[0]&0xc0 != 0x40 {
		return 0, false
	}
	m := d.mask(b[at+shortHdrInner:])
	var hdr [5]byte
	for i := range hdr {
		hdr[i] = b[at+i] ^ m[i]
	}
	if !d.client {
		id := d.connID(hdr[:])
		if subtle.ConstantTimeCompare(id[:], b[1:1+connIDLen]) != 1 {
			return 0, false
		}
	}
	return uint32(hdr[0])<<24 | uint32(hdr[1])<<16 | uint32(hdr[2])<<8 | uint32(hdr[3]), true
}
