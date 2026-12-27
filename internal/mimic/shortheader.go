// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// After the handshake a QUIC connection sends packets with a short header: a first byte with
// the top bit clear and the next set, the destination connection ID when the peer chose one, a
// packet number of one to four bytes, and the sealed payload. The number and the low bits of the
// first byte are masked from a sample of the ciphertext. DataShaper gives a tunnel's data
// packets, session id (4) | counter (8) | sealed, that form:
//
//	client to server:  first byte | connection ID (8) | masked(session id | counter) | sealed
//	server to client:  first byte |                     masked(session id | counter) | sealed
//
// A browser's own connection ID is empty, so what a server sends it carries none. The client's
// carries eight bytes that a server would have issued: here a function of the session and the
// path under a key from the password, the same for every packet of a path, so that nobody sees
// that two paths belong together. The masked bytes, twelve or in a session with short headers
// eight, stand where a packet number would, and nothing marks where that ends. The mask is AES
// of the first sixteen sealed bytes under a key from the password.
//
// What a client says on a flow come back before the server has answered goes behind its hello,
// in packets of the kind a browser puts such data in (0-RTT):
//
//	first byte | version (4) | 8 | the hello's destination ID (8) | 0 | length (2) |
//		masked(session id | counter) | sealed
//
// This hides the header from those without the password, and authenticates nothing: the sealing
// inside does that.

const (
	// EarlyOverhead is what a packet behind the hello has more of than one after the answer.
	EarlyOverhead = earlyHeader - DataOverheadClient

	// DataOverheadClient and DataOverheadServer are what a DataShaper adds to a
	// packet at each end: the first byte and, at a client, the connection ID.
	// They differ, and an end that shapes its datagrams to exact lengths (to keep
	// out of a range a path drops) must count its own.
	DataOverheadClient = 1 + connIDLen
	DataOverheadServer = 1

	connIDLen   = 8
	shortSample = 16 // the sealed bytes the mask is made from
	earlyHeader = 1 + 4 + 1 + connIDLen + 1 + 2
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

// flowID is what tells one flow of a path from the next in their connection IDs, drawn from the
// key its hello was made with: a site gives every connection an ID of its own.
func flowID(psk, x25519 []byte) []byte {
	b, err := hkdf.Expand(sha256.New, psk, "tsubasa quic flow|"+string(x25519), 4)
	if err != nil {
		panic(err) // unreachable
	}
	return b
}

// pathConnID is the connection ID of the data packets of a path that came back, on the flow
// whose hello was made with x25519.
func pathConnID(psk, x25519 []byte, sid uint32, path uint8) [connIDLen]byte {
	hdr := []byte{byte(sid >> 24), byte(sid >> 16), byte(sid >> 8), byte(sid), path}
	return NewDataShaper(psk, false).flowConnID(flowID(psk, x25519), hdr)
}

// IsEarly reports whether a datagram is one packet of the kind that goes behind a hello.
func IsEarly(b []byte) bool {
	return len(b) > earlyHeader && b[0]&0xf0 == 0xd0 && binary.BigEndian.Uint32(b[1:]) == 1 && b[5] == connIDLen &&
		b[6+connIDLen] == 0 && int(binary.BigEndian.Uint16(b[earlyHeader-2:])) == 0x4000|(len(b)-earlyHeader)
}

// ErrNotData is a datagram that is not a data packet in this form.
var ErrNotData = errors.New("mimic: not a short-header data packet of this build")

// DataShaper wraps and unwraps data packets. It is safe for concurrent use.
type DataShaper struct {
	hp     cipher.Block // makes the mask
	cid    cipher.Block // makes connection IDs
	client bool         // a client writes connection IDs and reads packets without; a server the reverse
	flow   []byte       // a client's, on a flow come back (flowID)
	inner  int          // the bytes of a packet's header, which are masked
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
	return &DataShaper{hp: key("tsubasa quic data hp v1"), cid: key("tsubasa quic data cid v1"), client: client, inner: crypto.HeaderSize}
}

// Short is d for the packets of a session with short headers (crypto.Cap312).
func (d *DataShaper) Short() *DataShaper {
	s := *d
	s.inner = crypto.ShortHeader
	return &s
}

// Overhead is how many bytes this end's wrap puts ahead of a packet: exactly, since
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
	b := d.idBlock(hdr, nil)
	return [connIDLen]byte(b[:connIDLen])
}

// flowConnID is that of one flow of the path: what tells the flow from others, and four bytes of
// it, the session id and the path number encrypted.
func (d *DataShaper) flowConnID(flow, hdr []byte) (id [connIDLen]byte) {
	b := d.idBlock(hdr, flow)
	copy(id[copy(id[:], flow):], b[:])
	return id
}

func (d *DataShaper) idBlock(hdr, flow []byte) (out [aes.BlockSize]byte) {
	var in [aes.BlockSize]byte
	copy(in[:4], hdr[:4])
	in[4] = hdr[4] & 0x7f // the path, from the top byte of the counter
	if flow != nil {
		in[5] = 1
		copy(in[6:], flow)
	}
	d.cid.Encrypt(out[:], in[:])
	return out
}

// known reports whether id is a connection ID of the session and path in hdr.
func (d *DataShaper) known(id, hdr []byte) bool {
	a, b := d.connID(hdr), d.flowConnID(id[:4], hdr)
	return subtle.ConstantTimeCompare(a[:], id)|subtle.ConstantTimeCompare(b[:], id) == 1
}

func (d *DataShaper) mask(sample []byte) [aes.BlockSize]byte {
	var m [aes.BlockSize]byte
	d.hp.Encrypt(m[:], sample[:shortSample])
	return m
}

// Wrap returns pkt as it goes on the wire. pkt must be a data packet: its header
// and at least sixteen sealed bytes.
func (d *DataShaper) Wrap(pkt []byte) []byte {
	return d.WrapIn(append(make([]byte, d.Overhead(), d.Overhead()+len(pkt)), pkt...), d.Overhead())
}

// WrapIn is Wrap of the packet that begins at bytes into b, Overhead of them or more:
// the datagram is made there.
func (d *DataShaper) WrapIn(b []byte, at int) []byte {
	pkt := b[at:]
	if len(pkt) < d.inner+shortSample {
		panic("mimic: a data packet shorter than its header and tag")
	}
	b = b[at-d.Overhead():]
	if d.client {
		id := d.connID(pkt)
		if d.flow != nil {
			id = d.flowConnID(d.flow, pkt)
		}
		copy(b[1:], id[:])
	}
	m := d.mask(pkt[d.inner:])
	for i := range d.inner {
		pkt[i] ^= m[i]
	}
	// Short header, fixed bit. The next is the spin bit, which nothing masks: no browser sets it,
	// and a server gives back what its client sent. The rest is as if masked, by a byte of the mask
	// that hides nothing else.
	b[0] = 0x40 | m[d.inner]&0x1f
	return b
}

// wrapEarly is Wrap for a packet that goes behind the hello of a flight to dcid.
func (d *DataShaper) wrapEarly(dcid, pkt []byte) []byte {
	b := make([]byte, 0, earlyHeader+len(pkt))
	b = append(append(append(b, 0, 0, 0, 0, 1, connIDLen), dcid...), 0)
	b = append(binary.BigEndian.AppendUint16(b, 0x4000|uint16(len(pkt))), pkt...)
	m := d.mask(b[earlyHeader+d.inner:])
	for i := range d.inner {
		b[earlyHeader+i] ^= m[i]
	}
	b[0] = 0xd0 | m[d.inner]&0x0f
	return b
}

// headerAt is where the masked header begins in a packet this end receives: a
// server reads packets with a connection ID (or behind a hello), a client packets
// without. 0: it is no such packet.
func (d *DataShaper) headerAt(b []byte) int {
	at := 1
	switch {
	case !d.client && IsEarly(b):
		at = earlyHeader
	case len(b) == 0 || b[0]&0xc0 != 0x40:
		return 0
	case !d.client:
		at += connIDLen
	}
	if len(b) < at+d.inner+shortSample {
		return 0
	}
	return at
}

// UnwrapIn returns the data packet a wire datagram carries, where it lies: b is
// spent. A datagram that is not a short-header packet, is too short, or (at a
// server) whose connection ID is not one its session and path have, is
// ErrNotData.
func (d *DataShaper) UnwrapIn(b []byte) ([]byte, error) {
	hdr, at := d.header(b)
	if at == 0 {
		return nil, ErrNotData
	}
	b = b[at:]
	copy(b, hdr[:d.inner])
	return b, nil
}

// PeekSID is the session id of a wire datagram, without unwrapping the rest: for
// a server with several passwords to find the one a datagram is under. At a
// server the connection ID is checked too, so a datagram under another password
// says so here.
func (d *DataShaper) PeekSID(b []byte) (sid uint32, ok bool) {
	hdr, at := d.header(b)
	return binary.BigEndian.Uint32(hdr[:]), at != 0
}

// header is the header of the packet a wire datagram carries, in the first inner bytes, and
// where it is; 0: nowhere.
func (d *DataShaper) header(b []byte) (hdr [crypto.HeaderSize]byte, at int) {
	if at = d.headerAt(b); at == 0 {
		return hdr, 0
	}
	m := d.mask(b[at+d.inner:])
	for i := range d.inner {
		hdr[i] = b[at+i] ^ m[i]
	}
	if at == DataOverheadClient && !d.known(b[1:at], hdr[:]) {
		return [crypto.HeaderSize]byte{}, 0
	}
	return hdr, at
}
