// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"errors"
	mrand "math/rand/v2"
)

// A browser's QUIC Initial datagrams are padded to one size -- 1250 bytes for
// the Chrome captured here -- so that the path sees the same shape every
// connection, and the ClientHello, too large for one, is spread over two of
// them. AssembleClientInitial does the same: it cuts a ClientHello into CRYPTO
// frames, packs each into an Initial packet, and pads every datagram to
// DatagramSize.
//
// The frames here are laid out plainly: a CRYPTO frame with as much of the
// stream as fits, then PADDING. A browser interleaves CRYPTO with PING and
// PADDING in an order of its own; matching that exactly is a later refinement,
// driven by the capture, and does not change what any QUIC stack reads back.

// FlightParams shapes an Initial flight.
type FlightParams struct {
	DCID         []byte // the Destination Connection ID; 8 bytes for the captured Chrome
	SCID         []byte // the Source Connection ID; empty for the captured Chrome
	DatagramSize int    // pad every datagram to this; 1250 for the captured Chrome
	FirstPacket  uint64 // the first packet number (the next datagram uses the next number)
	Token        []byte // that the site gave the browser the last time, if any

	// Rand, when set, lays each datagram's frames out like a browser's: the
	// stream cut into several CRYPTO frames with PING and PADDING scattered among
	// them, drawn from this source. When nil, one CRYPTO frame and a PADDING run,
	// which is simpler to read in a test but not what a browser sends.
	Rand *mrand.Rand
}

// initialHeaderOverhead is the bytes an Initial packet's long header takes
// before its payload, for the given connection IDs and token, a two-byte length
// field and a one-byte packet number.
func initialHeaderOverhead(dcid, scid, token []byte) int {
	return 1 + 4 + 1 + len(dcid) + 1 + len(scid) + varintLen(uint64(len(token))) + len(token) + 2 + 1
}

// AssembleClientInitial returns the datagrams of a client's Initial flight
// carrying hello, each DatagramSize bytes, sealed under the client Initial keys
// of p.DCID. tagSize and the CRYPTO frame's own header are taken off the room
// for stream bytes in each datagram.
func (s InitialSecrets) AssembleClientInitial(hello []byte, p FlightParams) ([][]byte, error) {
	return assembleInitial(s.Client, hello, p, nil)
}

// assembleInitial packs stream (the handshake bytes) into Initial packets. lead,
// if non-nil, is a frame put at the front of the first packet (a server leads
// with an ACK); the rest is CRYPTO frames and PADDING.
func assembleInitial(keys InitialKeys, stream []byte, p FlightParams, lead []byte) ([][]byte, error) {
	if p.DatagramSize < 1200 {
		// A client's Initial-carrying datagram must be at least 1200 bytes (RFC
		// 9000 section 14.1); below that a real path may drop it, and no browser
		// sends one smaller.
		return nil, errors.New("mimic: DatagramSize below the QUIC minimum of 1200")
	}
	if len(p.DCID) > 20 || len(p.SCID) > 20 {
		return nil, errors.New("mimic: connection ID longer than QUIC allows")
	}
	overhead := initialHeaderOverhead(p.DCID, p.SCID, p.Token)
	room := p.DatagramSize - overhead - keys.aead.Overhead() // frame bytes per datagram
	if room < 64 {
		return nil, errors.New("mimic: DatagramSize too small for the headers")
	}
	// What one datagram carries at the least bounds how many a stream can need;
	// anything past that is a fault here, and must end in an error, not in
	// datagrams without end.
	if len(stream) > maxCryptoStream {
		return nil, errors.New("mimic: handshake bytes exceed the stream bound")
	}
	maxDatagrams := len(stream)/(room-16) + 2
	var out [][]byte
	var off uint64
	pn := p.FirstPacket
	first := true
	for first || int(off) < len(stream) {
		first = false
		if len(out) >= maxDatagrams {
			return nil, errors.New("mimic: the flight did not finish in the datagrams it can need")
		}
		var frames []byte
		leadLen := 0
		if lead != nil {
			frames = append(frames, lead...)
			leadLen = len(lead)
			lead = nil
		}
		if p.Rand != nil {
			// The same piece of the stream in this datagram whenever the flight is
			// sent: see chaffPayload.
			take := min(chaffShare(room-leadLen), len(stream)-int(off))
			frames = append(frames, chaffPayload(p.Rand, stream[off:int(off)+take], int(off), room-leadLen)...)
			off += uint64(take)
		} else {
			// As much of the stream as the room left holds, after the CRYPTO frame's
			// own header (type, offset, a two-byte length), then PADDING.
			cryptoHdr := 1 + varintLen(off) + 2
			take := room - len(frames) - cryptoHdr
			if take > len(stream)-int(off) {
				take = len(stream) - int(off)
			}
			if take < 0 {
				take = 0
			}
			if take > 0 {
				frames = AppendCryptoFrame(frames, off, stream[off:off+uint64(take)], 0, 2)
				off += uint64(take)
			}
			if pad := room - len(frames); pad > 0 {
				frames = append(frames, make([]byte, pad)...)
			}
		}
		// The Length field counts the packet number and the payload-with-tag
		// (RFC 9000 section 17.2): a one-byte packet number here.
		hdr := buildInitialHeader(p.DCID, p.SCID, p.Token, 1+len(frames)+keys.aead.Overhead(), pn)
		pkt, err := keys.Seal(hdr, 1, pn, frames)
		if err != nil {
			return nil, err
		}
		if len(pkt) != p.DatagramSize {
			return nil, errors.New("mimic: assembled datagram is not the target size")
		}
		out = append(out, pkt)
		pn++
	}
	return out, nil
}

// buildInitialHeader writes the unprotected long header of an Initial packet
// through a one-byte packet number: the token, the payload length (which must
// count the packet number and the tag) in two bytes.
func buildInitialHeader(dcid, scid, token []byte, payloadLen int, pn uint64) []byte {
	h := []byte{0xc0} // long header, fixed bit, type Initial, a one-byte packet number
	h = append(h, 0, 0, 0, 1)
	h = append(h, byte(len(dcid)))
	h = append(h, dcid...)
	h = append(h, byte(len(scid)))
	h = append(h, scid...)
	h = append(appendVarint(h, uint64(len(token)), 0), token...)
	h = appendVarint(h, uint64(payloadLen), 2) // length, in two bytes as browsers write it
	return append(h, byte(pn))
}

// varintLen is how many bytes the shortest encoding of v takes.
func varintLen(v uint64) int {
	switch {
	case v < 1<<6:
		return 1
	case v < 1<<14:
		return 2
	case v < 1<<30:
		return 4
	default:
		return 8
	}
}

// openInitial reads the Initial packets of one flight, in whatever order and
// however many times each came, and returns the CRYPTO stream they carry up to
// its first gap, the Destination and Source Connection IDs of the first packet,
// and the largest packet number among them. A byte that is not a packet of the
// flight is an error, never skipped. The keys are those of pick's direction.
// dcid, when not nil, is the Destination Connection ID the flight was keyed from
// (a client reading the server's flight knows it); when nil, the first packet's
// own is used (a server reading the client's flight).
func openInitial(datagrams [][]byte, dcid []byte, pick func(InitialSecrets) InitialKeys) (stream, hdrDCID, hdrSCID []byte, largest uint64, err error) {
	var cs CryptoStream
	var keys InitialKeys
	started := false
	for _, d := range datagrams {
		for off := 0; off < len(d); {
			h, err := ParseInitialHeader(d[off:])
			if err != nil {
				return nil, nil, nil, 0, err
			}
			if !started {
				started = true
				hdrDCID, hdrSCID = h.DCID, h.SCID
				from := dcid
				if from == nil {
					from = h.DCID
				}
				secrets, err := DeriveInitialSecrets(from)
				if err != nil {
					return nil, nil, nil, 0, err
				}
				keys = pick(secrets)
			}
			_, pn, payload, err := keys.Open(d[off:off+h.End], h.PNOffset, -1)
			if err != nil {
				return nil, nil, nil, 0, err
			}
			largest = max(largest, pn)
			frames, err := ParseFrames(payload)
			if err != nil {
				return nil, nil, nil, 0, err
			}
			for _, f := range frames {
				if f.Type == FrameCrypto {
					cs.Add(f.Offset, f.Data)
				}
			}
			off += h.End
		}
	}
	return cs.Contiguous(), hdrDCID, hdrSCID, largest, nil
}

// ReadClientInitialStream opens the datagrams of a client's Initial flight and
// returns the CRYPTO stream they carry, up to its first gap, and the Source
// Connection ID the client chose. Datagrams may be reordered. It does not look
// at what the stream is; ReadClientInitial parses it as a ClientHello.
func ReadClientInitialStream(datagrams [][]byte) (stream, scid []byte, err error) {
	stream, _, scid, _, err = openInitial(datagrams, nil, func(s InitialSecrets) InitialKeys { return s.Client })
	return stream, scid, err
}

// ReadClientInitial is the reverse of AssembleClientInitial: it returns the
// ClientHello the flight carries and the Source Connection ID the client chose.
// A byte missing from the stream, or a stream that is not a ClientHello, is an
// error.
func ReadClientInitial(datagrams [][]byte) (hello, scid []byte, err error) {
	raw, scid, err := ReadClientInitialStream(datagrams)
	if err != nil {
		return nil, nil, err
	}
	_, n, err := ParseClientHello(raw)
	if err != nil {
		return nil, nil, err
	}
	return raw[:n], scid, nil
}
