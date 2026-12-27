// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"encoding/binary"
	"errors"
	mrand "math/rand/v2"
	"slices"
)

// A browser's QUIC Initial datagrams are padded to one size -- 1250 bytes for
// the Chrome captured here -- so that the path sees the same shape every
// connection, and the ClientHello, too large for one, is spread over two of
// them. AssembleClientInitial does the same (chaff.go).

// FlightParams shapes an Initial flight.
type FlightParams struct {
	DCID         []byte // the Destination Connection ID; 8 bytes for the captured Chrome
	SCID         []byte // the Source Connection ID; empty for the captured Chrome
	DatagramSize int    // pad every datagram to this; 1250 for the captured Chrome
	FirstPacket  uint64 // the first packet number (the next datagram uses the next number)
	Token        []byte // that the site gave the browser the last time, if any

	// Rand, when set, has each packet's frames laid out as a browser's (scatter), drawn from it.
	// Front is then how much of its beginning the first packet of the hello has (share).
	Rand  *mrand.Rand
	Front int
}

// initialHeaderOverhead is the bytes an Initial packet's long header takes
// before its payload, for the given connection IDs and token, a two-byte length
// field and a one-byte packet number.
func initialHeaderOverhead(dcid, scid, token []byte) int {
	return 1 + 4 + 1 + len(dcid) + 1 + len(scid) + varintLen(uint64(len(token))) + len(token) + 2 + 1
}

// AssembleClientInitial returns the datagrams of a client's Initial flight
// carrying hello, each DatagramSize bytes, sealed under the client Initial keys
// of p.DCID.
func (s InitialSecrets) AssembleClientInitial(hello []byte, p FlightParams) ([][]byte, error) {
	return assembleInitial(s.Client, hello, p)
}

// assembleInitial packs stream, the handshake bytes, into Initial packets.
func assembleInitial(keys InitialKeys, stream []byte, p FlightParams) ([][]byte, error) {
	if p.DatagramSize < 1200 {
		// A client's Initial-carrying datagram must be at least 1200 bytes (RFC
		// 9000 section 14.1); below that a real path may drop it, and no browser
		// sends one smaller.
		return nil, errors.New("mimic: DatagramSize below the QUIC minimum of 1200")
	}
	if len(p.DCID) > 20 || len(p.SCID) > 20 {
		return nil, errors.New("mimic: connection ID longer than QUIC allows")
	}
	room := p.DatagramSize - initialHeaderOverhead(p.DCID, p.SCID, p.Token) - keys.aead.Overhead()
	if room < 256 {
		return nil, errors.New("mimic: DatagramSize too small for the headers")
	}
	if len(stream) > maxCryptoStream {
		return nil, errors.New("mimic: handshake bytes exceed the stream bound")
	}
	var out [][]byte
	for i, runs := range share(len(stream), room, p.Front) {
		pn := p.FirstPacket + uint64(i)
		n := numberLen(pn)
		// The Length field counts the packet number and the payload-with-tag
		// (RFC 9000 section 17.2).
		hdr := buildInitialHeader(p.DCID, p.SCID, p.Token, 1+room+keys.aead.Overhead(), pn, n)
		pkt, err := keys.Seal(hdr, n, pn, scatter(p.Rand, stream, runs, room+1-n))
		if err != nil {
			return nil, err
		}
		out = append(out, pkt)
	}
	return out, nil
}

// buildInitialHeader writes the unprotected long header of an Initial packet
// through a packet number of n bytes: the token, the payload length (which must
// count the packet number and the tag) in two bytes.
func buildInitialHeader(dcid, scid, token []byte, payloadLen int, pn uint64, n int) []byte {
	h := []byte{0xc0 | byte(n-1)} // long header, fixed bit, type Initial, the packet number's length
	h = append(h, 0, 0, 0, 1)
	h = append(h, byte(len(dcid)))
	h = append(h, dcid...)
	h = append(h, byte(len(scid)))
	h = append(h, scid...)
	h = append(appendVarint(h, uint64(len(token)), 0), token...)
	h = appendVarint(h, uint64(payloadLen), 2) // length, in two bytes as browsers write it
	return append(h, binary.BigEndian.AppendUint32(nil, uint32(pn))[4-n:]...)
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
// and the packets' numbers as they came. A byte that is not a packet of the
// flight is an error, never skipped. The keys are those of pick's direction.
// dcid, when not nil, is the Destination Connection ID the flight was keyed from
// (a client reading the server's flight knows it); when nil, the first packet's
// own is used (a server reading the client's flight).
func openInitial(datagrams [][]byte, dcid []byte, pick func(InitialSecrets) InitialKeys) (stream, hdrDCID, hdrSCID []byte, numbers []uint64, err error) {
	var cs CryptoStream
	var keys InitialKeys
	started := false
	for _, d := range datagrams {
		for off := 0; off < len(d); {
			h, err := ParseInitialHeader(d[off:])
			if err != nil {
				return nil, nil, nil, nil, err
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
					return nil, nil, nil, nil, err
				}
				keys = pick(secrets)
			}
			_, pn, payload, err := keys.Open(d[off:off+h.End], h.PNOffset, -1)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			numbers = append(numbers, pn)
			frames, err := ParseFrames(payload)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			for _, f := range frames {
				if f.Type == FrameCrypto {
					cs.Add(f.Offset, f.Data)
				}
			}
			off += h.End
		}
	}
	return cs.Contiguous(), hdrDCID, hdrSCID, numbers, nil
}

// ackFrame acknowledges the packets of the numbers given, in any order and with repeats, at once.
func ackFrame(numbers []uint64) []byte {
	numbers = slices.Compact(slices.Sorted(slices.Values(numbers)))
	type run struct{ first, last uint64 }
	var runs []run // the highest first
	for _, pn := range slices.Backward(numbers) {
		if k := len(runs) - 1; k >= 0 && runs[k].first == pn+1 {
			runs[k].first = pn
		} else {
			runs = append(runs, run{pn, pn})
		}
	}
	b := appendVarint([]byte{FrameAck}, runs[0].last, 0)
	b = appendVarint(append(b, 0), uint64(len(runs)-1), 0)
	b = appendVarint(b, runs[0].last-runs[0].first, 0)
	for k, r := range runs[1:] {
		b = appendVarint(b, runs[k].first-r.last-2, 0)
		b = appendVarint(b, r.last-r.first, 0)
	}
	return b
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
