// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"encoding/binary"
	"errors"
)

// A packet of the stream layer is what one STREAM frame of the tunnel carries.
// It has two parts, either of which may be missing:
//
//	packet  = [ 0x00 | n uv | report[n] ] [ pn uv | below uv | frame... ]
//	report  = TALLY | SEEN, either
//
// What an end says of what arrived there -- the reports -- is not itself
// something that must arrive: the next report says it again. So it has no
// number, asks for no acknowledgement and is no part of a stripe. The rest,
// the packet's own content, has a number (from 1, so its first byte is never
// 0), asks to be acknowledged, and is what a stripe is made of.
//
//	STREAM  = 0x01 | flags u8 (1 FIN) | id uv | off uv | len uv | data[len]
//	MAXDATA = 0x03 | id uv (0: the whole connection) | max uv
//	RESET   = 0x04 | id uv | code u8
//	OPEN    = 0x05 | id uv | alen u8 | addr[alen]
//	PING    = 0x06
//	REPAIR  = 0x07 | first uv | span uv | k uv | seed u32 | len uv | coded[len]
//	MEMBER  = 0x0B | index uv | off uv
//	SEEN    = 0x0C | lost uv | of uv
//	TALLY   = 0x0D | ... (tally.go)
//	WINDOWS = 0x0E | stream uv | conn uv
//	GONE    = 0x0F
//
// (uv: an unsigned varint.) below is how far under pn the sender's watermark
// is: the first packet of the oldest stripe it still keeps (stripe.go).
const (
	fStream   = 0x01
	fMaxData  = 0x03
	fReset    = 0x04
	fOpen     = 0x05
	fPing     = 0x06
	fRepair   = 0x07 // a repair symbol of the stripe that begins at packet first, spans span packet numbers beyond it and has k packets, each coded as two halves (stripe.go)
	fAckFreq  = 0x09 // how often the sender of it wants its packets acknowledged: sequence, every so many packets, at most so many microseconds late
	fDatagram = 0x0A // a datagram on a stream, sent once (datagram.go): stream, length, data
	fMember   = 0x0B // the packet is of a stripe: its index there, and how far below its number the stripe's first packet is; the last frame of the packet
	fSeen     = 0x0C // of the last so many packet numbers the sender of this has judged, how many never arrived (stripe.go, inbound)
	fTally    = 0x0D // the state of the account of what has arrived at the sender of this, and what it holds of each stripe (tally.go)
	fWindows  = 0x0E // how far ahead of its reader the sender of this lets a stream be sent, and all streams together: said once
	fGone     = 0x0F // the receiver has been talking to another connection: its report named a packet the sender never sent

	flagFIN = 0x01
)

var errShort = errors.New("stream: frame truncated")

func putUv(b []byte, v uint64) []byte { return binary.AppendUvarint(b, v) }

type reader struct {
	b   []byte
	err error
}

func (r *reader) uv() uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.err = errShort
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *reader) byte() byte {
	if r.err != nil || len(r.b) < 1 {
		r.err = errShort
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *reader) bytes(n int) []byte {
	if r.err != nil || n < 0 || len(r.b) < n {
		r.err = errShort
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// frame is one parsed frame. data and addr alias the packet.
type frame struct {
	typ   byte
	id    uint64
	off   uint64
	fin   bool
	data  []byte
	max   uint64
	code  byte
	addr  string
	seed  uint32 // REPAIR: the coefficients' seed (first in off, span in max, k in id, the symbol in data)
	tally *tally // TALLY
}

// streamFrameOverhead is the most a STREAM frame's header can take besides its data.
const streamFrameOverhead = 1 + 1 + 10 + 10 + 10

func appendStream(b []byte, id, off uint64, data []byte, fin bool) []byte {
	return append(appendStreamHeader(b, id, off, uint64(len(data)), fin), data...)
}

// appendStreamHeader is a STREAM frame up to its data, for n bytes to follow.
func appendStreamHeader(b []byte, id, off, n uint64, fin bool) []byte {
	var flags byte
	if fin {
		flags |= flagFIN
	}
	b = append(b, fStream, flags)
	b = putUv(b, id)
	b = putUv(b, off)
	return putUv(b, n)
}

func appendRepair(b []byte, first, span uint64, k int, seed uint32, coded []byte) []byte {
	b = append(b, fRepair)
	b = putUv(b, first)
	b = putUv(b, span)
	b = putUv(b, uint64(k))
	b = binary.BigEndian.AppendUint32(b, seed)
	b = putUv(b, uint64(len(coded)))
	return append(b, coded...)
}

func appendSeen(b []byte, lost, of uint64) []byte {
	return putUv(putUv(append(b, fSeen), lost), of)
}

// memberRoom is the most a MEMBER frame takes: a packet that may be of a
// stripe is filled that much short of the packet size.
const memberRoom = 1 + 2 + 3

func appendMember(b []byte, index int, off uint64) []byte {
	return putUv(putUv(append(b, fMember), uint64(index)), off)
}

func appendDatagram(b []byte, id uint64, p []byte) []byte {
	b = putUv(putUv(append(b, fDatagram), id), uint64(len(p)))
	return append(b, p...)
}

func appendOpen(b []byte, id uint64, addr string) []byte {
	b = append(b, fOpen)
	b = putUv(b, id)
	b = append(b, byte(len(addr)))
	return append(b, addr...)
}

func appendWindows(b []byte, stream, conn uint64) []byte {
	return putUv(putUv(append(b, fWindows), stream), conn)
}

func appendMaxData(b []byte, id, max uint64) []byte {
	b = append(b, fMaxData)
	b = putUv(b, id)
	return putUv(b, max)
}

func appendAckFreq(b []byte, seq, every, delayUs uint64) []byte {
	return putUv(putUv(putUv(append(b, fAckFreq), seq), every), delayUs)
}

func appendReset(b []byte, id uint64, code byte) []byte {
	b = append(b, fReset)
	b = putUv(b, id)
	return append(b, code)
}

const inlineFrames = 4

// parsePacketInto splits a packet into its number, how far below that the
// sender's watermark is, and its frames. The frames may alias out.
func parsePacketInto(p []byte, out []frame) (pn, below uint64, frames []frame, err error) {
	return parsePacketIntoWithTally(p, out, nil)
}

func parsePacketIntoWithTally(p []byte, out []frame, tallyDst *tally) (pn, below uint64, frames []frame, err error) {
	r := &reader{b: p}
	out = out[:0]
	if len(p) > 0 && p[0] == 0 {
		r.byte()
		n := r.uv()
		if r.err != nil || n > uint64(len(r.b)) {
			return 0, 0, nil, errShort
		}
		if out, err = parseFrames(&reader{b: r.b[:n]}, out, true, tallyDst); err != nil {
			return 0, 0, nil, err
		}
		if r.b = r.b[n:]; len(r.b) == 0 {
			if len(out) == 0 {
				return 0, 0, nil, nil
			}
			return 0, 0, out, nil // reports alone
		}
	}
	pn = r.uv()
	below = r.uv()
	if r.err != nil || pn == 0 {
		return 0, 0, nil, errShort
	}
	if out, err = parseFrames(r, out, false, nil); err != nil {
		return 0, 0, nil, err
	}
	if len(out) == 0 {
		return pn, below, nil, nil
	}
	return pn, below, out, nil
}

// reportPart puts reports ahead of a packet's own content, which follows in
// b: nothing, for none.
func reportPart(b, reports []byte) []byte {
	if len(reports) == 0 {
		return b
	}
	return append(putUv(append(b, 0), uint64(len(reports))), reports...)
}

// ownPart is a packet without its reports: its own content, which is what a
// stripe holds of it. Empty for a packet of reports alone.
func ownPart(p []byte) []byte {
	if len(p) == 0 || p[0] != 0 {
		return p
	}
	r := &reader{b: p[1:]}
	n := r.uv()
	if r.err != nil || n > uint64(len(r.b)) {
		return nil
	}
	return r.b[n:]
}

// isReport says that a frame is of what arrived at its sender.
func isReport(typ byte) bool { return typ == fTally || typ == fSeen || typ == fGone }

// parseFrames reads frames to the end of r, onto out: reports and nothing
// else in a packet's reports, and none of them in the rest.
func parseFrames(r *reader, out []frame, reports bool, tallyDst *tally) ([]frame, error) {
	tallyUsed := false
	for len(r.b) > 0 && r.err == nil {
		f := frame{typ: r.byte()}
		if isReport(f.typ) != reports {
			return nil, errors.New("stream: a frame in the wrong part of its packet")
		}
		switch f.typ {
		case fStream:
			flags := r.byte()
			f.fin = flags&flagFIN != 0
			f.id = r.uv()
			f.off = r.uv()
			n := r.uv()
			if n > uint64(len(r.b)) {
				return nil, errShort
			}
			f.data = r.bytes(int(n))
		case fMaxData, fWindows:
			f.id = r.uv()
			f.max = r.uv()
		case fReset:
			f.id = r.uv()
			f.code = r.byte()
		case fOpen:
			f.id = r.uv()
			n := int(r.byte())
			f.addr = string(r.bytes(n))
		case fPing, fGone:
		case fTally:
			var dst *tally
			if !tallyUsed && tallyDst != nil {
				dst = tallyDst
				tallyUsed = true
			}
			if f.tally = readTallyInto(r, dst); f.tally == nil {
				return nil, errShort
			}
		case fSeen:
			f.off = r.uv()
			f.max = r.uv()
			if f.off > f.max {
				return nil, errShort
			}
		case fAckFreq:
			f.id = r.uv()
			f.max = r.uv()
			f.off = r.uv()
		case fDatagram:
			f.id = r.uv()
			n := r.uv()
			if n > uint64(len(r.b)) {
				r.err = errShort
				break
			}
			f.data = r.bytes(int(n))
		case fMember:
			f.id = r.uv()
			f.off = r.uv()
		case fRepair:
			f.off = r.uv()
			f.max = r.uv()
			f.id = r.uv()
			if sb := r.bytes(4); sb != nil {
				f.seed = binary.BigEndian.Uint32(sb)
			}
			f.data = r.bytes(int(min(r.uv(), 1<<16)))
		default:
			return nil, errors.New("stream: unknown frame type")
		}
		if r.err != nil {
			return nil, r.err
		}
		out = append(out, f)
	}
	return out, r.err
}
