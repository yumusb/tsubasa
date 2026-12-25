// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"encoding/binary"
	"errors"

	"github.com/AFK-in-RL/tsubasa/internal/fec"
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
//	BMEMBER = 0x10 | as MEMBER, of a stripe of datagrams, or of what goes beside a download
//	BREPAIR = 0x11 | first uv | span uv | 2k+uncut uv | seed u32 | len uv | coded[len]
//	AGAIN   = 0x12 | thousandths uv
//	WAYS    = 0x13 | ... (arrivals.appendWays)
//	WREPAIR = 0x14 | as REPAIR, of a stripe whose packets are coded whole
//	COPY    = 0x15, any number of times
//	LAST    = 0x18 + flags (1 FIN, 2 brief) | id uv | off uv | data | index u8 | off u16
//	LREPAIR = 0x1C + flags (1 uncut, 2 brief) | back u24 | span u16 | k-1 u8 | r u16 | coded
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
	fTally    = 0x0D // the state of the account of what has arrived at the sender of this, and what it holds of each stripe (tally.go)
	fWindows  = 0x0E // how far ahead of its reader the sender of this lets a stream be sent, and all streams together: said once
	fGone     = 0x0F // the sender of this has ended the connection, or never had it: a report named a packet it never sent

	// To a peer that announces crypto.Cap312, and no other:
	fBriefMember = 0x10
	fBriefRepair = 0x11 // uncut: the packets are coded whole, not as halves
	fAgain       = 0x12 // how likely the way to the sender of it loses the packet after one it lost (arrivals.lostAgain); goes with a report
	fWays        = 0x13 // how far each path has got; goes with a report
	fCopy        = 0x15 // the packet has gone by its stripe's path as well, and this says nothing of what came by that; ahead of its content, as reports are
	fWholeRepair = 0x14 // a REPAIR of a stripe whose packets are coded whole
	// The last frame of a packet, which goes on to its end and so says no length:
	fLast       = 0x18 // a STREAM, with the packet's MEMBER behind its data
	fLastRepair = 0x1C // a REPAIR: how far back from this packet its stripe begins, and which repair of it this is in place of the seed

	flagFIN   = 0x01
	flagUncut = 0x01
	flagBrief = 0x02
)

var errShort = errors.New("stream: frame truncated")

func putUv(b []byte, v uint64) []byte { return binary.AppendUvarint(b, v) }

type reader struct {
	b   []byte
	pn  uint64 // the packet's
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
	brief bool // of a stripe of datagrams
	uncut bool // a repair of one whose packets are coded whole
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

// streamHead is what the header of a STREAM frame takes: the most, for up to n bytes.
func streamHead(id, off uint64, n int) int { return 2 + uvLen(id) + uvLen(off) + uvLen(uint64(n)) }

// repairHead is what a REPAIR frame takes besides the symbol, and what the symbol is longer by
// than the packet it is of (fec.Block.E); shorts, in its short form.
func repairHead(first uint64, shorts bool) int {
	if shorts {
		return 1 + 3 + 2 + 1 + 2 + 2
	}
	return 1 + uvLen(first) + 2 + 2 + 4 + 2 + 2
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

// appendLast is a STREAM up to its data, in the form that ends the packet, and endLast what
// goes behind the data: the packet's MEMBER. The LAST begins at in b.
func appendLast(b []byte, id, off uint64, fin bool) []byte {
	typ := byte(fLast)
	if fin {
		typ |= flagFIN
	}
	return putUv(putUv(append(b, typ), id), off)
}

func endLast(b []byte, at, index int, brief bool, off uint64) []byte {
	if brief {
		b[at] |= flagBrief
	}
	return append(b, byte(index), byte(off>>8), byte(off))
}

// lastTail is what endLast takes, and lastMore what a LAST leaves its data beyond what a
// STREAM and a MEMBER do.
const (
	lastTail = 1 + 2
	lastMore = 1 + 2 + memberRoom - lastTail
)

// appendLastRepair is a REPAIR in the form that ends the packet, the stripe's first
// packet back before it.
func appendLastRepair(b []byte, back, span uint64, k int, brief, uncut bool, r int, coded []byte) []byte {
	typ := byte(fLastRepair)
	if brief {
		typ |= flagBrief
	}
	if uncut {
		typ |= flagUncut
	}
	b = append(b, typ, byte(back>>16), byte(back>>8), byte(back), byte(span>>8), byte(span), byte(k-1), byte(r>>8), byte(r))
	return append(b, coded...)
}

func appendRepair(b []byte, first, span uint64, k int, brief, uncut bool, r int, coded []byte) []byte {
	typ, n := byte(fRepair), uint64(k)
	if brief {
		typ, n = fBriefRepair, n<<1
		if uncut {
			n |= 1
		}
	} else if uncut {
		typ = fWholeRepair
	}
	b = putUv(putUv(putUv(append(b, typ), first), span), n)
	b = binary.BigEndian.AppendUint32(b, fec.RepairSeed(0, r))
	b = putUv(b, uint64(len(coded)))
	return append(b, coded...)
}

// memberRoom is the most a MEMBER frame takes: a packet that may be of a
// stripe is filled that much short of the packet size.
const memberRoom = 1 + 2 + 3

func appendMember(b []byte, index int, brief bool, off uint64) []byte {
	typ := byte(fMember)
	if brief {
		typ = fBriefMember
	}
	return putUv(putUv(append(b, typ), uint64(index)), off)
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

// inlineFrames is room for the frames most packets have: a STREAM and its
// MEMBER, a TALLY ahead of them, and one more.
const inlineFrames = 4

// parsePacketInto splits a packet into its number, how far below that the
// sender's watermark is, and its frames, which it appends to room: a packet
// of no more frames than room has space for takes no allocation.
func parsePacketInto(p []byte, room []frame) (pn, below uint64, frames []frame, err error) {
	r := &reader{b: p}
	out := room[:0]
	if len(p) > 0 && p[0] == 0 {
		r.byte()
		n := r.uv()
		if r.err != nil || n > uint64(len(r.b)) {
			return 0, 0, nil, errShort
		}
		if out, err = parseFrames(&reader{b: r.b[:n]}, out, true); err != nil {
			return 0, 0, nil, err
		}
		if r.b = r.b[n:]; len(r.b) == 0 {
			return 0, 0, out, nil // reports alone
		}
	}
	pn = r.uv()
	below = r.uv()
	if r.err != nil || pn == 0 {
		return 0, 0, nil, errShort
	}
	r.pn = pn
	if out, err = parseFrames(r, out, false); err != nil {
		return 0, 0, nil, err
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

// Idle says that a packet has nothing in it of what goes on the streams: reports, or a
// ping that keeps the connection.
func Idle(p []byte) bool {
	r := &reader{b: ownPart(p)}
	r.uv() // its number
	r.uv() // and the watermark
	return r.err != nil || len(r.b) == 1 && r.b[0] == fPing
}

// AckEliciting says that whoever has a packet says so in a moment: there is more in it
// than reports.
func AckEliciting(p []byte) bool { return len(ownPart(p)) > 0 }

// isReport says that a frame is of what arrived at its sender, or of the packet itself,
// and goes ahead of its content.
func isReport(typ byte) bool {
	return typ == fTally || typ == fGone || typ == fAgain || typ == fWays || typ == fCopy
}

// parseFrames reads frames to the end of r, onto out: reports and nothing
// else in a packet's reports, and none of them in the rest.
func parseFrames(r *reader, out []frame, reports bool) ([]frame, error) {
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
		case fPing, fGone, fCopy:
		case fAgain:
			f.id = r.uv()
		case fWays:
			from := r.b
			for n := r.uv(); n > 0 && r.err == nil; n-- {
				r.byte()
				r.uv()
			}
			f.data = from[:len(from)-len(r.b)]
		case fTally:
			if f.tally = readTally(r); f.tally == nil {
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
		case fLast, fLast | flagFIN, fLast | flagBrief, fLast | flagFIN | flagBrief:
			member := frame{typ: fMember, brief: f.typ&flagBrief != 0}
			f.typ, f.fin = fStream, f.typ&flagFIN != 0
			f.id = r.uv()
			f.off = r.uv()
			f.data = r.bytes(len(r.b) - lastTail)
			if t := r.bytes(lastTail); t != nil {
				member.id, member.off = uint64(t[0]), uint64(binary.BigEndian.Uint16(t[1:]))
				out, f = append(out, f), member
			}
		case fLastRepair, fLastRepair | flagUncut, fLastRepair | flagBrief, fLastRepair | flagUncut | flagBrief:
			f.brief, f.uncut = f.typ&flagBrief != 0, f.typ&flagUncut != 0
			f.typ = fRepair
			if h := r.bytes(8); h != nil {
				f.off = r.pn - min(uint64(h[0])<<16|uint64(h[1])<<8|uint64(h[2]), r.pn) // 0: of no stripe there is
				f.max, f.id = uint64(binary.BigEndian.Uint16(h[3:])), uint64(h[5])+1
				f.seed = fec.RepairSeed(0, int(binary.BigEndian.Uint16(h[6:])))
				f.data = r.bytes(len(r.b))
			}
		case fMember, fBriefMember:
			f.typ, f.brief = fMember, f.typ == fBriefMember
			f.id = r.uv()
			f.off = r.uv()
		case fRepair, fBriefRepair, fWholeRepair:
			f.typ, f.brief, f.uncut = fRepair, f.typ == fBriefRepair, f.typ == fWholeRepair
			f.off = r.uv()
			f.max = r.uv()
			f.id = r.uv()
			if f.brief {
				f.uncut, f.id = f.id&1 != 0, f.id>>1
			}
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
