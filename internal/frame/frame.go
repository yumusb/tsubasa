// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package frame is the inner (encrypted) wire format of tsubasa. A frame is the
// plaintext that goes inside the AEAD; because it is encrypted, the padding it
// carries is indistinguishable from data on the wire, and the padding length
// (i.e. where real data ends) is hidden from the middlebox. Only the total
// ciphertext length is observable, and the sizing package chooses that length
// to dodge the drop window.
//
// Layouts (big-endian):
//
//	DATA      type=0x01 | realLen u16 | seq u32 | data[realLen]               | pad[*]
//	FRAG      type=0x02 | msgID u16 | seq u32 | off u16 | total u16 | fragLen u16 | data[fragLen] | pad[*]
//	KEEPALIVE type=0x03 |                                                      pad[*]
//	PROBEREQ  type=0x04 | gen u32 | n u8 | n×(size u16, count u8)            | pad[*]
//	PROBE     type=0x05 | gen u32 | size u16                                 | pad[*]
//	NACK      type=0x0D | n u8 | n×(gen u32 | have u16 | try u8)               | pad[*]
//	KEM       type=0x0E | kind u8 | n u8 | idx u8 | seed u32 | len u8 | data[len] | pad[*]
//	STREAM    type=0x0F | realLen u16 | token u32 | data[realLen]             | pad[*]
//
// The four that most datagrams are have a short form too (TypeStreamShort and those
// behind it), which says no length and has no padding.
//
// Behind a frame and its padding there may be fields (FlagFields): what the
// two ends tell each other beside the traffic.
package frame

import (
	"encoding/binary"
	"errors"
	"slices"
)

type Type byte

// The first byte of a datagram's plaintext holds the frame's type in its low
// six bits. The two above them are the datagram's own, whatever the frame.
const (
	// FlagFields: fields follow the frame and its padding, to the end of the
	// plaintext but for its last two bytes, which say how long they are.
	FlagFields byte = 0x80
	// FlagWant: the sender wants to be told now what has arrived on the path this
	// datagram goes by (FieldReport). It costs no byte, so a datagram with
	// no room left can still ask.
	FlagWant byte = 0x40

	typeBits byte = 0x3F
)

// A field is tag(1) | length(1) | value[length]. Fields are what the two ends
// tell each other beside the traffic: they ride behind whatever frame is
// going, or with no frame (TypeNone) when nothing is. A tag an end does not
// know is passed over by its length.
var ErrFields = errors.New("frame: fields out of bounds")

// The fields. A report says what has arrived on a path: it goes when the peer
// asks for one (FlagWant), and as often as the peer has declared it wants them
// (FieldEvery) while its packets arrive. A declaration is what an end says of
// itself or asks of its peer: its value follows a version (u16), it goes when
// it changes, and it goes again until the peer names that version in a
// FieldSeen.
const (
	// FieldReport: path u8 | ctr u64 | packets u64 | bytes u64 | recvAt u64 | hold u32 (Ack), and
	// of a path that TypeSource and TypeRepair come by: which of the last 128 packets have come,
	// a bit each, the newest the lowest of the first u64.
	FieldReport byte = 0x01
	// FieldSeen: n × (tag u8 | version u16), the declarations the sender has taken.
	FieldSeen byte = 0x02
	// FieldWantHops: nothing. Asks a relay (crypto.CapHops) how the hops
	// beyond it are doing; it answers with a FieldHops.
	FieldWantHops byte = 0x03
	// FieldHops: n × (hop u8 | round trip u16, ms | loss u16, of 65535 |
	// rate u32, kbit/s | winLo u16 | winHi u16), HopLen each: the relay's
	// own hop onward as hop 0, and those beyond it counted from there.
	FieldHops byte = 0x04

	// FieldFEC: redundancy u16 | lossQ16 u16 | flags u8 (FecCfg*): how the
	// peer is to repair what it sends this end.
	FieldFEC byte = 0x10
	// FieldShape: winLo u16 | winHi u16 | maxWire u16: the sizes the peer is
	// to keep what it sends this end out of, and under.
	FieldShape byte = 0x11
	// FieldCarry: u8, the most paths that may carry traffic at once (0: no
	// limit). A client's.
	FieldCarry byte = 0x12
	// FieldPorts: n × port u16, the ports a server listens on.
	FieldPorts byte = 0x13
	// FieldAddrs4, FieldAddrs6: n × (address | bits u8), the inner networks
	// this end holds, of four-byte and of sixteen-byte addresses. A client's.
	FieldAddrs4 byte = 0x14
	FieldAddrs6 byte = 0x15
	// FieldPlace: a datagram of another session of the same two ends, sealed
	// under its keys, that names this one (KeepMoved): this session takes
	// that one's place. A client's.
	FieldPlace byte = 0x16
	// FieldEvery: u32, microseconds: while packets of this end's arrive on a
	// path, the peer is to say what has arrived there that often. 0, or
	// never declared: only when asked (FlagWant).
	FieldEvery byte = 0x17
	// FieldHave: u64 | u32, the digest of all this end holds of the network it and
	// its peer are nodes of (mesh), and its half of the name of what the
	// two have open to one another (relay's talk).
	FieldHave byte = 0x18
	// FieldFrom: length u8 | address | port u16, where a node sees the other's
	// packets of path 0 come from. The end's that answered.
	FieldFrom byte = 0x19

	// The declarations are FieldDeclLo to FieldDeclHi.
	FieldDeclLo, FieldDeclHi byte = FieldFEC, FieldFrom
)

// HopLen is one hop's length in a FieldHops.
const HopLen = 13

// AckLen is a report's length as a field's value: path, ctr, packets,
// bytes, recvAt (u64 each but the first), hold (u32); and CameLen how much longer one is that
// says which packets have come.
const (
	AckLen  = 37
	CameLen = 16
)

// AppendAck writes a as a FieldReport's value.
func AppendAck(b []byte, a Ack) []byte {
	b = append(b, a.Path)
	b = binary.BigEndian.AppendUint64(b, a.Ctr)
	b = binary.BigEndian.AppendUint64(b, a.Packets)
	b = binary.BigEndian.AppendUint64(b, a.Bytes)
	b = binary.BigEndian.AppendUint64(b, a.RecvAt)
	b = binary.BigEndian.AppendUint32(b, a.Hold)
	if a.Came != [2]uint64{} {
		b = binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(b, a.Came[0]), a.Came[1])
	}
	return b
}

// ParseAck reads a FieldReport's value.
func ParseAck(v []byte) (Ack, bool) {
	if len(v) < AckLen {
		return Ack{}, false
	}
	var came [2]uint64
	if len(v) >= AckLen+CameLen {
		came = [2]uint64{binary.BigEndian.Uint64(v[AckLen:]), binary.BigEndian.Uint64(v[AckLen+8:])}
	}
	return Ack{
		Came:    came,
		Path:    v[0],
		Ctr:     binary.BigEndian.Uint64(v[1:9]),
		Packets: binary.BigEndian.Uint64(v[9:17]),
		Bytes:   binary.BigEndian.Uint64(v[17:25]),
		RecvAt:  binary.BigEndian.Uint64(v[25:33]),
		Hold:    binary.BigEndian.Uint32(v[33:37]),
	}, true
}

// TypeOf is the type of the frame a datagram's plaintext begins with, in either form.
func TypeOf(plain []byte) Type {
	if len(plain) == 0 {
		return 0
	}
	switch t := Type(plain[0] & typeBits); t {
	case TypeStreamShort:
		return TypeStream
	case TypeDataShort:
		return TypeData
	case TypeFecDataShort:
		return TypeFecData
	case TypeFecRepairShort:
		return TypeFecRepair
	default:
		return t
	}
}

// Split takes a datagram's plaintext apart where it lies: the frame with its
// padding, its first byte the bare type; the fields behind it; and whether
// the sender wants a report.
func Split(plain []byte) (body, fields []byte, want bool, err error) {
	if len(plain) == 0 {
		return nil, nil, false, ErrShort
	}
	first := plain[0]
	body = plain
	if first&FlagFields != 0 {
		if len(plain) < 3 {
			return nil, nil, false, ErrFields
		}
		n := int(binary.BigEndian.Uint16(plain[len(plain)-2:]))
		if n > len(plain)-3 {
			return nil, nil, false, ErrFields
		}
		fields, body = plain[len(plain)-2-n:len(plain)-2], plain[:len(plain)-2-n]
	}
	body[0] = first & typeBits
	return body, fields, first&FlagWant != 0, nil
}

// Join puts fields behind a frame, in a new slice, and marks its first byte.
// The frame's own bytes are not written to.
func Join(body, fields []byte) []byte {
	out := make([]byte, 0, len(body)+len(fields)+2)
	out = append(out, body...)
	out = append(out, fields...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(fields)))
	out[0] |= FlagFields
	return out
}

// AppendField adds one field to b. A value of more than 255 bytes is not one.
func AppendField(b []byte, tag byte, value []byte) []byte {
	if len(value) > 255 {
		panic("frame: a field of more than 255 bytes")
	}
	b = append(b, tag, byte(len(value)))
	return append(b, value...)
}

// NextField takes the first field off b; ok is false when there is none, or
// what is there is cut short.
func NextField(b []byte) (tag byte, value, rest []byte, ok bool) {
	if len(b) < 2 || len(b) < 2+int(b[1]) {
		return 0, nil, nil, false
	}
	return b[0], b[2 : 2+int(b[1])], b[2+int(b[1]):], true
}

const (
	// TypeNone is no frame: a datagram made to carry fields, for an end with
	// nothing going. Its padding is zeroes, as any frame's.
	TypeNone      Type = 0x00
	TypeData      Type = 0x01
	TypeFrag      Type = 0x02
	TypeKeepalive Type = 0x03
	// Control frames for self-calibration.
	TypeProbeReq Type = 0x04 // "send me probes of these sizes"
	TypeProbe    Type = 0x05 // a sized probe; its arrival proves the size passes
	// FEC frames.
	TypeFecData   Type = 0x07 // a FEC-tagged source datagram wrapping an inner frame
	TypeFecRepair Type = 0x08 // a FEC repair symbol for a generation
	// Adaptive repair-in-padding: a source datagram carrying a piggybacked repair.
	// Retransmission: a receiver still short of symbols asks for fresh repairs.
	TypeNack Type = 0x0D // generations still short of symbols, and how many each holds
	// Key encapsulation inside the session (crypto.CapPQ).
	TypeKEM Type = 0x0E // one symbol of a key or a ciphertext too long for a datagram, or a count of those held
	// Reliable streams (crypto.CapStream): one packet of the stream layer, which
	// does its own acknowledgement and retransmission. Token names the client's
	// stream connection, which outlives any one session.
	TypeStream Type = 0x0F
	// What one node of a network tells another of it (mesh), its
	// messages each behind its length: Data, with the padding.
	TypeMap Type = 0x11
	// A datagram of a session of two other nodes, or of this one's with
	// another, by way of the node this is sent to or comes from (Node, How).
	TypeVia Type = 0x12
	// To a peer that announces crypto.Cap312, those of the above that most datagrams are,
	// without what it knows: of a number the last bytes alone, and no length, so that none
	// is padded. A STREAM is, to a peer that has used its token; a FECREPAIR says which of
	// its generation's it is, and not the seed.
	TypeStreamShort    Type = 0x13 // token u8 | data
	TypeDataShort      Type = 0x14 // seq u24 | data
	TypeFecDataShort   Type = 0x15 // gen u16 | idx u8 | inner frame
	TypeFecRepairShort Type = 0x16 // gen u16 | k-1 u8 | idx u8 | coded
	// To a peer that announces crypto.CapAlong, in place of FECDATA and FECREPAIR: a numbered
	// packet, and a repair of those up to one, by the end of its number. Zeros behind what is coded
	// change nothing.
	TypeSource Type = 0x17 // n u24 | inner frame
	TypeRepair Type = 0x18 // last u16 | how u16 (fec.Sent.Repair) | coded
)

// What a VIA frame's how says: the datagram is for the end that made its session,
// not the one that answered; and Node is where it comes from, not where it is to
// go: it has been passed on, and is not again.
const (
	ViaToMaker  uint8 = 1 << 0
	ViaPassedOn uint8 = 1 << 1
)

// Header sizes, mirrored as DataHdr / FragHdr in a sizing.Params.
const (
	DataHdr      = 7  // type + realLen + seq (per-link resequencing number)
	FragHdr      = 13 // type + msgID + seq + off + total + fragLen
	probeReqHdr  = 6  // type + gen + n
	probeHdr     = 7  // type + gen + size
	FecDataHdr   = 7  // type + gen + idx (wraps an inner frame)
	FecRepairHdr = 13 // type + gen + k + E + seed (then E coded bytes)
	NackHdr      = 2  // type + n
	NackEntryLen = 7  // gen(u32) + have(u16) + try(u8)
	KEMHdr       = 9  // type + kind + n + idx + seed(u32) + len
	StreamHdr    = 7  // type + realLen + token(u32)

	StreamShort    = 2 // the same in the short forms
	DataShort      = 4
	FecDataShort   = 4
	FecRepairShort = 5

	MapHdr    = 1  // type
	ViaHdr    = 12 // type + realLen + node + how
	SourceHdr = 4
	RepairHdr = 5
)

// The flags of a FieldFEC.
const (
	// FecCfgHARQ: the end that asks answers NACKs with fresh repairs.
	FecCfgHARQ uint8 = 1 << 0
	// FecCfgRest: the path to the end that asks has lost nothing for long,
	// and its peer is to repair only where that costs little, while this
	// stands: a peer that sends little sends its datagrams as it would with
	// error correction off, and one that sends much does as FecCfgWide has it.
	FecCfgRest uint8 = 1 << 1
	// FecCfgKeep: the end that asks has counted nothing of its peer's yet.
	// The peer goes on sending the repairs it sends, or the redundancy named
	// if that is more (the least the asker will have), and takes the other
	// flags.
	FecCfgKeep uint8 = 1 << 2
	// FecCfgWide: while this stands the peer may make its generations as
	// wide as its flush interval fills (to 128 sources) where that is more
	// than a generation of its own size, with the redundancy named: of a full
	// stream the repairs are then a hundredth and not a sixteenth.
	FecCfgWide uint8 = 1 << 3
)

// KeepMoved is the first byte of the body of a KEEPALIVE (sid u32 follows): the
// client of the session it is sealed under is on session sid from here on. It
// travels as a FieldPlace on that session, and only an end with the keys of both
// can have made it.
//
// KeepOver is that of one whose sender has let the session go. A u8 follows: 1 if
// it begins anew, and will be there again in a moment.
const (
	KeepMoved uint8 = 1
	KeepOver  uint8 = 2
)

// What a KEM frame carries. The encapsulation key goes from the initiator to the
// responder and the ciphertext back, each cut into N sources of equal length and
// sent as those plus repairs (random linear combinations of them, as the FEC
// package makes), so that any N symbols that arrive rebuild it.
const (
	KEMKeySource    uint8 = 1 // source Idx of N of the encapsulation key
	KEMKeyRepair    uint8 = 2 // a repair over its N sources, coefficients from Seed
	KEMCipherSource uint8 = 3 // source Idx of N of the ciphertext
	KEMCipherRepair uint8 = 4 // a repair over its N sources
	KEMHave         uint8 = 5 // the initiator holds N symbols of the ciphertext; Idx counts its askings
)

// NackEntry asks for more repair symbols for one generation. Have counts the
// symbols the receiver already holds (sources plus repairs), so the sender can
// send what is still missing; Try tells a repeated request apart from a duplicate
// copy of the same one.
type NackEntry struct {
	Gen  uint32
	Have uint16
	Try  uint8
}

// ProbeSpec asks the peer to emit Count probes padded to Size wire bytes.
type ProbeSpec struct {
	Size  uint16
	Count uint8
}

var (
	ErrShort   = errors.New("frame: truncated")
	ErrType    = errors.New("frame: unknown type")
	ErrBounds  = errors.New("frame: field out of bounds")
	ErrPadSize = errors.New("frame: padTo smaller than payload")
)

// Frame is a parsed inner frame. Data aliases into the source buffer.
type Frame struct {
	Type              Type
	Short             bool // it came in its short form: Seq, FecGen and Token are but the last bytes of what they are, and there is no FecSeed
	Data              []byte
	Seq               uint32 // DATA/FRAG: per-link app-datagram send-order number, for receive-side resequencing
	Num               uint32 // SOURCE: the end of its number; REPAIR: of that of the last packet it is of
	How               uint16 // REPAIR; VIA: ViaToMaker, ViaPassedOn
	MsgID, Off, Total uint16 // FRAG only
	// control fields
	Gen       uint32      // PROBEREQ / PROBE
	ProbeSize uint16      // PROBE
	Specs     []ProbeSpec // PROBEREQ
	// FEC fields
	FecGen                uint32      // FECDATA / FECREPAIR
	FecIdx                uint16      // FECDATA; a short FECREPAIR: which repair it is of its generation's
	FecK, FecE            uint16      // FECREPAIR
	FecSeed               uint32      // FECREPAIR
	Nacks                 []NackEntry // NACK
	KEMKind, KEMN, KEMIdx uint8       // KEM (Data holds the symbol)
	KEMSeed               uint32      // KEM: a repair's coefficient seed
	Token                 uint32      // STREAM: the client's stream connection; KEEPALIVE: the session named (KeepMoved), whether the sender begins anew (KeepOver)
	Keep                  uint8       // KEEPALIVE: KeepMoved or KeepOver where it has that body; 0 with none
	Node                  [8]byte     // VIA: where the datagram (Data) is to go, or comes from
}

func zeroPad(b []byte, padTo int) []byte {
	for len(b) < padTo {
		b = append(b, 0)
	}
	return b
}

// BuildData encodes one DATA frame carrying seq, of plaintext length
// max(padTo, DataHdr+len(data)).
func BuildData(data []byte, seq uint32, padTo int) ([]byte, error) {
	need := DataHdr + len(data)
	if padTo < need {
		padTo = need
	}
	if len(data) > 0xFFFF {
		return nil, ErrBounds
	}
	b := make([]byte, DataHdr, padTo)
	b[0] = byte(TypeData)
	binary.BigEndian.PutUint16(b[1:3], uint16(len(data)))
	binary.BigEndian.PutUint32(b[3:7], seq)
	b = append(b, data...)
	return zeroPad(b, padTo), nil
}

// BuildFrag encodes one FRAG frame carrying data at off within a total-byte message.
func BuildFrag(msgID uint16, seq uint32, off, total uint16, data []byte, padTo int) ([]byte, error) {
	need := FragHdr + len(data)
	if padTo < need {
		padTo = need
	}
	if len(data) > 0xFFFF || int(off)+len(data) > int(total) {
		return nil, ErrBounds
	}
	b := make([]byte, FragHdr, padTo)
	b[0] = byte(TypeFrag)
	binary.BigEndian.PutUint16(b[1:3], msgID)
	binary.BigEndian.PutUint32(b[3:7], seq)
	binary.BigEndian.PutUint16(b[7:9], off)
	binary.BigEndian.PutUint16(b[9:11], total)
	binary.BigEndian.PutUint16(b[11:13], uint16(len(data)))
	b = append(b, data...)
	return zeroPad(b, padTo), nil
}

// MaxPorts is the most ports a FieldPorts names.
const MaxPorts = 64

// BuildKeepMoved encodes a KEEPALIVE that names the session its sender's
// client has moved to.
func BuildKeepMoved(sid uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{byte(TypeKeepalive), KeepMoved}, sid)
}

// BuildKeepOver encodes a KEEPALIVE that says the session is over, with so many
// bytes of nothing behind it.
func BuildKeepOver(anew bool, pad int) []byte {
	b := make([]byte, 3+pad)
	if b[0], b[1] = byte(TypeKeepalive), KeepOver; anew {
		b[2] = 1
	}
	return b
}

// BuildProbeReq encodes a PROBEREQ asking the peer to emit the given probes.
func BuildProbeReq(gen uint32, specs []ProbeSpec, padTo int) ([]byte, error) {
	if len(specs) > 255 {
		return nil, ErrBounds
	}
	need := probeReqHdr + 3*len(specs)
	if padTo < need {
		padTo = need
	}
	b := make([]byte, probeReqHdr, padTo)
	b[0] = byte(TypeProbeReq)
	binary.BigEndian.PutUint32(b[1:5], gen)
	b[5] = byte(len(specs))
	for _, s := range specs {
		b = binary.BigEndian.AppendUint16(b, s.Size)
		b = append(b, s.Count)
	}
	return zeroPad(b, padTo), nil
}

// BuildProbe encodes a PROBE frame. The caller pads it (via padTo) so the sealed
// datagram reaches the exact wire size being tested.
func BuildProbe(gen uint32, size uint16, padTo int) []byte {
	if padTo < probeHdr {
		padTo = probeHdr
	}
	b := make([]byte, probeHdr, padTo)
	b[0] = byte(TypeProbe)
	binary.BigEndian.PutUint32(b[1:5], gen)
	binary.BigEndian.PutUint16(b[5:7], size)
	return zeroPad(b, padTo)
}

// BuildFecData wraps an already-sized inner frame as a FEC source datagram. No
// extra padding: the inner frame is already padded to dodge the window, and the
// FEC tag is accounted for in the sizing overhead.
func BuildFecData(gen uint32, idx uint16, inner []byte) []byte {
	b := make([]byte, FecDataHdr, FecDataHdr+len(inner))
	b[0] = byte(TypeFecData)
	binary.BigEndian.PutUint32(b[1:5], gen)
	binary.BigEndian.PutUint16(b[5:7], idx)
	return append(b, inner...)
}

// BuildFecRepair encodes a repair symbol, padded (via padTo) to dodge the window.
func BuildFecRepair(gen uint32, k, e uint16, seed uint32, coded []byte, padTo int) []byte {
	need := FecRepairHdr + len(coded)
	if padTo < need {
		padTo = need
	}
	b := make([]byte, FecRepairHdr, padTo)
	b[0] = byte(TypeFecRepair)
	binary.BigEndian.PutUint32(b[1:5], gen)
	binary.BigEndian.PutUint16(b[5:7], k)
	binary.BigEndian.PutUint16(b[7:9], e)
	binary.BigEndian.PutUint32(b[9:13], seed)
	b = append(b, coded...)
	return zeroPad(b, padTo)
}

// Ack is one end's report on what it has received on one path of a session.
type Ack struct {
	Path    uint8     // the path reported on
	Ctr     uint64    // the highest packet received on it, by its 8-byte counter as sent
	Packets uint64    // packets received on it in all
	Bytes   uint64    // and their wire bytes
	RecvAt  uint64    // the reporter's clock when Ctr arrived, microseconds from a zero of its own
	Hold    uint32    // microseconds from then until this report was sent
	Came    [2]uint64 // which of the 128 packets up to Ctr have come; nothing where the report does not say
}

// AppendStreamShort encodes one STREAM frame in its short form onto dst, and those below
// one DATA, FECDATA and FECREPAIR.
func AppendStreamShort(dst []byte, token uint32, data []byte) []byte {
	return append(append(slices.Grow(dst, StreamShort+len(data)), byte(TypeStreamShort), byte(token)), data...)
}

func AppendDataShort(dst, data []byte, seq uint32) []byte {
	return append(append(slices.Grow(dst, DataShort+len(data)), byte(TypeDataShort), byte(seq>>16), byte(seq>>8), byte(seq)), data...)
}

func BuildFecDataShort(gen uint32, idx uint8, inner []byte) []byte {
	return append(append(make([]byte, 0, FecDataShort+len(inner)), byte(TypeFecDataShort), byte(gen>>8), byte(gen), idx), inner...)
}

func BuildFecRepairShort(gen uint32, k uint16, idx uint8, coded []byte) []byte {
	return append(append(make([]byte, 0, FecRepairShort+len(coded)), byte(TypeFecRepairShort), byte(gen>>8), byte(gen), byte(k-1), idx), coded...)
}

// PutSource makes a SOURCE of b, in which the inner frame lies behind the room for the header.
func PutSource(b []byte, n uint32) {
	b[0], b[1], b[2], b[3] = byte(TypeSource), byte(n>>16), byte(n>>8), byte(n)
}

// BuildRepair encodes a REPAIR.
func BuildRepair(last, how uint16, coded []byte, padTo int) []byte {
	n := max(RepairHdr+len(coded), padTo)
	b := append(make([]byte, 0, n), byte(TypeRepair), byte(last>>8), byte(last), byte(how>>8), byte(how))
	return zeroPad(append(b, coded...), n)
}

// AppendStream is BuildStream onto dst.
func AppendStream(dst []byte, token uint32, data []byte, padTo int) ([]byte, error) {
	need := StreamHdr + len(data)
	if padTo < need {
		padTo = need
	}
	if len(data) > 0xFFFF {
		return nil, ErrBounds
	}
	b := append(slices.Grow(dst, padTo), byte(TypeStream))
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	b = binary.BigEndian.AppendUint32(b, token)
	b = append(b, data...)
	return zeroPad(b, len(dst)+padTo), nil
}

// BuildKEM builds a KEM frame: see the KEM kinds for what n, idx and seed mean
// in each.
func BuildKEM(kind, n, idx uint8, seed uint32, data []byte, padTo int) ([]byte, error) {
	if len(data) > 255 {
		return nil, ErrBounds
	}
	need := KEMHdr + len(data)
	if padTo < need {
		padTo = need
	}
	b := make([]byte, 0, padTo)
	b = append(b, byte(TypeKEM), kind, n, idx)
	b = binary.BigEndian.AppendUint32(b, seed)
	b = append(b, byte(len(data)))
	b = append(b, data...)
	return zeroPad(b, padTo), nil
}

// BuildMap encodes a MAP frame: zeroes behind its messages end them.
func BuildMap(msgs []byte, padTo int) []byte {
	return zeroPad(append([]byte{byte(TypeMap)}, msgs...), padTo)
}

// AppendVia encodes a VIA frame onto dst, of plaintext length
// max(padTo, ViaHdr+len(datagram)).
func AppendVia(dst []byte, node [8]byte, how uint8, datagram []byte, padTo int) ([]byte, error) {
	if len(datagram) > 0xFFFF {
		return nil, ErrBounds
	}
	padTo = max(padTo, ViaHdr+len(datagram))
	b := append(slices.Grow(dst, padTo), byte(TypeVia))
	b = binary.BigEndian.AppendUint16(b, uint16(len(datagram)))
	b = append(append(append(b, node[:]...), how), datagram...)
	return zeroPad(b, len(dst)+padTo), nil
}

// BuildNack encodes a request for fresh repairs for up to 255 generations.
func BuildNack(entries []NackEntry, padTo int) ([]byte, error) {
	if len(entries) > 255 {
		return nil, ErrBounds
	}
	need := NackHdr + NackEntryLen*len(entries)
	if padTo < need {
		padTo = need
	}
	b := make([]byte, NackHdr, padTo)
	b[0] = byte(TypeNack)
	b[1] = byte(len(entries))
	for _, e := range entries {
		b = binary.BigEndian.AppendUint32(b, e.Gen)
		b = binary.BigEndian.AppendUint16(b, e.Have)
		b = append(b, e.Try)
	}
	return zeroPad(b, padTo), nil
}

// Parse decodes one inner frame. The returned Frame.Data aliases plain.
func Parse(plain []byte) (Frame, error) {
	if len(plain) < 1 {
		return Frame{}, ErrShort
	}
	switch Type(plain[0]) {
	case TypeNone:
		return Frame{Type: TypeNone}, nil
	case TypeData:
		if len(plain) < DataHdr {
			return Frame{}, ErrShort
		}
		n := int(binary.BigEndian.Uint16(plain[1:3]))
		if DataHdr+n > len(plain) {
			return Frame{}, ErrBounds
		}
		return Frame{Type: TypeData, Seq: binary.BigEndian.Uint32(plain[3:7]), Data: plain[DataHdr : DataHdr+n]}, nil
	case TypeFrag:
		if len(plain) < FragHdr {
			return Frame{}, ErrShort
		}
		msgID := binary.BigEndian.Uint16(plain[1:3])
		seq := binary.BigEndian.Uint32(plain[3:7])
		off := binary.BigEndian.Uint16(plain[7:9])
		total := binary.BigEndian.Uint16(plain[9:11])
		n := int(binary.BigEndian.Uint16(plain[11:13]))
		if FragHdr+n > len(plain) || int(off)+n > int(total) {
			return Frame{}, ErrBounds
		}
		return Frame{Type: TypeFrag, Seq: seq, Data: plain[FragHdr : FragHdr+n], MsgID: msgID, Off: off, Total: total}, nil
	case TypeKeepalive:
		f := Frame{Type: TypeKeepalive}
		switch {
		case len(plain) >= 6 && plain[1] == KeepMoved:
			f.Keep, f.Token = KeepMoved, binary.BigEndian.Uint32(plain[2:6])
		case len(plain) >= 3 && plain[1] == KeepOver:
			f.Keep, f.Token = KeepOver, uint32(plain[2])
		}
		return f, nil
	case TypeProbeReq:
		if len(plain) < probeReqHdr {
			return Frame{}, ErrShort
		}
		gen := binary.BigEndian.Uint32(plain[1:5])
		n := int(plain[5])
		if probeReqHdr+3*n > len(plain) {
			return Frame{}, ErrBounds
		}
		specs := make([]ProbeSpec, n)
		for i := range specs {
			off := probeReqHdr + 3*i
			specs[i] = ProbeSpec{
				Size:  binary.BigEndian.Uint16(plain[off : off+2]),
				Count: plain[off+2],
			}
		}
		return Frame{Type: TypeProbeReq, Gen: gen, Specs: specs}, nil
	case TypeProbe:
		if len(plain) < probeHdr {
			return Frame{}, ErrShort
		}
		return Frame{
			Type:      TypeProbe,
			Gen:       binary.BigEndian.Uint32(plain[1:5]),
			ProbeSize: binary.BigEndian.Uint16(plain[5:7]),
		}, nil
	case TypeFecData:
		if len(plain) < FecDataHdr {
			return Frame{}, ErrShort
		}
		return Frame{
			Type:   TypeFecData,
			FecGen: binary.BigEndian.Uint32(plain[1:5]),
			FecIdx: binary.BigEndian.Uint16(plain[5:7]),
			Data:   plain[FecDataHdr:], // the inner frame; caller re-parses
		}, nil
	case TypeFecRepair:
		if len(plain) < FecRepairHdr {
			return Frame{}, ErrShort
		}
		e := int(binary.BigEndian.Uint16(plain[7:9]))
		if FecRepairHdr+e > len(plain) {
			return Frame{}, ErrBounds
		}
		return Frame{
			Type:    TypeFecRepair,
			FecGen:  binary.BigEndian.Uint32(plain[1:5]),
			FecK:    binary.BigEndian.Uint16(plain[5:7]),
			FecE:    uint16(e),
			FecSeed: binary.BigEndian.Uint32(plain[9:13]),
			Data:    plain[FecRepairHdr : FecRepairHdr+e],
		}, nil
	case TypeNack:
		if len(plain) < NackHdr {
			return Frame{}, ErrShort
		}
		n := int(plain[1])
		if NackHdr+NackEntryLen*n > len(plain) {
			return Frame{}, ErrBounds
		}
		nacks := make([]NackEntry, n)
		for i := range nacks {
			off := NackHdr + NackEntryLen*i
			nacks[i] = NackEntry{
				Gen:  binary.BigEndian.Uint32(plain[off : off+4]),
				Have: binary.BigEndian.Uint16(plain[off+4 : off+6]),
				Try:  plain[off+6],
			}
		}
		return Frame{Type: TypeNack, Nacks: nacks}, nil
	case TypeKEM:
		if len(plain) < KEMHdr {
			return Frame{}, ErrShort
		}
		n := int(plain[8])
		if KEMHdr+n > len(plain) {
			return Frame{}, ErrBounds
		}
		return Frame{
			Type: TypeKEM, KEMKind: plain[1], KEMN: plain[2], KEMIdx: plain[3],
			KEMSeed: binary.BigEndian.Uint32(plain[4:8]), Data: plain[KEMHdr : KEMHdr+n],
		}, nil
	case TypeStream:
		if len(plain) < StreamHdr {
			return Frame{}, ErrShort
		}
		n := int(binary.BigEndian.Uint16(plain[1:3]))
		if StreamHdr+n > len(plain) {
			return Frame{}, ErrBounds
		}
		return Frame{Type: TypeStream, Token: binary.BigEndian.Uint32(plain[3:7]), Data: plain[StreamHdr : StreamHdr+n]}, nil
	case TypeStreamShort:
		if len(plain) < StreamShort {
			return Frame{}, ErrShort
		}
		return Frame{Type: TypeStream, Short: true, Token: uint32(plain[1]), Data: plain[StreamShort:]}, nil
	case TypeDataShort:
		if len(plain) < DataShort {
			return Frame{}, ErrShort
		}
		return Frame{Type: TypeData, Short: true, Seq: uint32(plain[1])<<16 | uint32(plain[2])<<8 | uint32(plain[3]), Data: plain[DataShort:]}, nil
	case TypeFecDataShort:
		if len(plain) < FecDataShort {
			return Frame{}, ErrShort
		}
		return Frame{Type: TypeFecData, Short: true, FecGen: uint32(binary.BigEndian.Uint16(plain[1:3])), FecIdx: uint16(plain[3]), Data: plain[FecDataShort:]}, nil
	case TypeFecRepairShort:
		if len(plain) < FecRepairShort {
			return Frame{}, ErrShort
		}
		return Frame{Type: TypeFecRepair, Short: true, FecGen: uint32(binary.BigEndian.Uint16(plain[1:3])), FecK: uint16(plain[3]) + 1, FecIdx: uint16(plain[4]),
			FecE: uint16(len(plain) - FecRepairShort), Data: plain[FecRepairShort:]}, nil
	case TypeMap:
		return Frame{Type: TypeMap, Data: plain[MapHdr:]}, nil
	case TypeVia:
		if len(plain) < ViaHdr {
			return Frame{}, ErrShort
		}
		n := int(binary.BigEndian.Uint16(plain[1:3]))
		if ViaHdr+n > len(plain) {
			return Frame{}, ErrBounds
		}
		return Frame{Type: TypeVia, Node: [8]byte(plain[3:11]), How: uint16(plain[11]), Data: plain[ViaHdr : ViaHdr+n]}, nil
	case TypeSource:
		if len(plain) < SourceHdr {
			return Frame{}, ErrShort
		}
		return Frame{Type: TypeSource, Num: binary.BigEndian.Uint32(plain) & 0xffffff, Data: plain[SourceHdr:]}, nil
	case TypeRepair:
		if len(plain) < RepairHdr {
			return Frame{}, ErrShort
		}
		return Frame{Type: TypeRepair, Num: uint32(binary.BigEndian.Uint16(plain[1:3])), How: binary.BigEndian.Uint16(plain[3:5]), Data: plain[RepairHdr:]}, nil
	default:
		return Frame{}, ErrType
	}
}
