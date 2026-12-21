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
//	SHAPECFG  type=0x06 | winLo u16 | winHi u16 | maxWire u16                | pad[*]
//	STATUS    type=0x0B | hop u8 | minRTTms u16 | lossQ16 u16 | btlBwKbps u32 | winLo u16 | winHi u16 | pad[*]
//	FECCFG    type=0x09 | redundancy u16 | lossQ16 u16 | flags u8               | pad[*]  (older peers send no flags: read as 0)
//	NACK      type=0x0D | n u8 | n×(gen u32 | have u16 | try u8)               | pad[*]
//	ACK       type=0x0A | path u8 | ctr u64 | packets u64 | bytes u64 | recvAt u64 | hold u32 | pad[*]
//	KEM       type=0x0E | kind u8 | n u8 | idx u8 | seed u32 | len u8 | data[len] | pad[*]
//	STREAM    type=0x0F | realLen u16 | token u32 | data[realLen]             | pad[*]
package frame

import (
	"encoding/binary"
	"errors"
)

type Type byte

const (
	TypeData      Type = 0x01
	TypeFrag      Type = 0x02
	TypeKeepalive Type = 0x03
	// Control frames for self-calibration.
	TypeProbeReq Type = 0x04 // "send me probes of these sizes"
	TypeProbe    Type = 0x05 // a sized probe; its arrival proves the size passes
	TypeShapeCfg Type = 0x06 // "shape your outbound to dodge this window"
	// FEC frames.
	TypeFecData   Type = 0x07 // a FEC-tagged source datagram wrapping an inner frame
	TypeFecRepair Type = 0x08 // a FEC repair symbol for a generation
	TypeFecCfg    Type = 0x09 // "use this much redundancy" (loss feedback)
	// Measurement.
	TypeAck Type = 0x0A // delivery feedback for one path: see Ack
	// Link-aware (chained relays).
	TypeStatus Type = 0x0B // one upstream-segment's metrics, propagated downstream to the client
	// Adaptive repair-in-padding: a source datagram carrying a piggybacked repair.
	TypeFecDataR Type = 0x0C // FECDATA + an embedded repair symbol (rides inflated padding)
	// Retransmission: a receiver still short of symbols asks for fresh repairs.
	TypeNack Type = 0x0D // generations still short of symbols, and how many each holds
	// Key encapsulation inside the session (crypto.CapPQ).
	TypeKEM Type = 0x0E // one symbol of a key or a ciphertext too long for a datagram, or a count of those held
	// Reliable streams (crypto.CapStream): one packet of the stream layer, which
	// does its own acknowledgement and retransmission. Token names the client's
	// stream connection, which outlives any one session.
	TypeStream Type = 0x0F

	// The ports a server listens on. A client asks (and says how many paths
	// may carry traffic at once); the server answers with the ports, the one
	// the session was made on among them. A client then makes its further
	// paths to any of them: a path is a pair of ports, and how the network
	// carries it depends on both.
	TypePorts Type = 0x10
)

// Header sizes, mirrored as DataHdr / FragHdr in a sizing.Params.
const (
	DataHdr        = 7  // type + realLen + seq (per-link resequencing number)
	FragHdr        = 13 // type + msgID + seq + off + total + fragLen
	probeReqHdr    = 6  // type + gen + n
	probeHdr       = 7  // type + gen + size
	shapeCfgLen    = 7  // type + winLo + winHi + maxWire
	FecDataHdr     = 7  // type + gen + idx (wraps an inner frame)
	FecRepairHdr   = 13 // type + gen + k + E + seed (then E coded bytes)
	fecCfgLen      = 5  // type + redundancy(u16) + lossQ16(u16)
	ackLen         = 38 // type + path + ctr(u64) + packets(u64) + bytes(u64) + recvAt(u64) + hold(u32)
	statusLen      = 14 // type + hop + minRTTms + lossQ16 + btlBwKbps + winLo + winHi
	FecDataRHdr    = 9  // type + gen + idx + innerLen (then inner, then an embedded repair)
	EmbRepairHdr   = 12 // rGen + rK + rE + rSeed (precedes the coded bytes)
	fecCfgFlagsLen = 6  // fecCfgLen + flags(u8)
	NackHdr        = 2  // type + n
	NackEntryLen   = 7  // gen(u32) + have(u16) + try(u8)
	KEMHdr         = 9  // type + kind + n + idx + seed(u32) + len
	StreamHdr      = 7  // type + realLen + token(u32)
)

// FECCFG capability flags.
const (
	// FecCfgHARQ says the sender of the FECCFG answers NACKs with fresh repairs.
	FecCfgHARQ uint8 = 1 << 0
	// FecCfgRest tells the peer that the path to its sender has lost nothing
	// for long, and asks it to repair only where that costs little, until a
	// FECCFG without the flag: a peer that sends little sends its datagrams
	// as it would with error correction off, and one that sends much does as
	// FecCfgWide has it. A peer that predates the flag sends the redundancy
	// the frame names.
	FecCfgRest uint8 = 1 << 1
	// FecCfgKeep is on a FECCFG whose sender has counted nothing of its
	// peer's yet: the peer goes on sending the repairs it sends, or the
	// redundancy the frame names if that is more (the least its sender will
	// have), and takes the other flags. A peer that predates the flag sends
	// the redundancy the frame names.
	FecCfgKeep uint8 = 1 << 2
	// FecCfgWide lets the peer, until a FECCFG without the flag, make its
	// generations as wide as its flush interval fills (to 128 sources) where
	// that is more than a generation of its own size, with the redundancy
	// the frame names: of a full stream the repairs are then a hundredth and
	// not a sixteenth. A peer that predates the flag keeps to its size.
	FecCfgWide uint8 = 1 << 3
)

// What the body of a KEEPALIVE is, when it has one: its first byte. An end
// that predates them reads a KEEPALIVE with a body as one without.
const (
	// KeepMoved (sid u32): the client of the session it is sent on is on
	// session sid from here on. It travels inside a KeepInPlace.
	KeepMoved uint8 = 1
	// KeepInPlace (n u16 | datagram[n]): the session it is sent on takes the
	// place of another. The datagram is one of that other session's, sealed
	// under its keys, and holds a KeepMoved that names this one: so only an
	// end with the keys of both can have sent it.
	KeepInPlace uint8 = 2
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
	Data              []byte
	Seq               uint32 // DATA/FRAG: per-link app-datagram send-order number, for receive-side resequencing
	MsgID, Off, Total uint16 // FRAG only
	// control fields
	Gen                   uint32      // PROBEREQ / PROBE
	ProbeSize             uint16      // PROBE
	Specs                 []ProbeSpec // PROBEREQ
	WinLo, WinHi, MaxWire uint16      // SHAPECFG
	// FEC fields
	FecGen                 uint32      // FECDATA / FECREPAIR / FECDATAR (source gen)
	FecIdx                 uint16      // FECDATA / FECDATAR (source idx)
	FecK, FecE             uint16      // FECREPAIR / FECDATAR (embedded repair dims)
	FecSeed                uint32      // FECREPAIR / FECDATAR (embedded repair seed)
	FecRGen                uint32      // FECDATAR: generation of the embedded repair
	Repair                 []byte      // FECDATAR: the embedded coded repair bytes
	Redundancy, FecLossQ16 uint16      // FECCFG (repairs/gen, loss as a 0..65535 fraction)
	FecFlags               uint8       // FECCFG: capability bits (FecCfgHARQ); 0 from peers that predate them
	Nacks                  []NackEntry // NACK
	KEMKind, KEMN, KEMIdx  uint8       // KEM (Data holds the symbol)
	KEMSeed                uint32      // KEM: a repair's coefficient seed
	Token                  uint32      // STREAM: the client's stream connection; KEEPALIVE (KeepMoved): the session named
	Ports                  []uint16    // PORTS, answered: the server's ports; nil in the question
	Carry                  uint8       // PORTS, asked: the most paths that may carry traffic, 0 for no limit
	Keep                   uint8       // KEEPALIVE: what its body is (KeepMoved, or KeepInPlace with the datagram in Data); 0 with none
	Ack                    Ack         // ACK
	// STATUS fields (link-aware). WinLo/WinHi above carry the segment's window.
	Hop       uint8  // segments upstream of the emitter (0 = the emitter's own upstream link)
	MinRTTms  uint16 // segment min RTT, milliseconds
	LossQ16   uint16 // segment loss as a fraction of 65535 (full 0..1 range)
	BtlBwKbps uint32 // segment bottleneck bandwidth, kbit/s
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

// BuildKeepalive encodes a KEEPALIVE frame padded to padTo bytes.
func BuildKeepalive(padTo int) []byte {
	if padTo < 1 {
		padTo = 1
	}
	b := make([]byte, 1, padTo)
	b[0] = byte(TypeKeepalive)
	return zeroPad(b, padTo)
}

// MaxPorts is the most ports a PORTS frame names.
const MaxPorts = 64

// BuildPortsAsk encodes the question of a PORTS exchange: which ports the
// peer listens on. carry is the most paths that may carry traffic at once,
// which the peer keeps to in what it sends; 0 is no limit.
func BuildPortsAsk(carry uint8) []byte { return []byte{byte(TypePorts), 0, carry} }

// BuildPorts encodes the answer: the ports, MaxPorts of them at most.
func BuildPorts(ports []uint16) []byte {
	if len(ports) > MaxPorts {
		ports = ports[:MaxPorts]
	}
	b := []byte{byte(TypePorts), byte(len(ports))}
	for _, p := range ports {
		b = binary.BigEndian.AppendUint16(b, p)
	}
	return b
}

// BuildKeepMoved encodes a KEEPALIVE that names the session its sender's
// client has moved to.
func BuildKeepMoved(sid uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{byte(TypeKeepalive), KeepMoved}, sid)
}

// BuildKeepInPlace encodes a KEEPALIVE that carries a datagram of the session
// its own takes the place of.
func BuildKeepInPlace(datagram []byte) []byte {
	b := binary.BigEndian.AppendUint16([]byte{byte(TypeKeepalive), KeepInPlace}, uint16(len(datagram)))
	return append(b, datagram...)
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

// BuildShapeCfg encodes a SHAPECFG telling the peer how to shape its outbound.
func BuildShapeCfg(winLo, winHi, maxWire uint16, padTo int) []byte {
	if padTo < shapeCfgLen {
		padTo = shapeCfgLen
	}
	b := make([]byte, shapeCfgLen, padTo)
	b[0] = byte(TypeShapeCfg)
	binary.BigEndian.PutUint16(b[1:3], winLo)
	binary.BigEndian.PutUint16(b[3:5], winHi)
	binary.BigEndian.PutUint16(b[5:7], maxWire)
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

// BuildFecDataR wraps a source inner frame together with one piggybacked repair
// symbol (for an earlier generation), padded to padTo so the datagram is inflated
// out of the drop window. This lets redundancy ride live data instead of separate
// repair datagrams when the inbound link is lossy.
func BuildFecDataR(gen uint32, idx uint16, inner []byte, rGen uint32, rK, rE uint16, rSeed uint32, coded []byte, padTo int) ([]byte, error) {
	if len(inner) > 0xFFFF || len(coded) != int(rE) {
		return nil, ErrBounds
	}
	need := FecDataRHdr + len(inner) + EmbRepairHdr + len(coded)
	if padTo < need {
		padTo = need
	}
	b := make([]byte, FecDataRHdr, padTo)
	b[0] = byte(TypeFecDataR)
	binary.BigEndian.PutUint32(b[1:5], gen)
	binary.BigEndian.PutUint16(b[5:7], idx)
	binary.BigEndian.PutUint16(b[7:9], uint16(len(inner)))
	b = append(b, inner...)
	b = binary.BigEndian.AppendUint32(b, rGen)
	b = binary.BigEndian.AppendUint16(b, rK)
	b = binary.BigEndian.AppendUint16(b, rE)
	b = binary.BigEndian.AppendUint32(b, rSeed)
	b = append(b, coded...)
	return zeroPad(b, padTo), nil
}

// Ack is one end's report on what it has received on one path of a session.
type Ack struct {
	Path    uint8  // the path reported on
	Ctr     uint64 // the highest packet received on it, by its 8-byte counter as sent
	Packets uint64 // packets received on it in all
	Bytes   uint64 // and their wire bytes
	RecvAt  uint64 // the reporter's clock when Ctr arrived, microseconds from a zero of its own
	Hold    uint32 // microseconds from then until this report was sent
}

// BuildAck encodes a report.
func BuildAck(a Ack, padTo int) []byte {
	if padTo < ackLen {
		padTo = ackLen
	}
	b := make([]byte, 0, padTo)
	b = append(b, byte(TypeAck), a.Path)
	b = binary.BigEndian.AppendUint64(b, a.Ctr)
	b = binary.BigEndian.AppendUint64(b, a.Packets)
	b = binary.BigEndian.AppendUint64(b, a.Bytes)
	b = binary.BigEndian.AppendUint64(b, a.RecvAt)
	b = binary.BigEndian.AppendUint32(b, a.Hold)
	return zeroPad(b, padTo)
}

// BuildFecCfg encodes a redundancy request (loss feedback to the sender) with this
// end's capability flags. Peers that predate the flags read the first five bytes
// and ignore the rest.
func BuildFecCfg(redundancy, lossQ16 uint16, flags uint8, padTo int) []byte {
	if padTo < fecCfgFlagsLen {
		padTo = fecCfgFlagsLen
	}
	b := make([]byte, fecCfgFlagsLen, padTo)
	b[0] = byte(TypeFecCfg)
	binary.BigEndian.PutUint16(b[1:3], redundancy)
	binary.BigEndian.PutUint16(b[3:5], lossQ16)
	b[5] = flags
	return zeroPad(b, padTo)
}

// BuildStream encodes one STREAM frame of plaintext length
// max(padTo, StreamHdr+len(data)).
func BuildStream(token uint32, data []byte, padTo int) ([]byte, error) {
	need := StreamHdr + len(data)
	if padTo < need {
		padTo = need
	}
	return BuildStreamTo(make([]byte, 0, padTo), token, data, padTo)
}

// BuildStreamTo appends a stream frame onto dst[:0] and returns it, avoiding
// per-packet allocations when callers pass a pooled buffer.
func BuildStreamTo(dst []byte, token uint32, data []byte, padTo int) ([]byte, error) {
	need := StreamHdr + len(data)
	if padTo < need {
		padTo = need
	}
	if len(data) > 0xFFFF {
		return nil, ErrBounds
	}
	b := dst[:0]
	if cap(b) < padTo {
		b = make([]byte, StreamHdr, padTo)
	} else {
		b = b[:StreamHdr]
	}
	b[0] = byte(TypeStream)
	binary.BigEndian.PutUint16(b[1:3], uint16(len(data)))
	binary.BigEndian.PutUint32(b[3:7], token)
	b = append(b, data...)
	return zeroPad(b, padTo), nil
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

// BuildStatus encodes one upstream-segment status record, propagated downstream
// toward the originating client so it can assemble a per-hop picture of the chain.
func BuildStatus(hop uint8, minRTTms, lossQ16 uint16, btlBwKbps uint32, winLo, winHi uint16, padTo int) []byte {
	if padTo < statusLen {
		padTo = statusLen
	}
	b := make([]byte, statusLen, padTo)
	b[0] = byte(TypeStatus)
	b[1] = hop
	binary.BigEndian.PutUint16(b[2:4], minRTTms)
	binary.BigEndian.PutUint16(b[4:6], lossQ16)
	binary.BigEndian.PutUint32(b[6:10], btlBwKbps)
	binary.BigEndian.PutUint16(b[10:12], winLo)
	binary.BigEndian.PutUint16(b[12:14], winHi)
	return zeroPad(b, padTo)
}

// Parse decodes one inner frame. The returned Frame.Data aliases plain.
func Parse(plain []byte) (Frame, error) {
	if len(plain) < 1 {
		return Frame{}, ErrShort
	}
	switch Type(plain[0]) {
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
		case len(plain) >= 4 && plain[1] == KeepInPlace:
			if n := int(binary.BigEndian.Uint16(plain[2:4])); 4+n <= len(plain) {
				f.Keep, f.Data = KeepInPlace, plain[4:4+n]
			}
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
	case TypeShapeCfg:
		if len(plain) < shapeCfgLen {
			return Frame{}, ErrShort
		}
		return Frame{
			Type:    TypeShapeCfg,
			WinLo:   binary.BigEndian.Uint16(plain[1:3]),
			WinHi:   binary.BigEndian.Uint16(plain[3:5]),
			MaxWire: binary.BigEndian.Uint16(plain[5:7]),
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
	case TypeFecDataR:
		if len(plain) < FecDataRHdr {
			return Frame{}, ErrShort
		}
		innerLen := int(binary.BigEndian.Uint16(plain[7:9]))
		off := FecDataRHdr + innerLen
		if off+EmbRepairHdr > len(plain) {
			return Frame{}, ErrBounds
		}
		rE := int(binary.BigEndian.Uint16(plain[off+6 : off+8]))
		if off+EmbRepairHdr+rE > len(plain) {
			return Frame{}, ErrBounds
		}
		return Frame{
			Type:    TypeFecDataR,
			FecGen:  binary.BigEndian.Uint32(plain[1:5]),
			FecIdx:  binary.BigEndian.Uint16(plain[5:7]),
			Data:    plain[FecDataRHdr : FecDataRHdr+innerLen],
			FecRGen: binary.BigEndian.Uint32(plain[off : off+4]),
			FecK:    binary.BigEndian.Uint16(plain[off+4 : off+6]),
			FecE:    uint16(rE),
			FecSeed: binary.BigEndian.Uint32(plain[off+8 : off+12]),
			Repair:  plain[off+EmbRepairHdr : off+EmbRepairHdr+rE],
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
	case TypeFecCfg:
		if len(plain) < fecCfgLen {
			return Frame{}, ErrShort
		}
		f := Frame{
			Type:       TypeFecCfg,
			Redundancy: binary.BigEndian.Uint16(plain[1:3]),
			FecLossQ16: binary.BigEndian.Uint16(plain[3:5]),
		}
		if len(plain) >= fecCfgFlagsLen {
			f.FecFlags = plain[5] // older peers send five bytes: no flags
		}
		return f, nil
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
	case TypePorts:
		if len(plain) < 3 {
			return Frame{}, ErrShort
		}
		n := int(plain[1])
		if n == 0 {
			return Frame{Type: TypePorts, Carry: plain[2]}, nil
		}
		if n > MaxPorts || 2+2*n > len(plain) {
			return Frame{}, ErrBounds
		}
		ports := make([]uint16, n)
		for i := range ports {
			ports[i] = binary.BigEndian.Uint16(plain[2+2*i:])
		}
		return Frame{Type: TypePorts, Ports: ports}, nil
	case TypeStream:
		if len(plain) < StreamHdr {
			return Frame{}, ErrShort
		}
		n := int(binary.BigEndian.Uint16(plain[1:3]))
		if StreamHdr+n > len(plain) {
			return Frame{}, ErrBounds
		}
		return Frame{Type: TypeStream, Token: binary.BigEndian.Uint32(plain[3:7]), Data: plain[StreamHdr : StreamHdr+n]}, nil
	case TypeAck:
		if len(plain) < ackLen {
			return Frame{}, ErrShort
		}
		return Frame{Type: TypeAck, Ack: Ack{
			Path:    plain[1],
			Ctr:     binary.BigEndian.Uint64(plain[2:10]),
			Packets: binary.BigEndian.Uint64(plain[10:18]),
			Bytes:   binary.BigEndian.Uint64(plain[18:26]),
			RecvAt:  binary.BigEndian.Uint64(plain[26:34]),
			Hold:    binary.BigEndian.Uint32(plain[34:38]),
		}}, nil
	case TypeStatus:
		if len(plain) < statusLen {
			return Frame{}, ErrShort
		}
		return Frame{
			Type:      TypeStatus,
			Hop:       plain[1],
			MinRTTms:  binary.BigEndian.Uint16(plain[2:4]),
			LossQ16:   binary.BigEndian.Uint16(plain[4:6]),
			BtlBwKbps: binary.BigEndian.Uint32(plain[6:10]),
			WinLo:     binary.BigEndian.Uint16(plain[10:12]),
			WinHi:     binary.BigEndian.Uint16(plain[12:14]),
		}, nil
	default:
		return Frame{}, ErrType
	}
}
