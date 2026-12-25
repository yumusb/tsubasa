// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package faketcp carries tsubasa's UDP-style wire as a TCP flow, for paths
// whose middleboxes discard UDP while passing TCP. Each tsubasa wire datagram is
// carried as the payload of a TCP segment with a plausible header (a real SYN/
// SYN-ACK/ACK handshake so stateful NAT/conntrack tracks the flow, then PSH+ACK
// data segments with monotonically advancing seq/ack). There is NO real TCP
// reliability — lost segments are not retransmitted; the layers above (tsubasa
// FEC + the inner end-to-end TCP) handle loss, exactly as over UDP. This is the
// phantun/mimic approach (header rewrite, no faketcp state machine of the kernel's),
// kept entirely in userspace over raw sockets (see raw_linux.go).
//
// This file is the portable, syscall-free core: IPv4/TCP header (de)serialisation
// and the per-connection Endpoint state machine. It is unit-tested by running two
// Endpoints against each other in memory; the OS glue lives in raw_linux.go.
package faketcp

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

// TCP flag bits.
const (
	flagFIN = 1 << 0
	flagSYN = 1 << 1
	flagRST = 1 << 2
	flagPSH = 1 << 3
	flagACK = 1 << 4
)

const (
	ipv4HdrLen = 20
	tcpHdrLen  = 20 // of a data segment: options go with the SYNs alone
	// HdrOverhead is the per-datagram wire cost of the IPv4+TCP framing vs the
	// bare payload; callers reduce their MTU budget by this (vs UDP's 8 over IP,
	// TCP's 20 costs 12 more — matching phantun's accounting).
	HdrOverhead = ipv4HdrLen + tcpHdrLen
	// MaxPayload is the largest datagram that fits one fake-TCP segment without
	// overflowing the 16-bit IPv4 total-length field. Real datagrams sit far below
	// this (the MTU budget); it is a defensive backstop.
	MaxPayload = 0xFFFF - ipv4HdrLen - tcpHdrLen
	maxPayload = MaxPayload
)

var (
	errShort    = errors.New("faketcp: packet too short")
	errNotTCP   = errors.New("faketcp: not an IPv4/TCP packet")
	errChecksum = errors.New("faketcp: bad TCP checksum")
)

// segment is a parsed TCP segment (the fields we use).
type segment struct {
	srcIP, dstIP     [4]byte
	srcPort, dstPort uint16
	seq, ack         uint32
	flags            uint8
	payload          []byte
	// What a stack sets beside: the options (a multiple of four bytes), the
	// window as the field has it, the IP header's identification and time to
	// live.
	options []byte
	window  uint16
	id      uint16
	ttl     uint8
}

// buildPacket marshals a full IPv4+TCP packet with both checksums.
func buildPacket(s segment) []byte {
	hdr := tcpHdrLen + len(s.options)
	total := ipv4HdrLen + hdr + len(s.payload)
	if total > 0xFFFF {
		return nil // payload would overflow the IPv4 total-length field; caller must cap
	}
	b := make([]byte, total)

	// IPv4 header.
	b[0] = 0x45 // version 4, IHL 5
	binary.BigEndian.PutUint16(b[2:4], uint16(total))
	binary.BigEndian.PutUint16(b[4:6], s.id)
	b[6] = 0x40 // don't fragment
	b[8] = s.ttl
	b[9] = 6 // protocol = TCP
	copy(b[12:16], s.srcIP[:])
	copy(b[16:20], s.dstIP[:])
	binary.BigEndian.PutUint16(b[10:12], checksum(b[:ipv4HdrLen]))

	// TCP header.
	t := b[ipv4HdrLen:]
	binary.BigEndian.PutUint16(t[0:2], s.srcPort)
	binary.BigEndian.PutUint16(t[2:4], s.dstPort)
	binary.BigEndian.PutUint32(t[4:8], s.seq)
	binary.BigEndian.PutUint32(t[8:12], s.ack)
	t[12] = byte(hdr/4) << 4 // data offset, in words
	t[13] = s.flags
	binary.BigEndian.PutUint16(t[14:16], s.window)
	copy(t[tcpHdrLen:], s.options)
	copy(t[hdr:], s.payload)
	binary.BigEndian.PutUint16(t[16:18], tcpChecksum(s.srcIP, s.dstIP, t[:hdr], s.payload))
	return b
}

// parsePacket decodes an IPv4+TCP packet, verifying the TCP checksum.
func parsePacket(b []byte) (segment, error) {
	var s segment
	if len(b) < ipv4HdrLen {
		return s, errShort
	}
	if b[0]>>4 != 4 || b[9] != 6 {
		return s, errNotTCP
	}
	ihl := int(b[0]&0x0F) * 4
	if ihl < ipv4HdrLen || len(b) < ihl+tcpHdrLen {
		return s, errShort
	}
	copy(s.srcIP[:], b[12:16])
	copy(s.dstIP[:], b[16:20])
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total < ihl+tcpHdrLen || total > len(b) {
		return s, errShort
	}
	t := b[ihl:total]
	dataOff := int(t[12]>>4) * 4
	if dataOff < tcpHdrLen || dataOff > len(t) {
		return s, errShort
	}
	s.srcPort = binary.BigEndian.Uint16(t[0:2])
	s.dstPort = binary.BigEndian.Uint16(t[2:4])
	s.seq = binary.BigEndian.Uint32(t[4:8])
	s.ack = binary.BigEndian.Uint32(t[8:12])
	s.flags = t[13]
	s.window = binary.BigEndian.Uint16(t[14:16])
	s.options = t[tcpHdrLen:dataOff]
	s.id, s.ttl = binary.BigEndian.Uint16(b[4:6]), b[8]
	s.payload = t[dataOff:]
	if tcpChecksum(s.srcIP, s.dstIP, t, nil) != 0 {
		return s, errChecksum
	}
	return s, nil
}

// checksum is the one's-complement Internet checksum over b.
func checksum(b []byte) uint16 { return finish(sum(0, b)) }

// sum adds b to a one's-complement sum, eight bytes at a time and little end
// first, which only turns the result's two bytes round: finish turns them
// back. All but the last b of a sum are of even length.
func sum(s uint64, b []byte) uint64 {
	var c uint64
	for ; len(b) >= 64; b = b[64:] {
		s, c = bits.Add64(s, binary.LittleEndian.Uint64(b), 0)
		s, c = bits.Add64(s, binary.LittleEndian.Uint64(b[8:]), c)
		s, c = bits.Add64(s, binary.LittleEndian.Uint64(b[16:]), c)
		s, c = bits.Add64(s, binary.LittleEndian.Uint64(b[24:]), c)
		s, c = bits.Add64(s, binary.LittleEndian.Uint64(b[32:]), c)
		s, c = bits.Add64(s, binary.LittleEndian.Uint64(b[40:]), c)
		s, c = bits.Add64(s, binary.LittleEndian.Uint64(b[48:]), c)
		s, c = bits.Add64(s, binary.LittleEndian.Uint64(b[56:]), c)
		s += c
	}
	for len(b) > 0 {
		var last [8]byte
		n := copy(last[:], b)
		s, c = bits.Add64(s, binary.LittleEndian.Uint64(last[:]), 0)
		s += c
		b = b[n:]
	}
	return s
}

func finish(s uint64) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^bits.ReverseBytes16(uint16(s))
}

// tcpChecksum computes the TCP checksum over the pseudo-header + tcp header+payload.
// When the header's checksum field is already set, the result is 0 iff it is valid
// (so parse can verify by passing the segment with its checksum in place and nil
// payload-append — the payload is contiguous in tcp here).
func tcpChecksum(src, dst [4]byte, tcp, payload []byte) uint16 {
	tcpLen := len(tcp)
	if len(payload) > 0 { // building: tcp is header only, payload separate
		tcpLen = len(tcp) + len(payload)
	}
	var pseudo [12]byte
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(tcpLen))
	// building: tcp's checksum field is still 0; verifying: it is in place
	return finish(sum(sum(sum(0, pseudo[:]), tcp), payload))
}
