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
// This file is the portable, syscall-free core: IP and TCP header (de)serialisation
// and the per-connection Endpoint state machine. It is unit-tested by running two
// Endpoints against each other in memory; the OS glue lives in raw_linux.go.
package faketcp

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"net/netip"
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
	ipv6HdrLen = 40
	tcpHdrLen  = 20 // of a data segment: options go with the SYNs alone
	// hdrMost is what goes ahead of a datagram at most, over IPv6; over IPv4 it is 20 less.
	hdrMost = ipv6HdrLen + tcpHdrLen
	// MaxPayload is the largest datagram that fits one fake-TCP segment without
	// overflowing the 16-bit length in its IP header. Real datagrams sit far below
	// this (the MTU budget); it is a defensive backstop.
	MaxPayload = 0xFFFF - ipv4HdrLen - tcpHdrLen
	maxPayload = MaxPayload
)

var (
	errShort    = errors.New("faketcp: packet too short")
	errNotTCP   = errors.New("faketcp: not a TCP packet")
	errChecksum = errors.New("faketcp: bad TCP checksum")
)

// segment is a parsed TCP segment (the fields we use).
type segment struct {
	srcIP, dstIP     netip.Addr
	srcPort, dstPort uint16
	seq, ack         uint32
	flags            uint8
	payload          []byte
	// What a stack sets beside: the options (a multiple of four bytes), the
	// window as the field has it, the IP header's time to live, and its
	// identification (IPv4) or flow label (IPv6).
	options []byte
	window  uint16
	ttl     uint8
	id      uint16
	label   uint32

	whole []byte // of one parsed: the segment, header and all, that its checksum is of
}

// buildPacket marshals a full IP+TCP packet with its checksums.
func buildPacket(s segment) []byte {
	n := hdrMost + len(s.options) + len(s.payload)
	if n > 0xFFFF {
		return nil // payload would overflow the IP header's length; caller must cap
	}
	b := make([]byte, n)
	hdr := putHeader(b, s, len(s.payload))
	complete(b[:hdr], len(s.options), s.payload)
	return b[:hdr+copy(b[hdr:], s.payload)]
}

// putHeader writes into b what goes ahead of n bytes of payload, and returns how long it is. In the place of the TCP
// checksum it leaves the sum of what goes into that beside the segment, for complete to finish, or a card.
func putHeader(b []byte, s segment, n int) int {
	ip, hdr := ipv4HdrLen, tcpHdrLen+len(s.options)
	if s.srcIP.Is4() {
		b[0] = 0x45 // version 4, IHL 5
		b[1], b[7] = 0, 0
		binary.BigEndian.PutUint16(b[2:4], uint16(ip+hdr+n))
		binary.BigEndian.PutUint16(b[4:6], s.id)
		b[6] = 0x40 // don't fragment
		b[8] = s.ttl
		b[9] = 6 // protocol = TCP
		b[10], b[11] = 0, 0
		src, dst := s.srcIP.As4(), s.dstIP.As4()
		copy(b[12:16], src[:])
		copy(b[16:20], dst[:])
		binary.BigEndian.PutUint16(b[10:12], checksum(b[:ipv4HdrLen]))
	} else {
		ip = ipv6HdrLen
		binary.BigEndian.PutUint32(b[0:4], 6<<28|s.label)
		binary.BigEndian.PutUint16(b[4:6], uint16(hdr+n))
		b[6] = 6 // next header = TCP
		b[7] = s.ttl
		src, dst := s.srcIP.As16(), s.dstIP.As16()
		copy(b[8:24], src[:])
		copy(b[24:40], dst[:])
	}
	t := b[ip:]
	binary.BigEndian.PutUint16(t[0:2], s.srcPort)
	binary.BigEndian.PutUint16(t[2:4], s.dstPort)
	binary.BigEndian.PutUint32(t[4:8], s.seq)
	binary.BigEndian.PutUint32(t[8:12], s.ack)
	t[12] = byte(hdr/4) << 4 // data offset, in words
	t[13] = s.flags
	binary.BigEndian.PutUint16(t[14:16], s.window)
	binary.BigEndian.PutUint16(t[16:18], ^finish(pseudo(s.srcIP, s.dstIP, hdr+n)))
	t[18], t[19] = 0, 0
	copy(t[tcpHdrLen:], s.options)
	return ip + hdr
}

// complete finishes the TCP checksum of a header of putHeader's, with so many bytes of options, over payload.
func complete(hdr []byte, options int, payload []byte) {
	t := hdr[len(hdr)-options-tcpHdrLen:]
	binary.BigEndian.PutUint16(t[16:18], finish(sum(sum(0, t), payload)))
}

// parsePacket decodes an IP+TCP packet, verifying the TCP checksum.
func parsePacket(b []byte) (segment, error) {
	s, err := parse(b)
	if err == nil && !s.sound() {
		err = errChecksum
	}
	return s, err
}

// sound reports whether the TCP checksum of a segment parsed is right, or is what a stack
// leaves in its place that has checked it and joined others to it.
func (s *segment) sound() bool {
	beside := pseudo(s.srcIP, s.dstIP, len(s.whole))
	return binary.BigEndian.Uint16(s.whole[16:]) == ^finish(beside) || finish(sum(beside, s.whole)) == 0
}

// record is the length of the TLS record of application data at the start of b, 0 if
// there is none: under obfuscation or a look a datagram that goes under TCP headers is one
// whole record, and says itself where it ends.
func record(b []byte) int {
	if len(b) < 5 || b[0] != 0x17 || b[1] != 3 || b[2] != 3 {
		return 0
	}
	return 5 + int(binary.BigEndian.Uint16(b[3:]))
}

// cut takes the first datagram off what segments carried: several that came joined are
// records, all but the last (Endpoint.seal).
func cut(b []byte) (first, more []byte) {
	if n := record(b); n > 0 && n < len(b) {
		return b[:n], b[n:]
	}
	return b, nil
}

// parse is parsePacket but for the checksum. The segment's slices are b's.
func parse(b []byte) (segment, error) {
	var s segment
	if len(b) < ipv4HdrLen {
		return s, errShort
	}
	ip, total, proto := ipv6HdrLen, 0, byte(0)
	switch v := b[0] >> 4; {
	case v == 4:
		ip, total, proto = int(b[0]&0x0F)*4, int(binary.BigEndian.Uint16(b[2:4])), b[9]
		s.srcIP, s.dstIP = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		s.id, s.ttl = binary.BigEndian.Uint16(b[4:6]), b[8]
	case v == 6 && len(b) >= ipv6HdrLen:
		total, proto = ipv6HdrLen+int(binary.BigEndian.Uint16(b[4:6])), b[6]
		s.srcIP, s.dstIP = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		s.label, s.ttl = binary.BigEndian.Uint32(b[0:4])&0xFFFFF, b[7]
	}
	if proto != 6 {
		return s, errNotTCP
	}
	if ip < ipv4HdrLen || total < ip+tcpHdrLen || total > len(b) {
		return s, errShort
	}
	t := b[ip:total]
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
	s.payload, s.whole = t[dataOff:], t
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

// pseudo is the sum of what goes into the checksum of a segment of n bytes beside it.
func pseudo(src, dst netip.Addr, n int) uint64 {
	var b [2*16 + 4]byte
	at := 2 * 16
	if src.Is4() {
		s, d := src.As4(), dst.As4()
		at = copy(b[:], append(s[:], d[:]...))
	} else {
		s, d := src.As16(), dst.As16()
		copy(b[:], s[:])
		copy(b[16:], d[:])
	}
	b[at+1] = 6
	binary.BigEndian.PutUint16(b[at+2:], uint16(n))
	return sum(0, b[:at+4])
}
