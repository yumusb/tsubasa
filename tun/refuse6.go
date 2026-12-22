// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tun

import (
	"encoding/binary"
	"time"
)

// Refuser6 answers the IPv6 packets an adapter hands over that are not
// carried, so that their sender fails at once and falls back to IPv4. A TCP
// segment is answered with a reset, which refuses a connection on every
// stack; anything else with an ICMPv6 error. (The error alone is not enough
// for TCP: Linux fails a connect on it, Windows keeps retrying -- over ten
// seconds, in a run of yamabiko there.) The errors are rate-limited, as a
// router's are (RFC 4443 section 2.4(f)): a burst of 64, refilled at 64 a
// second. Resets are not: there is one per segment the host itself sent, and
// no more.
type Refuser6 struct {
	tokens float64
	last   time.Time
}

const refuse6Burst = 64

// Refuse returns what to write back for pkt: a TCP reset, an ICMPv6 error, or
// nil when none is due (Reset6, Unreachable6) or the errors' rate limit is
// spent.
func (s *Refuser6) Refuse(pkt []byte, now time.Time) []byte {
	if rst := Reset6(pkt); rst != nil {
		return rst
	}
	if s.last.IsZero() {
		s.tokens = refuse6Burst
	} else if s.tokens += refuse6Burst * now.Sub(s.last).Seconds(); s.tokens > refuse6Burst {
		s.tokens = refuse6Burst
	}
	s.last = now
	reply := Unreachable6(pkt)
	if reply == nil || s.tokens < 1 {
		return nil
	}
	s.tokens--
	return reply
}

// maxUnreachable6 is the largest ICMPv6 error to build: the IPv6 minimum MTU, so
// it is delivered whatever the interface (RFC 4443 section 2.4(c)).
const maxUnreachable6 = 1280

// Unreachable6 builds an ICMPv6 "destination unreachable" for the IPv6 packet pkt,
// from the address it was going to, so the application that sent pkt fails at
// once instead of waiting out a timeout. For a UDP datagram the code is "port
// unreachable", what a host with nothing on that port answers: a connected UDP
// socket is told of that one (a refused connection), while "no route" is an
// error stacks keep to themselves. Anything else gets "no route". (TCP is better
// answered with Reset6.) It returns nil when no error may be
// sent for pkt (RFC 4443 section 2.4(e)): it is not a well-formed IPv6 packet, it
// is itself an ICMPv6 error, or it was not sent between unicast addresses.
func Unreachable6(pkt []byte) []byte {
	const hdr, icmpHdr = 40, 8
	if len(pkt) < hdr || pkt[0]>>4 != 6 || hdr+int(be16(pkt[4:6])) != len(pkt) {
		return nil
	}
	src, dst := pkt[8:24], pkt[24:40]
	if dst[0] == 0xff || src[0] == 0xff || allZero(src) {
		return nil // multicast either way, or the unspecified source
	}
	if pkt[6] == 58 && len(pkt) > hdr && pkt[hdr] < 128 {
		return nil // an ICMPv6 error: never answer one with another
	}
	quote := pkt
	if len(quote) > maxUnreachable6-hdr-icmpHdr {
		quote = quote[:maxUnreachable6-hdr-icmpHdr]
	}
	out := make([]byte, hdr+icmpHdr+len(quote))
	out[0] = 0x60
	putBE16(out[4:6], uint16(icmpHdr+len(quote)))
	out[6], out[7] = 58, 64 // next header ICMPv6, hop limit
	copy(out[8:24], dst)    // from the address the packet was going to
	copy(out[24:40], src)   // back to its sender
	out[hdr] = 1            // type: destination unreachable; code 0: no route
	if pkt[6] == 17 {
		out[hdr+1] = 4 // port unreachable
	}
	copy(out[hdr+icmpHdr:], quote)
	// Checksum over the pseudo-header (addresses, upper-layer length, next header)
	// and the message.
	sum := sum16(out[8:40], 0)
	sum += uint32(icmpHdr + len(quote))
	sum += 58
	putBE16(out[hdr+2:hdr+4], fold(sum16(out[hdr:], sum)))
	return out
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Reset6 builds the TCP reset that a host with nothing listening would send back
// for the IPv6 TCP segment pkt (RFC 9293 section 3.10.7.1), as if from the address
// the segment was going to. A connection attempt that meets one is refused at
// once on every stack. An ICMPv6 "unreachable" is not enough for that: Linux
// fails the connect on it, Windows goes on retrying until its own timeout.
//
// It returns nil when pkt is not a TCP segment directly inside a well-formed IPv6
// packet between unicast addresses, or is itself a reset.
func Reset6(pkt []byte) []byte {
	const hdr, tcpHdr = 40, 20
	if len(pkt) < hdr+tcpHdr || pkt[0]>>4 != 6 || hdr+int(be16(pkt[4:6])) != len(pkt) || pkt[6] != 6 {
		return nil
	}
	src, dst := pkt[8:24], pkt[24:40]
	if dst[0] == 0xff || src[0] == 0xff || allZero(src) {
		return nil
	}
	seg := pkt[hdr:]
	off := int(seg[12]>>4) * 4
	const fin, syn, rst, ack = 0x01, 0x02, 0x04, 0x10
	flags := seg[13]
	if off < tcpHdr || off > len(seg) || flags&rst != 0 {
		return nil
	}

	out := make([]byte, hdr+tcpHdr)
	out[0] = 0x60
	putBE16(out[4:6], tcpHdr)
	out[6], out[7] = 6, 64 // next header TCP, hop limit
	copy(out[8:24], dst)
	copy(out[24:40], src)
	t := out[hdr:]
	copy(t[0:2], seg[2:4]) // from the port the segment was going to
	copy(t[2:4], seg[0:2])
	if flags&ack != 0 {
		// The segment acknowledges something: the reset takes its sequence number
		// from that, so the sender accepts it.
		copy(t[4:8], seg[8:12])
		t[13] = rst
	} else {
		// Otherwise it acknowledges everything the segment occupied.
		n := uint32(len(seg) - off)
		if flags&syn != 0 {
			n++
		}
		if flags&fin != 0 {
			n++
		}
		binary.BigEndian.PutUint32(t[8:12], binary.BigEndian.Uint32(seg[4:8])+n)
		t[13] = rst | ack
	}
	t[12] = tcpHdr / 4 << 4
	// Checksum over the pseudo-header (addresses, upper-layer length, next
	// header) and the segment.
	sum := sum16(out[8:40], 0) + tcpHdr + 6
	putBE16(t[16:18], fold(sum16(t, sum)))
	return out
}

// The Internet checksum (RFC 1071).

// sum16 accumulates the 16-bit one's-complement sum of b into init.
func sum16(b []byte, init uint32) uint32 {
	s := init
	i := 0
	for ; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if i < len(b) { // odd trailing byte, padded with a zero low byte
		s += uint32(b[i]) << 8
	}
	return s
}

// fold reduces a 32-bit accumulator to the 16-bit one's-complement checksum.
func fold(s uint32) uint16 {
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

func be16(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }
func putBE16(b []byte, v uint16) {
	b[0] = byte(v >> 8)
	b[1] = byte(v)
}
