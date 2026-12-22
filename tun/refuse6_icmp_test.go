// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tun

import (
	"bytes"
	"net/netip"
	"testing"
)

// v6Packet builds an IPv6 packet with the given next header and payload.
func v6Packet(src, dst string, next byte, payload []byte) []byte {
	p := make([]byte, 40+len(payload))
	p[0] = 0x60
	putBE16(p[4:6], uint16(len(payload)))
	p[6], p[7] = next, 64
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	copy(p[40:], payload)
	return p
}

func TestUnreachable6AnswersTheSenderWithAValidError(t *testing.T) {
	syn := v6Packet("2001:db8::1", "2606:4700::1111", 6, bytes.Repeat([]byte{0xab}, 20))
	r := Unreachable6(syn)
	if r == nil {
		t.Fatal("no reply to a TCP packet between unicast addresses")
	}
	if r[0]>>4 != 6 || r[6] != 58 || int(be16(r[4:6])) != len(r)-40 {
		t.Fatalf("not a well-formed IPv6 ICMPv6 packet: % x", r[:48])
	}
	if !bytes.Equal(r[8:24], syn[24:40]) || !bytes.Equal(r[24:40], syn[8:24]) {
		t.Fatal("the reply is not addressed from the packet's destination back to its source")
	}
	if r[40] != 1 || r[41] != 0 {
		t.Fatalf("type %d code %d, want destination unreachable (1), no route (0)", r[40], r[41])
	}
	if !bytes.Equal(r[48:], syn) {
		t.Fatal("the reply does not quote the packet it answers")
	}
	// A receiver verifies the checksum over the pseudo-header and the message:
	// with the checksum field in place the sum must fold to zero.
	sum := sum16(r[8:40], 0) + uint32(len(r)-40) + 58
	if fold(sum16(r[40:], sum)) != 0 {
		t.Fatal("the ICMPv6 checksum does not verify")
	}
}

func TestUnreachable6StaysWithinTheMinimumMTU(t *testing.T) {
	big := v6Packet("2001:db8::1", "2606:4700::1111", 17, make([]byte, 1400))
	r := Unreachable6(big)
	if len(r) != maxUnreachable6 {
		t.Fatalf("reply is %d bytes, want %d", len(r), maxUnreachable6)
	}
	sum := sum16(r[8:40], 0) + uint32(len(r)-40) + 58
	if fold(sum16(r[40:], sum)) != 0 {
		t.Fatal("the checksum of a truncated quote does not verify")
	}
}

func TestUnreachable6SendsNoErrorWhereNoneIsAllowed(t *testing.T) {
	for name, pkt := range map[string][]byte{
		"an ICMPv6 error":       v6Packet("2001:db8::1", "2606:4700::1111", 58, []byte{1, 0, 0, 0, 0, 0, 0, 0}),
		"a multicast packet":    v6Packet("fe80::1", "ff02::2", 58, []byte{133, 0, 0, 0, 0, 0, 0, 0}),
		"an unspecified source": v6Packet("::", "2606:4700::1111", 17, make([]byte, 8)),
		"a truncated packet":    v6Packet("2001:db8::1", "2606:4700::1111", 6, make([]byte, 20))[:50],
		"an IPv4 packet":        {0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2},
		"nothing":               nil,
	} {
		if r := Unreachable6(pkt); r != nil {
			t.Errorf("%s drew an ICMPv6 error", name)
		}
	}
	// An ICMPv6 informational message (echo request) is not an error and is answered.
	if Unreachable6(v6Packet("2001:db8::1", "2606:4700::1111", 58, []byte{128, 0, 0, 0, 0, 1, 0, 1})) == nil {
		t.Error("an echo request drew no error")
	}
}

// A UDP datagram is answered as its destination would answer one to a closed
// port: the one unreachable code that a connected UDP socket is told about.
func TestUnreachable6CodeByProtocol(t *testing.T) {
	for proto, want := range map[byte]byte{17: 4, 6: 0, 47: 0} {
		r := Unreachable6(v6Packet("2001:db8::1", "2606:4700::1111", proto, make([]byte, 28)))
		if r == nil || r[40] != 1 || r[41] != want {
			t.Errorf("protocol %d: type %d code %d, want destination unreachable code %d", proto, r[40], r[41], want)
		}
		sum := sum16(r[8:40], 0) + uint32(len(r)-40) + 58
		if fold(sum16(r[40:], sum)) != 0 {
			t.Errorf("protocol %d: the checksum does not verify", proto)
		}
	}
}
