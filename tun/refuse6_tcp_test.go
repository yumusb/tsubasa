// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package tun

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// tcp6 builds an IPv6 TCP segment from port 50000 to port 443.
func tcp6(src, dst string, seq, ack uint32, flags byte, payload []byte) []byte {
	seg := make([]byte, 20+len(payload))
	putBE16(seg[0:2], 50000)
	putBE16(seg[2:4], 443)
	binary.BigEndian.PutUint32(seg[4:8], seq)
	binary.BigEndian.PutUint32(seg[8:12], ack)
	seg[12], seg[13] = 5<<4, flags
	copy(seg[20:], payload)
	return v6Packet(src, dst, 6, seg)
}

func tcpChecksumVerifies(r []byte) bool {
	sum := sum16(r[8:40], 0) + uint32(len(r)-40) + 6
	return fold(sum16(r[40:], sum)) == 0
}

// A connection attempt is answered as a host with nothing listening answers it:
// a reset that acknowledges the SYN, from the address and port it was sent to.
func TestReset6RefusesAConnectionAttempt(t *testing.T) {
	syn := tcp6("2001:db8::1", "2606:4700::1111", 0x01020304, 0, 0x02, nil)
	r := Reset6(syn)
	if len(r) != 60 || r[0]>>4 != 6 || r[6] != 6 || be16(r[4:6]) != 20 {
		t.Fatalf("not a 20-byte TCP segment in IPv6: % x", r)
	}
	if !bytes.Equal(r[8:24], syn[24:40]) || !bytes.Equal(r[24:40], syn[8:24]) {
		t.Fatal("not addressed from the segment's destination back to its source")
	}
	if be16(r[40:42]) != 443 || be16(r[42:44]) != 50000 {
		t.Fatalf("ports %d -> %d, want 443 -> 50000", be16(r[40:42]), be16(r[42:44]))
	}
	if r[53] != 0x14 {
		t.Fatalf("flags %#02x, want RST|ACK", r[53])
	}
	if seq, ack := binary.BigEndian.Uint32(r[44:48]), binary.BigEndian.Uint32(r[48:52]); seq != 0 || ack != 0x01020305 {
		t.Fatalf("seq %#x ack %#x, want 0 and the SYN's sequence number plus one", seq, ack)
	}
	if !tcpChecksumVerifies(r) {
		t.Fatal("the TCP checksum does not verify")
	}
}

// A segment that carries an acknowledgement is reset from the sequence number it
// acknowledges; one that does not, by acknowledging all it occupied.
func TestReset6SequenceNumbers(t *testing.T) {
	data := tcp6("2001:db8::1", "2606:4700::1111", 1000, 777, 0x18, []byte("hello")) // PSH|ACK
	r := Reset6(data)
	if r == nil || r[53] != 0x04 || binary.BigEndian.Uint32(r[44:48]) != 777 || binary.BigEndian.Uint32(r[48:52]) != 0 {
		t.Fatalf("for a segment with ACK: flags %#02x seq %d, want RST alone from 777", r[53], binary.BigEndian.Uint32(r[44:48]))
	}
	if !tcpChecksumVerifies(r) {
		t.Fatal("checksum")
	}
	bare := tcp6("2001:db8::1", "2606:4700::1111", 1000, 0, 0x01, []byte("hello")) // FIN, no ACK
	r = Reset6(bare)
	if r == nil || r[53] != 0x14 || binary.BigEndian.Uint32(r[48:52]) != 1000+5+1 {
		t.Fatalf("for a segment without ACK: flags %#02x ack %d, want RST|ACK acknowledging 1006", r[53], binary.BigEndian.Uint32(r[48:52]))
	}
}

func TestReset6AnswersOnlyWhatATCPHostWould(t *testing.T) {
	short := v6Packet("2001:db8::1", "2606:4700::1111", 6, make([]byte, 12))
	badOffset := tcp6("2001:db8::1", "2606:4700::1111", 1, 0, 0x02, nil)
	badOffset[40+12] = 15 << 4 // header said to be 60 bytes of a 20-byte segment
	for name, pkt := range map[string][]byte{
		"a reset":               tcp6("2001:db8::1", "2606:4700::1111", 1, 0, 0x04, nil),
		"a reset with ACK":      tcp6("2001:db8::1", "2606:4700::1111", 1, 9, 0x14, nil),
		"UDP":                   v6Packet("2001:db8::1", "2606:4700::1111", 17, make([]byte, 28)),
		"behind an extension":   v6Packet("2001:db8::1", "2606:4700::1111", 0, make([]byte, 28)),
		"to a multicast group":  tcp6("2001:db8::1", "ff02::1", 1, 0, 0x02, nil),
		"from no address":       tcp6("::", "2606:4700::1111", 1, 0, 0x02, nil),
		"a truncated header":    short,
		"a false header length": badOffset,
		"IPv4":                  {0x45, 0, 0, 20},
	} {
		if r := Reset6(pkt); r != nil {
			t.Errorf("%s was answered with a reset: % x", name, r)
		}
	}
}
