// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package obfs

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"
)

// packet is one of session sid as a session with short headers seals them: its sealed
// bytes random.
func packet(r *rand.Rand, sid, number uint32, sealed int) []byte {
	b := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, sid), number)
	for range sealed {
		b = append(b, byte(r.Uint32()))
	}
	return b
}

// Of a packet with a short header the header is hidden and the rest goes as it is, behind
// a record's header in the one mode and behind nothing in the other; and it is read
// again whatever mode the reader is in itself.
func TestShort(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	psk := []byte("a sufficiently long pre-shared key for obfs")
	send, recv, other := New(psk, ModePlain), New(psk, ModeTLS), New([]byte("a different pre-shared key entirely, also long"), ModeTLS)
	for _, m := range []Mode{ModePlain, ModeTLS, ModePlain} {
		send.SetMode(m)
		var front []byte
		for _, n := range []int{16, 17, 300, 1444} {
			pkt := packet(r, 0xdeadbeef, 77, n)
			if m == ModeTLS {
				front = []byte{0x17, 3, 3, byte(len(pkt) >> 8), byte(len(pkt))}
			}
			w := send.Short().Wrap(pkt)
			if len(w) != len(pkt)+send.Short().Overhead() || !bytes.HasPrefix(w, front) || !bytes.Equal(w[len(front)+8:], pkt[8:]) {
				t.Fatalf("%v: a packet of %d bytes is %d on the wire, beginning %x", m, len(pkt), len(w), w[:13])
			}
			if bytes.Contains(w, pkt[:4]) || bytes.Contains(w, pkt[4:8]) {
				t.Fatalf("%v: the header is to be read on the wire", m)
			}
			was := bytes.Clone(w)
			if sid, ok := recv.Short().PeekSID(w); !ok || sid != 0xdeadbeef || !bytes.Equal(w, was) {
				t.Fatalf("%v: peeked %#x, %v", m, sid, ok)
			}
			if sid, _ := other.Short().PeekSID(w); sid == 0xdeadbeef {
				t.Fatalf("%v: another key reads the session id", m)
			}
			if got, err := recv.Short().UnwrapIn(w); err != nil || !bytes.Equal(got, pkt) {
				t.Fatalf("%v: %d bytes came back as %x, %v", m, n, got, err)
			}
		}
	}
	for n := range leastShort + prefixLen {
		b := append([]byte{0x17, 3, 3, 0, byte(max(n-prefixLen, 0))}, make([]byte, n)...)[:n]
		if _, ok := recv.Short().PeekSID(b); ok {
			t.Fatalf("a session id in a record of %d bytes", n)
		}
		if _, err := recv.Short().UnwrapIn(b); err == nil {
			t.Fatalf("a packet in a record of %d bytes", n)
		}
	}
}

// Nothing of a session's headers stands still on the wire: over its packets, which share
// the session id and count up, each byte of the header takes every value.
func TestShortHeadersShowNoPattern(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	s := New(make([]byte, 32), ModePlain).Short()
	var seen [head][256]bool
	for i := range uint32(8192) { // a value is not among so many random bytes once in 2^46 times
		for at, b := range s.Wrap(packet(r, 1, i, 16))[:head] {
			seen[at][b] = true
		}
	}
	for at := range seen {
		for v, was := range seen[at] {
			if !was {
				t.Fatalf("byte %d of the header is never %#x", at, v)
			}
		}
	}
}
