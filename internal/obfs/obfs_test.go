// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package obfs

import (
	"bytes"
	"sync"
	"testing"
)

func TestWrapUnwrapRoundTrip(t *testing.T) {
	o := New([]byte("a sufficiently long pre-shared key for obfs"), ModePlain)
	for _, n := range []int{0, 1, 12, 100, 533, 1452} {
		pkt := make([]byte, n)
		for i := range pkt {
			pkt[i] = byte(i*7 + 3)
		}
		w := o.Wrap(pkt)
		if len(w) != n+o.Overhead() {
			t.Fatalf("n=%d wrapped len %d, want %d", n, len(w), n+o.Overhead())
		}
		got, err := o.Unwrap(w)
		if err != nil {
			t.Fatalf("n=%d unwrap: %v", n, err)
		}
		if !bytes.Equal(got, pkt) {
			t.Fatalf("n=%d round trip mismatch", n)
		}
	}
}

func TestTLSModeRoundTripAndPrefix(t *testing.T) {
	o := New([]byte("a sufficiently long pre-shared key for obfs"), ModeTLS)
	pkt := bytes.Repeat([]byte{0xA5}, 200)
	w := o.Wrap(pkt)
	// The first bytes are a TLS record's: content type 0x16 or 0x17, version 3.x.
	if !(w[0] >= 0x16 && w[0] <= 0x17 && w[1] == 0x03 && w[2] <= 0x09) {
		t.Fatalf("TLS prefix %x does not begin as a TLS record does", w[:3])
	}
	if len(w) != len(pkt)+o.Overhead() {
		t.Fatalf("wrapped len %d, want %d", len(w), len(pkt)+o.Overhead())
	}
	got, err := o.Unwrap(w)
	if err != nil || !bytes.Equal(got, pkt) {
		t.Fatalf("TLS-mode round trip failed: err=%v", err)
	}
}

func TestWrapHidesPrefixAndVaries(t *testing.T) {
	o := New([]byte("a sufficiently long pre-shared key for obfs"), ModePlain)
	// Same plaintext, two wraps -> different bytes (fresh nonce), and neither
	// equals the plaintext prefix (the cleartext header is masked).
	pkt := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0, 0, 0, 0, 1, 0x10, 0x20}
	a, b := o.Wrap(pkt), o.Wrap(pkt)
	if bytes.Equal(a, b) {
		t.Fatal("two wraps of the same packet are identical (nonce not random?)")
	}
	if bytes.Equal(a[o.Overhead():o.Overhead()+4], pkt[:4]) {
		t.Fatal("wrapped body leaks the cleartext prefix")
	}
}

func TestModeSwitchConstantOverheadAndAgnosticUnwrap(t *testing.T) {
	psk := []byte("a sufficiently long pre-shared key for obfs")
	// Sender flips modes at runtime; receiver is built in the OTHER mode and is
	// never told about the switch. Both must decode, and the wire size must not
	// change -- this is what lets the tuner switch shaping with no re-negotiation
	// and no disturbance to the window-dodging size budget.
	send := New(psk, ModePlain)
	recv := New(psk, ModeTLS) // deliberately mismatched; Unwrap is mode-agnostic
	pkt := bytes.Repeat([]byte{0x5A}, 300)

	var sizes []int
	for _, m := range []Mode{ModePlain, ModeTLS, ModePlain, ModeTLS} {
		send.SetMode(m)
		if send.Mode() != m {
			t.Fatalf("Mode()=%v after SetMode(%v)", send.Mode(), m)
		}
		w := send.Wrap(pkt)
		sizes = append(sizes, len(w))
		got, err := recv.Unwrap(w)
		if err != nil {
			t.Fatalf("mode %v: cross-mode unwrap: %v", m, err)
		}
		if !bytes.Equal(got, pkt) {
			t.Fatalf("mode %v: cross-mode round trip mismatch", m)
		}
		// The TLS shaping must actually appear on the wire when selected.
		isTLS := w[0] == 0x17 && w[1] == 0x03 && w[2] == 0x03
		if (m == ModeTLS) != isTLS {
			t.Fatalf("mode %v: wire prefix %x mismatch (isTLS=%v)", m, w[:3], isTLS)
		}
	}
	for i, s := range sizes {
		if s != sizes[0] {
			t.Fatalf("wrapped size changed across modes: sizes=%v (idx %d)", sizes, i)
		}
		if s != len(pkt)+overhead {
			t.Fatalf("wrapped size %d, want %d", s, len(pkt)+overhead)
		}
	}
}

func TestUnwrapWrongKeyGarbles(t *testing.T) {
	a := New([]byte("a sufficiently long pre-shared key for obfs"), ModePlain)
	b := New([]byte("a different pre-shared key entirely, also long"), ModePlain)
	pkt := bytes.Repeat([]byte("hello"), 8)
	got, err := b.Unwrap(a.Wrap(pkt)) // wrong key: no error, but garbage
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if bytes.Equal(got, pkt) {
		t.Fatal("unwrap with the wrong key recovered the plaintext")
	}
	if _, err := a.Unwrap([]byte{1, 2, 3}); err == nil {
		t.Fatal("short datagram should error")
	}
}

// PeekSID reads the first four inner bytes without unwrapping the datagram, and
// only the key that wrapped it reads them right.
func TestPeekSIDMatchesUnwrap(t *testing.T) {
	mine := New([]byte("0123456789abcdef0123456789abcdef"), ModeTLS)
	other := New([]byte("fedcba9876543210fedcba9876543210"), ModePlain)
	inner := []byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8}
	wrapped := mine.Wrap(inner)
	if sid, ok := mine.PeekSID(wrapped); !ok || sid != 0xdeadbeef {
		t.Fatalf("peeked %#x ok=%v, want 0xdeadbeef", sid, ok)
	}
	if sid, ok := other.PeekSID(wrapped); ok && sid == 0xdeadbeef {
		t.Fatal("another key read the same session id")
	}
	if _, err := mine.UnwrapIn(wrapped[:overhead-1]); err == nil {
		t.Fatal("unwrapped a datagram shorter than what is put around one")
	}
	if _, ok := mine.PeekSID(wrapped[:overhead+3]); ok {
		t.Fatal("peeked into a datagram with no room for a session id")
	}
}

// Random bytes are drawn for many packets at once: no two packets get the
// same, on however many goroutines.
func TestNoNonceTwice(t *testing.T) {
	o := New(make([]byte, 32), ModePlain)
	const each = 5000
	got := make(chan string, 8*each)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range each {
				got <- string(o.Wrap([]byte("x"))[:prefixLen+nonceLen])
			}
		})
	}
	wg.Wait()
	close(got)
	seen := make(map[string]bool)
	for n := range got {
		if seen[n] {
			t.Fatalf("the prefix and nonce %x came twice", n)
		}
		seen[n] = true
	}
}

// Wrapped where it lies or into room given, and unwrapped into the reader's
// own buffer or where it lies, a packet is what it was; a buffer too short gets
// what it holds.
func TestInPlace(t *testing.T) {
	for _, mode := range []Mode{ModePlain, ModeTLS} {
		o := New(make([]byte, 32), mode)
		for n := range 300 {
			want := bytes.Repeat([]byte{byte(n)}, n)
			b := append(make([]byte, o.Overhead()), want...)
			b = o.WrapIn(b, o.Overhead())
			if n >= 16 && bytes.Contains(b, want) {
				t.Fatalf("%d bytes: not hidden", n)
			}
			if got, err := o.Unwrap(b); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%d bytes: %x, %v", n, got, err)
			}
			for _, size := range []int{n / 2, n, n + 50} {
				dst := bytes.Repeat([]byte{0xa5}, size)
				got, err := o.UnwrapTo(dst, b)
				if err != nil || !bytes.Equal(got, want[:min(size, n)]) || !bytes.Equal(dst[len(got):], bytes.Repeat([]byte{0xa5}, size-len(got))) {
					t.Fatalf("%d bytes into %d: %x, %v", n, size, dst, err)
				}
			}
			w := o.WrapTo(bytes.Repeat([]byte{0xa5}, 400), want)
			for _, b := range [][]byte{b, w} {
				if got, err := o.UnwrapIn(b); err != nil || len(b) != o.Overhead()+n || !bytes.Equal(got, want) || !bytes.Equal(b[o.Overhead():], want) {
					t.Fatalf("%d bytes where they lie: %x, %v", n, got, err)
				}
			}
		}
	}
}
