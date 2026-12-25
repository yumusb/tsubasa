// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package vaes

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"math/rand/v2"
	"strconv"
	"testing"
)

// widths runs f with each width this processor has.
func widths(t *testing.T, f func(t *testing.T)) {
	if width == 0 {
		t.Skip("this processor has no wide AES: the standard library does the work")
	}
	defer func(w int) { width = w }(width)
	for _, w := range []int{512, 256} {
		if w <= width {
			width = w
			t.Run(strconv.Itoa(w), f)
		}
	}
}

func std(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return g
}

func fill(r *rand.Rand, b []byte) []byte {
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// The round keys and the powers of H, against the blocks the standard
// library makes with the same key: by way of one block of each mode, for
// many keys.
func TestKeys(t *testing.T) { widths(t, testKeys) }

func testKeys(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	for i := 0; i < 20000; i++ {
		key, nonce, p := fill(r, make([]byte, 32)), fill(r, make([]byte, 12)), fill(r, make([]byte, 300))
		if i < 256 { // a key of one bit
			clear(key)
			key[i/8] = 1 << (i % 8)
		}
		g, _ := NewGCM(key)
		if got, want := g.Seal(nil, nonce, p, nil), std(key).Seal(nil, nonce, p, nil); !bytes.Equal(got, want) {
			t.Fatalf("key %x: %x, want %x", key, got, want)
		}
	}
}

// Sealed and opened as the standard library does, at every length to past
// two turns of the loop and its rests, with data to authenticate of every
// length to past three vectors, at any alignment, in place and not; nothing
// written past the end.
func TestGCM(t *testing.T) { widths(t, testGCM) }

func testGCM(t *testing.T) {
	r := rand.New(rand.NewPCG(2, 2))
	key := fill(r, make([]byte, 32))
	g, _ := NewGCM(key)
	ref := std(key)
	try := func(n, na int) {
		nonce, data := fill(r, make([]byte, 12)), fill(r, make([]byte, na))
		off := r.IntN(64)
		p := fill(r, make([]byte, off+n))[off:]
		want := ref.Seal(nil, nonce, p, data)
		buf := bytes.Repeat([]byte{0xa5}, off+n+tagSize+64)
		if got := g.Seal(buf[off:off], nonce, p, data); !bytes.Equal(got, want) {
			t.Fatalf("%d bytes, %d of data: sealed %x, want %x", n, na, got, want)
		}
		if !bytes.Equal(buf[off+n+tagSize:], bytes.Repeat([]byte{0xa5}, 64)) || !bytes.Equal(buf[:off], bytes.Repeat([]byte{0xa5}, off)) {
			t.Fatalf("%d bytes: written outside", n)
		}
		same := append(append(make([]byte, 0, n+tagSize), p...), make([]byte, tagSize)...)
		if got := g.Seal(same[:0], nonce, same[:n], data); !bytes.Equal(got, want) {
			t.Fatalf("%d bytes: sealed in place, not the same", n)
		}
		if got, err := g.Open(nil, nonce, want, data); err != nil || !bytes.Equal(got, p) {
			t.Fatalf("%d bytes, %d of data: opened %x, %v", n, na, got, err)
		}
		if got, err := g.Open(want[:0], nonce, want, data); err != nil || !bytes.Equal(got, p) {
			t.Fatalf("%d bytes: opened in place, %v", n, err)
		}
	}
	for n := 0; n <= 4700; n++ { // to past two runs of blocks between reductions
		try(n, n%30)
	}
	for na := 0; na <= 200; na++ {
		try(0, na)
		try(r.IntN(1500), na)
	}
	try(65535, 13)
	try(1<<20+7, 5000)
}

// Any bit changed, of the ciphertext, the tag, the nonce or the data, and
// nothing is opened, nor left where it would have been.
func TestOpenRefuses(t *testing.T) { widths(t, testOpenRefuses) }

func testOpenRefuses(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 3))
	g, _ := NewGCM(fill(r, make([]byte, 32)))
	for _, n := range []int{0, 1, 16, 63, 64, 255, 256, 300, 600} {
		nonce, data := fill(r, make([]byte, 12)), fill(r, make([]byte, 20))
		ct := g.Seal(nil, nonce, fill(r, make([]byte, n)), data)
		for _, b := range [][]byte{ct, nonce, data} {
			for i := 0; i < 8*len(b); i++ {
				b[i/8] ^= 1 << (i % 8)
				out := bytes.Repeat([]byte{0xa5}, n)
				if got, err := g.Open(out[:0], nonce, ct, data); err == nil || got != nil {
					t.Fatalf("%d bytes: opened with bit %d changed", n, i)
				}
				if !bytes.Equal(out, make([]byte, n)) {
					t.Fatalf("%d bytes: left %x after a refusal", n, out)
				}
				b[i/8] ^= 1 << (i % 8)
			}
		}
		for cut := 1; cut <= tagSize && cut <= len(ct); cut++ {
			if _, err := g.Open(nil, nonce, ct[:len(ct)-cut], data); err == nil {
				t.Fatalf("%d bytes: opened %d short", n, cut)
			}
		}
	}
}

func TestOverlapIsRefused(t *testing.T) { widths(t, testOverlapIsRefused) }

func testOverlapIsRefused(t *testing.T) {
	g, _ := NewGCM(make([]byte, 32))
	b := make([]byte, 400)
	defer func() {
		if recover() == nil {
			t.Fatal("sealed over what was still to be read")
		}
	}()
	g.Seal(b[8:8], make([]byte, 12), b[:300], nil)
}

func TestCTR(t *testing.T) {
	func(w int) {
		defer func() { width = w }()
		width = 0
		t.Run("std", testCTR)
	}(width)
	widths(t, testCTR)
}

func testCTR(t *testing.T) {
	r := rand.New(rand.NewPCG(4, 4))
	key := fill(r, make([]byte, 32))
	c := NewCTR(key)
	block, _ := aes.NewCipher(key)
	for n := 0; n <= 4700; n++ { // to past two runs of numbers
		var iv [16]byte
		nonce := (*[12]byte)(fill(r, iv[:12]))
		off := r.IntN(64)
		src := fill(r, make([]byte, off+n))[off:]
		want := make([]byte, n)
		cipher.NewCTR(block, iv[:]).XORKeyStream(want, src)
		got := bytes.Repeat([]byte{0xa5}, n+64)
		c.XOR(got, src, nonce)
		if !bytes.Equal(got[:n], want) || !bytes.Equal(got[n:], bytes.Repeat([]byte{0xa5}, 64)) {
			t.Fatalf("%d bytes: %x, want %x", n, got, want)
		}
		c.XOR(src, src, nonce)
		if !bytes.Equal(src, want) {
			t.Fatalf("%d bytes in place: not the same", n)
		}
		first := make([]byte, aes.BlockSize)
		cipher.NewCTR(block, iv[:]).XORKeyStream(first, first)
		if got := c.First(nonce); !bytes.Equal(got[:], first) {
			t.Fatalf("the first block of %x is %x, want %x", *nonce, got, first)
		}
	}
}

func Benchmark(b *testing.B) {
	key := make([]byte, 32)
	g, _ := NewGCM(key)
	c := NewCTR(key)
	block, _ := aes.NewCipher(key)
	nonce, data := make([]byte, 12), make([]byte, 12)
	for _, a := range []struct {
		name string
		a    cipher.AEAD
	}{{"std", std(key)}, {"this", g}} {
		for _, n := range []int{64, 256, 1300, 1408} {
			p := make([]byte, n)
			ct := a.a.Seal(nil, nonce, p, data)
			out := make([]byte, 0, n+tagSize)
			b.Run(fmt.Sprintf("seal/%d/%s", n, a.name), func(b *testing.B) {
				for i := 0; i < b.N; i++ {
					a.a.Seal(out, nonce, p, data)
				}
			})
			b.Run(fmt.Sprintf("open/%d/%s", n, a.name), func(b *testing.B) {
				for i := 0; i < b.N; i++ {
					if _, err := a.a.Open(out, nonce, ct, data); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
	for _, n := range []int{100, 1300} {
		p := make([]byte, n)
		var iv [16]byte
		nonce := (*[12]byte)(iv[:])
		b.Run(fmt.Sprintf("ctr/%d/std", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				cipher.NewCTR(block, iv[:]).XORKeyStream(p, p)
			}
		})
		b.Run(fmt.Sprintf("ctr/%d/this", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				c.XOR(p, p, nonce)
			}
		})
	}
	b.Run("newkey/std", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			std(key)
		}
	})
	b.Run("newkey/this", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			NewGCM(key)
		}
	})
}
