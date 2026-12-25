// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package vaes is AES-256 in counter mode and in GCM with the processor's wide
// AES instructions, four blocks to each or two, where the standard library's
// take one. They do a message no longer than a packet; a longer one, and
// every one on a processor without them, is the standard library's.
package vaes

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"unsafe"
)

const (
	KeySize   = 32
	nonceSize = 12
	tagSize   = 16
	most      = 126 * aes.BlockSize // in one message: their numbers go in a byte
)

// table is a key's round keys, each twice over, then the powers of its hash
// key H, from the 130th to the first and zeros, and the same with the halves
// of each added.
type table [15*32 + 2*(16*130+64)]byte

func newTable(key []byte) *table {
	b := make([]byte, len(table{})+63) // 64-byte aligned: a load of it crosses fewer lines
	t := (*table)(b[-uintptr(unsafe.Pointer(&b[0]))&63:])
	expand(t, (*[KeySize]byte)(key))
	return t
}

// NewGCM is AES-256-GCM with nonces of 12 bytes and tags of 16.
func NewGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(key) != KeySize {
		return nil, aes.KeySizeError(len(key))
	}
	std, err := cipher.NewGCM(block)
	if err != nil || width == 0 {
		return std, err
	}
	return &gcm{std, newTable(key)}, nil
}

type gcm struct {
	cipher.AEAD
	t *table
}

var errOpen = errors.New("vaes: message authentication failed")

func (g *gcm) Seal(dst, nonce, plaintext, data []byte) []byte {
	if len(plaintext) > most || len(data) > aes.BlockSize || len(nonce) != nonceSize {
		return g.AEAD.Seal(dst, nonce, plaintext, data)
	}
	all, out := extend(dst, len(plaintext)+tagSize)
	overlap(out, plaintext)
	g.run(true, out, plaintext, nonce, data, (*[tagSize]byte)(out[len(plaintext):]))
	return all
}

func (g *gcm) Open(dst, nonce, ciphertext, data []byte) ([]byte, error) {
	n := len(ciphertext) - tagSize
	if n < 0 || n > most || len(data) > aes.BlockSize || len(nonce) != nonceSize {
		return g.AEAD.Open(dst, nonce, ciphertext, data)
	}
	all, out := extend(dst, n)
	overlap(out, ciphertext)
	got := [tagSize]byte(ciphertext[n:])
	var want [tagSize]byte
	g.run(false, out, ciphertext[:n], nonce, data, &want)
	if subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
		clear(out)
		return nil, errOpen
	}
	return all, nil
}

// run seals or opens src into as much of dst.
func (g *gcm) run(seal bool, dst, src, nonce, data []byte, tag *[tagSize]byte) {
	var aad [aes.BlockSize]byte
	copy(aad[:], data)
	to, from, n := unsafe.SliceData(dst), unsafe.SliceData(src), len(src)
	iv := (*[nonceSize]byte)(nonce)
	if width == 512 {
		if seal {
			seal512(g.t, to, from, n, iv, &aad, len(data), tag)
		} else {
			open512(g.t, to, from, n, iv, &aad, len(data), tag)
		}
		return
	}
	var last [32]byte
	whole := n &^ 31
	copy(last[:], src[whole:])
	if seal {
		seal256(g.t, to, from, whole, iv, &aad, len(data), tag, &last, n-whole)
	} else {
		open256(g.t, to, from, whole, iv, &aad, len(data), tag, &last, n-whole)
	}
	copy(dst[whole:n], last[:])
}

// extend is dst with n bytes more, in place where it has room, and those.
func extend(dst []byte, n int) (all, more []byte) {
	if all = dst; cap(dst)-len(dst) >= n {
		all = dst[:len(dst)+n]
	} else {
		all = append(make([]byte, 0, len(dst)+n), dst...)[:len(dst)+n]
	}
	return all, all[len(dst):]
}

// overlap refuses to write over what is still to be read: out may begin where
// in does, or share nothing with it.
func overlap(out, in []byte) {
	if len(out) == 0 || len(in) == 0 {
		return
	}
	o, i := uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&in[0]))
	if o != i && o < i+uintptr(len(in)) && i < o+uintptr(len(out)) {
		panic("vaes: output overlaps input")
	}
}

// CTR is AES-256 in counter mode, for many goroutines at once.
type CTR struct {
	block cipher.Block
	t     *table
}

// NewCTR panics where key is not KeySize bytes.
func NewCTR(key []byte) *CTR {
	if len(key) != KeySize {
		panic("vaes: a key is 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		panic("vaes: " + err.Error()) // the size is right
	}
	if width == 0 {
		return &CTR{block: block}
	}
	return &CTR{block, newTable(key)}
}

// First is the first block of the keystream of a nonce.
func (c *CTR) First(nonce *[nonceSize]byte) (b [aes.BlockSize]byte) {
	switch width {
	case 512:
		xor512(c.t, &b[0], &b[0], len(b), nonce)
	case 256:
		var last [32]byte
		xor256(c.t, &b[0], &b[0], 0, nonce, &last)
		copy(b[:], last[:])
	default:
		iv := make([]byte, len(b))
		copy(iv, nonce[:])
		c.block.Encrypt(iv, iv)
		copy(b[:], iv)
	}
	return b
}

// XOR adds the keystream of a nonce, from its first block, to src, into dst,
// which is at least as long and may be src.
func (c *CTR) XOR(dst, src []byte, nonce *[nonceSize]byte) {
	n := len(src)
	if n == 0 {
		return
	}
	dst = dst[:n]
	if c.t == nil || n > most {
		var iv [aes.BlockSize]byte
		copy(iv[:], nonce[:])
		cipher.NewCTR(c.block, iv[:]).XORKeyStream(dst, src)
		return
	}
	overlap(dst, src)
	if width == 512 {
		xor512(c.t, &dst[0], &src[0], n, nonce)
		return
	}
	whole := n &^ 31
	if whole == n {
		xor256(c.t, &dst[0], &src[0], n, nonce, nil)
		return
	}
	var last [32]byte
	copy(last[:], src[whole:])
	xor256(c.t, &dst[0], &src[0], whole, nonce, &last)
	copy(dst[whole:], last[:])
}
