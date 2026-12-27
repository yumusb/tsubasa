// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"time"
)

// A server up to 312.25 that stands for a site tells a client's fake-TCP flow from a stranger's by its SYN. A client's
// initial sequence number is a token for it that looks as random as any stack's: a 16-bit nonce, which keeps two clients of
// one password apart, over the first 16 bits of HMAC-SHA256(synKey(password), minute || nonce). Later ones know a client by
// what it says (faketcp.Listener), and the number says nothing to them.
const synMinute = 60 // seconds a token is made for

// synKey is the key a password's tokens are made with.
func synKey(psk []byte) []byte {
	k, err := hkdf.Expand(sha256.New, psk, "tsubasa fake-TCP SYN", 32)
	if err != nil {
		panic(err) // a fixed length within what HKDF gives
	}
	return k
}

// synToken is the token for nonce in minute m under key.
func synToken(key []byte, m int64, nonce uint16) uint32 {
	h := hmac.New(sha256.New, key)
	var b [10]byte
	binary.BigEndian.PutUint64(b[:8], uint64(m))
	binary.BigEndian.PutUint16(b[8:], nonce)
	h.Write(b[:])
	return uint32(nonce)<<16 | uint32(binary.BigEndian.Uint16(h.Sum(nil)))
}

// synISN is the initial sequence number of a client's fake-TCP flow: a token,
// whatever the flow is dressed as.
func (c Config) synISN(now time.Time) uint32 {
	return synToken(synKey(c.PSK), now.Unix()/synMinute, uint16(randU32()))
}
