// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Where a server stands for a site, which fake-TCP flows are strangers' must be known at the SYN:
// its answer is the first thing a prober sees. So a client's initial sequence
// number is a token that looks as random as any stack's: a 16-bit nonce, which
// keeps two clients of one password apart, over the first 16 bits of
// HMAC-SHA256(synKey(password), minute || nonce). A server takes as its own a
// SYN whose token is right under one of its passwords for a minute within
// synSkew of its clock, and takes a token once: the same one from another
// address in its time is a replay. Any other SYN is a stranger's; a prober's
// gets through one time in 65 536, to a handshake that does not authenticate.
const (
	synMinute = 60 // seconds a token is made for
	synSkew   = 2  // minutes either way a server takes: the handshake's 120 s
)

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
// whatever the flow is dressed as, since a server tells its clients' flows by
// it where strangers' are not its own.
func (c Config) synISN(now time.Time) uint32 {
	return synToken(synKey(c.PSK), now.Unix()/synMinute, uint16(randU32()))
}

// synGate is a server's judgement of SYNs: which carry a token under one of
// its passwords.
type synGate struct {
	keys atomic.Pointer[[][]byte] // nil where a password was given up (setKeys)

	mu   sync.Mutex
	used map[uint32]synUse // tokens taken, until they could no longer be
}

type synUse struct {
	from  netip.AddrPort
	until int64 // Unix seconds
}

func newSynGate(psks [][]byte) *synGate {
	g := &synGate{used: make(map[uint32]synUse)}
	g.setKeys(psks)
	return g
}

// setKeys replaces the passwords tokens are judged under.
func (g *synGate) setKeys(psks [][]byte) {
	var ks [][]byte
	for _, p := range psks {
		if p != nil {
			ks = append(ks, synKey(p))
		}
	}
	g.keys.Store(&ks)
}

// admit says whether a SYN with initial sequence number isn, from from, is a
// client's.
func (g *synGate) admit(isn uint32, from netip.AddrPort, now time.Time) bool {
	m, nonce := now.Unix()/synMinute, uint16(isn>>16)
	ok := false
	for _, k := range *g.keys.Load() {
		for d := int64(-synSkew); d <= synSkew && !ok; d++ {
			ok = synToken(k, m+d, nonce) == isn
		}
	}
	if !ok {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	t := now.Unix()
	if u, seen := g.used[isn]; seen && u.until >= t && u.from != from {
		return false // a replay from somewhere else
	}
	for k, u := range g.used {
		if u.until < t {
			delete(g.used, k)
		}
	}
	g.used[isn] = synUse{from: from, until: t + (2*synSkew+1)*synMinute}
	return true
}
