// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Where a node is, for one that has lost it.
//
// While two nodes have a session, or both one with a third, each hears where the other is. When
// both have moved meanwhile, and there is no machine that has stayed where it was, there is nobody
// to ask: then each leaves word for the other in a place that is open to all (relay, find.go). What
// it lies under there and what it is sealed with are made of the key that the two have (Map.Shared):
// no other node reads it or puts another in its place, and none that was put out. Both are others
// every day, so that who keeps such things sees somebody come and go for a day, and neither who it
// is nor that it is the same as yesterday.
type Whereabouts struct {
	At   []Place
	When time.Time
}

// spot is what a node's word lies under on a day, and what it is sealed with: shared is the key it
// has with the one that it is for.
func spot(shared []byte, of ID, day int64) (ed25519.PrivateKey, cipher.AEAD) {
	b, err := hkdf.Key(sha256.New, shared, of[:], fmt.Sprintf("tsubasa node whereabouts 1|%d", day), 64)
	if err != nil {
		panic(err) // of a length that is too long alone
	}
	block, _ := aes.NewCipher(b[32:])
	seal, _ := cipher.NewGCM(block)
	return ed25519.NewKeyFromSeed(b[:32]), seal
}

func dayOf(t time.Time) int64 { return t.Unix() / (24 * 60 * 60) }

// Leave is what the word of where this node is lies under for another, and the word. One that is on
// its way in is looked for as its invitation.
func (m *Map) Leave(to ID, at []Place, now time.Time) (key ed25519.PrivateKey, word []byte) {
	shared := m.Shared(to)
	if shared == nil {
		return nil, nil
	}
	key, seal := spot(shared, m.As(), dayOf(now))
	b := binary.BigEndian.AppendUint64(nil, uint64(now.UnixMilli()))
	nonce := make([]byte, seal.NonceSize())
	_, _ = rand.Read(nonce)
	return key, seal.Seal(nonce, nonce, appendPlaces(b, at), nil)
}

// Spots is what a node's word for this one may lie under now: today's, and yesterday's where the
// day has only begun; nil if there is no such node.
func (m *Map) Spots(of ID, now time.Time) (keys []ed25519.PublicKey) {
	shared := m.Shared(of)
	if shared == nil {
		return nil
	}
	for _, day := range daysOf(now) {
		key, _ := spot(shared, of, day)
		keys = append(keys, key.Public().(ed25519.PublicKey))
	}
	return keys
}

// daysOf is the days that a word may be of: it lies there for two hours.
func daysOf(now time.Time) []int64 {
	if today := dayOf(now); dayOf(now.Add(-2*time.Hour)) != today {
		return []int64{today, today - 1}
	}
	return []int64{dayOf(now)}
}

var errNoWord = errors.New("mesh: that is no word of the node's")

// Found reads what lay under one of a node's Spots.
func (m *Map) Found(of ID, word []byte, now time.Time) (w Whereabouts, err error) {
	shared := m.Shared(of)
	for _, day := range daysOf(now) {
		if shared == nil {
			break
		}
		_, seal := spot(shared, of, day)
		if len(word) < seal.NonceSize() {
			break
		}
		b, err := seal.Open(nil, word[:seal.NonceSize()], word[seal.NonceSize():], nil)
		if err != nil {
			continue
		}
		r := reader{b: b}
		w.When = time.UnixMilli(int64(uint64(r.u32())<<32 | uint64(r.u32())))
		if w.At = r.places(); !r.bad {
			return w, nil
		}
	}
	return Whereabouts{}, errNoWord
}

// appendPlaces writes places as a record has them, and reader.places reads them.
func appendPlaces(b []byte, at []Place) []byte {
	at = at[:min(len(at), maxPlaces)]
	b = append(b, byte(len(at)))
	for _, p := range at {
		b = append(binary.BigEndian.AppendUint16(appendAddr(b, p.Addr.Addr()), p.Addr.Port()), bit(p.Seen)|bit(p.Near)<<1)
	}
	return b
}

func (r *reader) places() (at []Place) {
	for range r.count(maxPlaces) {
		a := r.addr()
		p := netip.AddrPortFrom(a, r.u16())
		how := r.u8()
		at = append(at, Place{Addr: p, Seen: how&1 != 0, Near: how&2 != 0})
	}
	return at
}
