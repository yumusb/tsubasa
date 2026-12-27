// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package mesh is what a network of one owner's machines knows of itself. Each
// node says what is its own -- where it can be reached, how far its neighbours
// are -- signed, and the others pass it on as it stands, so that all of them hold
// one map and none is the centre of it. Who belongs is for the machines that came
// before to say, in a certificate for each node (order.go).
//
// The package is the state alone: what was heard, and what is to be sent when.
// It opens no socket and reads no clock.
package mesh

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// ID is a node's number: the beginning of its signing key's SHA-256.
type ID [8]byte

func (id ID) String() string { return hex.EncodeToString(id[:]) }

// Key is a node's own secret: 32 bytes, and the two key pairs made of them, one
// to sign what the node says and one to agree on a key with each other node.
type Key struct {
	seed [32]byte
	sign ed25519.PrivateKey
	dh   *ecdh.PrivateKey
}

// NewKey makes a node's secret.
func NewKey() Key {
	var seed [32]byte
	_, _ = rand.Read(seed[:]) // does not fail: the program ends instead
	k, err := KeyOf(seed[:])
	if err != nil {
		panic(err)
	}
	return k
}

// KeyOf is the key of a seed kept from before (Seed).
func KeyOf(seed []byte) (Key, error) {
	var k Key
	if copy(k.seed[:], seed) != len(k.seed) || len(seed) != len(k.seed) {
		return Key{}, errors.New("mesh: a node's key is 32 bytes")
	}
	s, err := hkdf.Key(sha256.New, seed, nil, "tsubasa node sign 1", ed25519.SeedSize)
	if err != nil {
		return Key{}, err
	}
	d, err := hkdf.Key(sha256.New, seed, nil, "tsubasa node agree 1", 32)
	if err != nil {
		return Key{}, err
	}
	k.sign = ed25519.NewKeyFromSeed(s)
	k.dh, err = ecdh.X25519().NewPrivateKey(d)
	return k, err
}

// Seed is what KeyOf makes the key of again.
func (k Key) Seed() []byte { return append([]byte(nil), k.seed[:]...) }

// Public is the half of a Key the other nodes have.
type Public struct {
	Sign  [ed25519.PublicKeySize]byte
	Agree [32]byte
}

func (k Key) Public() (p Public) {
	copy(p.Sign[:], k.sign.Public().(ed25519.PublicKey))
	copy(p.Agree[:], k.dh.PublicKey().Bytes())
	return p
}

// ID is the node's number.
func (p Public) ID() (id ID) {
	sum := sha256.Sum256(p.Sign[:])
	copy(id[:], sum[:])
	return id
}

// Shared is the key a session between this node and peer is made under, the same
// at both ends and known to no third: what a password is to other sessions.
func (k Key) Shared(net Network, peer Public) ([]byte, error) {
	return k.shared(net, peer.ID(), peer.Agree)
}

func (k Key) shared(net Network, peer ID, agree [32]byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(agree[:])
	if err != nil {
		return nil, err
	}
	secret, err := k.dh.ECDH(pub)
	if err != nil {
		return nil, err
	}
	a, b := k.Public().ID(), peer
	if string(b[:]) < string(a[:]) {
		a, b = b, a
	}
	return hkdf.Key(sha256.New, secret, net.Owner, "tsubasa node pair 1|"+string(a[:])+string(b[:]), 32)
}
