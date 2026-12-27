// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"crypto/ed25519"
	"crypto/rand"
)

// Network is a network's name for all that is signed in it: the public half of the
// key it began with.
type Network struct{ Owner ed25519.PublicKey }

// Owner is the key a network begins with. It came before every machine, so its word
// holds over all of theirs; it signs the first of them, and is then put away, on
// none, for the day when no machine that may sign is left, or the wrong one is.
type Owner struct{ key ed25519.PrivateKey }

// NewOwner makes a network.
func NewOwner() Owner {
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed) // does not fail: the program ends instead
	return Owner{ed25519.NewKeyFromSeed(seed)}
}

func (o Owner) Net() Network { return Network{o.key.Public().(ed25519.PublicKey)} }

// Sign makes c a certificate of the owner's.
func (o Owner) Sign(c Cert) ([]byte, error) {
	c.By = ID{}
	return c.sign(o.Net(), o.key)
}
