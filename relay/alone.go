// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"crypto/rand"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// RunAlone runs the node on a machine that is no server, until ctx ends. It makes the
// sessions; one that another makes with it comes by way of a third, or once they have
// met (door.go).
func (x *Mesh) RunAlone(ctx context.Context) error {
	cfg := x.cfg
	cfg.Mesh = x
	door := &lateDoor{opened: make(chan struct{})}
	defer door.Close()
	return newMultiTunServerHub(door, newTunHub(nil), cfg).Run(ctx) // of no clients, whose packets it would be for
}

// NoClients is a shared key that nobody has, for the server of such a node.
func NoClients() []byte {
	k := make([]byte, crypto.PSKSize)
	_, _ = rand.Read(k)
	return k
}
