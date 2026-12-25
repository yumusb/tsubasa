// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"reflect"
	"testing"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/tun"
)

// runTunServer with multi=true must construct only NewMultiTunServer instead of
// constructing NewTunServer first and overwriting srv, which leaves a dead
// Server registered in cfg.Users.
func TestRunTunServerRegistersOneUserServer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		multi bool
	}{
		{name: "single", multi: false},
		{name: "multi", multi: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			users := relay.NewUsers()
			cfg := relay.Config{
				PSK:     make([]byte, crypto.PSKSize),
				MaxWire: 1, // causes srv.Run to return on Validate before starting device I/O
				Users:   users,
			}
			err := runTunServer(context.Background(), &tun.Device{}, cfg, tunServerOptions{
				listen:    "127.0.0.1:0",
				transport: "udp",
				multi:     tc.multi,
			})
			if err == nil {
				t.Fatal("runTunServer unexpectedly succeeded with invalid MaxWire")
			}
			servers := reflect.ValueOf(users).Elem().FieldByName("servers")
			if !servers.IsValid() {
				t.Fatal("relay.Users has no servers field")
			}
			if got := servers.Len(); got != 1 {
				t.Fatalf("cfg.Users registered %d servers (multi=%v), want 1", got, tc.multi)
			}
		})
	}
}
