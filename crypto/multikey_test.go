// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"bytes"
	"net/netip"
	"testing"
)

// A responder holding several keys accepts a handshake under any of them, says
// which, and gives nothing to a key it does not hold.
func TestResponderTellsWhichKeyAHandshakeUsed(t *testing.T) {
	keys := [][]byte{DerivePSK("first client"), DerivePSK("second client"), DerivePSK("third client")}
	r := NewMultiResponder(keys)
	for want, psk := range keys {
		init, err := NewInitiator(psk)
		if err != nil {
			t.Fatal(err)
		}
		hello, _ := init.Hello()
		resp, srv, got, err := r.AcceptKey(hello, -1, netip.Addr{})
		if err != nil || got != want {
			t.Fatalf("key %d: accepted as key %d, err %v", want, got, err)
		}
		cli, err := init.Finish(resp[0])
		if err != nil {
			t.Fatalf("key %d: the client could not finish: %v", want, err)
		}
		if pt, err := srv.Open(cli.Seal([]byte("hello"))); err != nil || !bytes.Equal(pt, []byte("hello")) {
			t.Fatalf("key %d: the session does not carry data: %v", want, err)
		}
	}
	stranger, _ := NewInitiator(DerivePSK("not one of them"))
	hello, _ := stranger.Hello()
	if _, _, _, err := r.AcceptKey(hello, -1, netip.Addr{}); err != ErrAuth {
		t.Fatalf("a key the responder does not hold: %v, want ErrAuth", err)
	}
}

// Told which key a datagram belongs to, the responder tries that one alone: a
// handshake under another of its keys is refused.
func TestResponderTriesOnlyTheKeyItIsGiven(t *testing.T) {
	keys := [][]byte{DerivePSK("first client"), DerivePSK("second client")}
	r := NewMultiResponder(keys)
	init, _ := NewInitiator(keys[1])
	hello, _ := init.Hello()
	if _, _, _, err := r.AcceptKey(hello, 0, netip.Addr{}); err != ErrAuth {
		t.Fatalf("tried as key 0: %v, want ErrAuth", err)
	}
	if _, _, key, err := r.AcceptKey(hello, 1, netip.Addr{}); err != nil || key != 1 {
		t.Fatalf("tried as key 1: key %d, err %v", key, err)
	}
	// And a replay is refused whichever key it is tried under.
	if _, _, _, err := r.AcceptKey(hello, -1, netip.Addr{}); err != ErrReplay {
		t.Fatalf("replay: %v, want ErrReplay", err)
	}
}

func BenchmarkRefuseUnderEachOf64Keys(b *testing.B) {
	keys := make([][]byte, 64)
	for i := range keys {
		keys[i] = DerivePSK(string(rune('a' + i)))
	}
	r := NewMultiResponder(keys)
	stranger, _ := NewInitiator(DerivePSK("not one of them"))
	hello, _ := stranger.Hello()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := r.AcceptKey(hello, -1, netip.Addr{}); err != ErrAuth {
			b.Fatal(err)
		}
	}
}
