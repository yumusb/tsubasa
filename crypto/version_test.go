// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

var versionPSK = bytes.Repeat([]byte{0x5a}, PSKSize)

// forgeInit seals a Handshake-Init whose sealed part is pt, as a peer of some
// other version would.
func forgeInit(t *testing.T, psk, pt []byte) []byte {
	t.Helper()
	i, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	ephC := i.priv.PublicKey().Bytes()
	aead, err := newGCM(handshakeKey(psk, ephC))
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, nonceSize)
	_, _ = rand.Read(nonce)
	out := append(make([]byte, 4, 4+pubSize+nonceSize+len(pt)+tagSize), ephC...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, pt, ephC)
}

func now8() []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(time.Now().Unix()))
	return b
}

// The two ends settle on the highest version both speak, and a capability is in
// use when both announced it.
func TestHandshakeSettlesOnTheHighestCommonVersion(t *testing.T) {
	i, _ := NewInitiator(versionPSK)
	i.Offer(1, 3)
	i.caps = 0b0111
	r := NewResponder(versionPSK)
	r.Speak(2, 5)
	r.caps = 0b1101
	hello, err := i.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if len(hello) < HSPadTo || len(hello) > HSMax {
		t.Fatalf("handshake-init is %d bytes, want %d to %d", len(hello), HSPadTo, HSMax)
	}
	resp, srv, err := r.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp) < HSPadTo || len(resp) > HSMax {
		t.Fatalf("handshake-resp is %d bytes, want %d to %d", len(resp), HSPadTo, HSMax)
	}
	cli, err := i.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	for who, s := range map[string]*Session{"initiator": cli, "responder": srv} {
		if s.Version() != 3 {
			t.Errorf("%s: version %d, want 3", who, s.Version())
		}
		if !s.Has(0b0101) || s.Has(0b0010) || s.Has(0b1000) {
			t.Errorf("%s: capabilities in use %04b, want 0101", who, s.caps)
		}
	}
	if pt, err := srv.Open(cli.Seal([]byte("over the settled version"))); err != nil || string(pt) != "over the settled version" {
		t.Fatalf("data over the session: %q, %v", pt, err)
	}
}

// A session counts what arrived of its peer's packets and how many the peer
// had sent by the highest of them: a packet lost on the way is the difference,
// one that comes twice is counted once.
func TestASessionCountsWhatArrivedOfItsPeersPackets(t *testing.T) {
	i, _ := NewInitiator(versionPSK)
	r := NewResponder(versionPSK)
	hello, _ := i.Hello()
	resp, srv, err := r.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := i.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	if got, of := srv.Arrived(); got != 0 || of != 0 {
		t.Fatalf("before any packet: %d of %d", got, of)
	}
	var again []byte
	for n := 0; n < 10; n++ {
		p := cli.Seal([]byte{byte(n)})
		if n == 3 || n == 7 {
			continue // lost on the way
		}
		if _, err := srv.Open(p); err != nil {
			t.Fatal(err)
		}
		again = p
	}
	if _, err := srv.Open(again); err == nil {
		t.Fatal("a packet was admitted twice")
	}
	if got, of := srv.Arrived(); got != 8 || of != 10 {
		t.Fatalf("10 sent, 2 lost, 1 come twice: counted %d of %d", got, of)
	}
	if got, of := cli.Arrived(); got != 0 || of != 0 {
		t.Fatalf("the end that was sent nothing counted %d of %d", got, of)
	}
}

// With no version in common there is no session, and both ends learn what the
// other speaks: the responder from the init, the initiator from an answer only
// the holder of the key can read.
func TestHandshakeWithNoCommonVersionSaysSo(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		iMin, iMax, rMin, rMax uint8
	}{
		{"initiator too old", 1, 1, 2, 3},
		{"initiator too new", 4, 6, 1, 3},
	} {
		i, _ := NewInitiator(versionPSK)
		i.Offer(tc.iMin, tc.iMax)
		r := NewResponder(versionPSK)
		r.Speak(tc.rMin, tc.rMax)
		hello, _ := i.Hello()
		resp, sess, err := r.Accept(hello)
		var ve *VersionError
		if sess != nil || resp == nil || !errors.As(err, &ve) {
			t.Fatalf("%s: responder gave session %v, response %v, error %v", tc.name, sess != nil, resp != nil, err)
		}
		if *ve != (VersionError{PeerMin: tc.iMin, PeerMax: tc.iMax, Min: tc.rMin, Max: tc.rMax}) {
			t.Errorf("%s: responder's error %+v", tc.name, *ve)
		}
		if len(resp) < HSPadTo || len(resp) > HSMax {
			t.Errorf("%s: the refusal is %d bytes, a handshake-resp is %d to %d", tc.name, len(resp), HSPadTo, HSMax)
		}
		_, err = i.Finish(resp)
		if !errors.As(err, &ve) || *ve != (VersionError{PeerMin: tc.rMin, PeerMax: tc.rMax, Min: tc.iMin, Max: tc.iMax}) {
			t.Errorf("%s: initiator's error %v", tc.name, err)
		}
		// Under another key the refusal is noise, like any response.
		other, _ := NewInitiator(bytes.Repeat([]byte{0x11}, PSKSize))
		if _, err := other.Finish(resp); err != ErrAuth {
			t.Errorf("%s: the refusal read under another key: %v", tc.name, err)
		}
	}
}

// A field of a type this build does not know is skipped, wherever it stands, and
// a handshake may be longer than 128 bytes: both are how a later build adds to
// the handshake without losing this one.
func TestHandshakeSkipsWhatItDoesNotKnow(t *testing.T) {
	versions := []byte{fieldVersions, 2, Version, Version}
	unknown := []byte{0x7e, 5, 'l', 'a', 't', 'e', 'r'}
	for name, fields := range map[string][]byte{
		"unknown field first":  append(append([]byte{}, unknown...), versions...),
		"unknown field last":   append(append([]byte{}, versions...), unknown...),
		"a 600-byte handshake": append(append([]byte{}, versions...), make([]byte, 500)...),
	} {
		hello := forgeInit(t, versionPSK, append(now8(), fields...))
		_, sess, err := NewResponder(versionPSK).Accept(hello)
		if err != nil || sess == nil || sess.Version() != Version {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The sealed part of a handshake runs to the end of the datagram. Nothing after
// it is in the clear, so there is no tail an observer could match on or change.
func TestHandshakeIsSealedToItsEnd(t *testing.T) {
	i, _ := NewInitiator(versionPSK)
	hello, _ := i.Hello()
	if bytes.HasSuffix(hello, make([]byte, 8)) {
		t.Fatalf("handshake-init ends in zeros: % x", hello[len(hello)-16:])
	}
	changed := append([]byte{}, hello...)
	changed[len(changed)-1] ^= 1
	if _, _, err := NewResponder(versionPSK).Accept(changed); err != ErrAuth {
		t.Fatalf("handshake-init with its last byte changed: %v, want ErrAuth", err)
	}
	resp, _, err := NewResponder(versionPSK).Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasSuffix(resp, make([]byte, 8)) {
		t.Fatalf("handshake-resp ends in zeros: % x", resp[len(resp)-16:])
	}
	resp[len(resp)-1] ^= 1
	if _, err := i.Finish(resp); err != ErrAuth {
		t.Fatalf("handshake-resp with its last byte changed: %v, want ErrAuth", err)
	}
}

// A handshake that authenticates and does not parse is refused as malformed.
func TestMalformedHandshakeFields(t *testing.T) {
	for name, fields := range map[string][]byte{
		"no versions":             {fieldCaps, 8, 0, 0, 0, 0, 0, 0, 0, 0},
		"one version in an init":  {fieldVersions, 1, 1},
		"lowest above highest":    {fieldVersions, 2, 3, 1},
		"field runs past the end": {fieldVersions, 2, 1, 1, 0x7e, 200, 1, 2, 3},
		"nothing after the stamp": {},
	} {
		hello := forgeInit(t, versionPSK, append(now8(), fields...))
		if resp, sess, err := NewResponder(versionPSK).Accept(hello); err != ErrMalformed || resp != nil || sess != nil {
			t.Errorf("%s: error %v, response %v, session %v", name, err, resp != nil, sess != nil)
		}
	}

	// A responder that picks a version the initiator did not offer.
	i, _ := NewInitiator(versionPSK)
	i.Offer(2, 3)
	r := NewResponder(versionPSK)
	ephS := make([]byte, pubSize)
	_, _ = rand.Read(ephS)
	resp, err := r.respond(versionPSK, i.priv.PublicKey().Bytes(), ephS, time.Now().Unix(), 77, []byte{1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.Finish(resp); err != ErrMalformed {
		t.Fatalf("a response choosing a version that was not offered: %v, want ErrMalformed", err)
	}
}

// The version settled on is part of what the traffic keys are derived from: the
// same exchange read as another version gives other keys.
func TestSessionKeysDependOnTheVersion(t *testing.T) {
	dh, ephC, ephS := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	a, err := newSession(versionPSK, dh, ephC, ephS, 9, true, 1, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newSession(versionPSK, dh, ephC, ephS, 9, false, 1, 0, 0)
	c, _ := newSession(versionPSK, dh, ephC, ephS, 9, false, 2, 0, 0)
	wire := a.Seal([]byte("x"))
	if _, err := b.Open(wire); err != nil {
		t.Fatalf("same version: %v", err)
	}
	if _, err := c.Open(wire); err != ErrAuth {
		t.Fatalf("another version opened it: %v", err)
	}
}
