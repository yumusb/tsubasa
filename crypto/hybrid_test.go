// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func hybridPSK() []byte { return DerivePSK("hybrid handshake test password") }

// hybridPair runs one handshake and returns both ends' sessions.
func hybridPair(t *testing.T, psk []byte) (cli, srv *Session) {
	t.Helper()
	i, err := NewHybridInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	init, err := i.Init(176)
	if err != nil {
		t.Fatal(err)
	}
	reply, srv, key, err := NewResponder(psk).AcceptHybrid(init, -1, 200)
	if err != nil || key != 0 {
		t.Fatalf("AcceptHybrid: key %d, %v", key, err)
	}
	cli, err = i.Finish(reply)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return cli, srv
}

// One round trip gives both ends a session that carries data both ways, is
// already under the second (post-quantum) keys, and has the capability.
func TestHybridHandshakeGivesAnUpgradedSession(t *testing.T) {
	cli, srv := hybridPair(t, hybridPSK())
	if cli.ID() == 0 || cli.ID() != srv.ID() || cli.Version() != Version || srv.Version() != Version {
		t.Fatalf("ids %d and %d, versions %d and %d", cli.ID(), srv.ID(), cli.Version(), srv.Version())
	}
	for name, s := range map[string]*Session{"initiator": cli, "responder": srv} {
		if !s.Upgraded() || !s.Has(CapPQ) {
			t.Fatalf("%s: upgraded %v, has the capability %v", name, s.Upgraded(), s.Has(CapPQ))
		}
		if s.Upgrade([]byte("again"), nil) == nil {
			t.Fatalf("%s: a session that is upgraded took a second upgrade", name)
		}
	}
	for _, dir := range []struct {
		name     string
		from, to *Session
	}{{"initiator to responder", cli, srv}, {"responder to initiator", srv, cli}} {
		wire := dir.from.Seal([]byte("application data"))
		// The key phase bit is set from the first packet: nothing is sent under the
		// first keys.
		if pk := ParseCounter(binary.BigEndian.Uint64(wire[4:12])); !pk.Upgraded || pk.Number != 0 {
			t.Fatalf("%s: first packet has phase bit %v and number %d", dir.name, pk.Upgraded, pk.Number)
		}
		pt, pk, err := dir.to.OpenPacket(wire)
		if err != nil || string(pt) != "application data" || !pk.Upgraded {
			t.Fatalf("%s: opened %q (upgraded %v), %v", dir.name, pt, pk.Upgraded, err)
		}
	}
	// Neither end keeps the first keys: nothing is sent under them, and a packet
	// that claims to be (phase bit clear) does not open.
	for name, s := range map[string]*Session{"initiator": cli, "responder": srv} {
		if s.phase[0].Load() != nil || s.phase[1].Load() == nil {
			t.Fatalf("%s: first keys kept %v, second keys present %v", name, s.phase[0].Load() != nil, s.phase[1].Load() != nil)
		}
		pkt := make([]byte, 12+40)
		binary.BigEndian.PutUint32(pkt[0:4], s.ID())
		if _, err := s.Open(pkt); !errors.Is(err, ErrAuth) {
			t.Fatalf("%s: a packet under the first keys: %v", name, err)
		}
	}
}

// The sealed parts are exactly as long as the carrier asked, whatever it asked,
// and too short a length is refused.
func TestHybridSealedLengths(t *testing.T) {
	psk := hybridPSK()
	for _, n := range []int{HybridInitMin, 144, 176, 208, 240, 1000} {
		i, err := NewHybridInitiator(psk)
		if err != nil {
			t.Fatal(err)
		}
		init, err := i.Init(n)
		if err != nil {
			t.Fatal(err)
		}
		if len(init.Sealed) != n || len(init.Nonce) != 12 || len(init.X25519) != 32 || len(init.KEMKey) != HybridKEMKeySize {
			t.Fatalf("init asked %d: sealed %d, nonce %d, x25519 %d, key %d", n, len(init.Sealed), len(init.Nonce), len(init.X25519), len(init.KEMKey))
		}
		m := HybridReplyMin + n
		reply, _, _, err := NewResponder(psk).AcceptHybrid(init, -1, m)
		if err != nil {
			t.Fatal(err)
		}
		if len(reply.Sealed) != m || len(reply.Nonce) != 12 || len(reply.X25519) != 32 || len(reply.KEMCipher) != HybridKEMCipherSize {
			t.Fatalf("reply asked %d: sealed %d, nonce %d, x25519 %d, ciphertext %d", m, len(reply.Sealed), len(reply.Nonce), len(reply.X25519), len(reply.KEMCipher))
		}
		if _, err := i.Finish(reply); err != nil {
			t.Fatalf("lengths %d and %d: %v", n, m, err)
		}
	}
	i, _ := NewHybridInitiator(psk)
	if _, err := i.Init(HybridInitMin - 1); err == nil {
		t.Fatal("an init shorter than its fields was made")
	}
	init, _ := i.Init(HybridInitMin)
	if _, _, _, err := NewResponder(psk).AcceptHybrid(init, -1, HybridReplyMin-1); err == nil {
		t.Fatal("a reply shorter than its fields was made")
	}
}

// Without the password there is no reply at all; with one of several, the
// responder says which.
func TestHybridAuthenticatesByThePassword(t *testing.T) {
	i, _ := NewHybridInitiator(DerivePSK("the wrong password, long enough"))
	init, _ := i.Init(176)
	reply, s, _, err := NewResponder(hybridPSK()).AcceptHybrid(init, -1, 200)
	if !errors.Is(err, ErrAuth) || reply != nil || s != nil {
		t.Fatalf("wrong password: reply %v, session %v, error %v", reply != nil, s != nil, err)
	}

	keys := [][]byte{DerivePSK("first client's password"), DerivePSK("second client's password"), DerivePSK("third client's password")}
	i, _ = NewHybridInitiator(keys[1])
	init, _ = i.Init(176)
	if _, _, _, err := NewMultiResponder(keys).AcceptHybrid(init, 0, 200); !errors.Is(err, ErrAuth) {
		t.Fatalf("tried under another client's key alone: %v", err)
	}
	reply, s, key, err := NewMultiResponder(keys).AcceptHybrid(init, -1, 200)
	if err != nil || key != 1 || s == nil {
		t.Fatalf("second client's handshake: key %d, %v", key, err)
	}
	if _, err := i.Finish(reply); err != nil {
		t.Fatal(err)
	}
}

// An init is accepted once.
func TestHybridInitIsAcceptedOnce(t *testing.T) {
	psk := hybridPSK()
	r := NewResponder(psk)
	i, _ := NewHybridInitiator(psk)
	init, _ := i.Init(176)
	if _, _, _, err := r.AcceptHybrid(init, -1, 200); err != nil {
		t.Fatal(err)
	}
	if reply, s, _, err := r.AcceptHybrid(init, -1, 200); !errors.Is(err, ErrReplay) || reply != nil || s != nil {
		t.Fatalf("the same init again: reply %v, session %v, error %v", reply != nil, s != nil, err)
	}
}

// sealHybridInit is Init with the timestamp and the encapsulation key of the
// caller's choosing, for inits a correct initiator would not make.
func sealHybridInit(t *testing.T, psk []byte, i *HybridInitiator, ts int64, kemKey []byte) *HybridInit {
	t.Helper()
	ephC := i.priv.PublicKey().Bytes()
	aead, err := newGCM(hybridInitKey(psk, ephC))
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	pt := make([]byte, 160)
	binary.BigEndian.PutUint64(pt, uint64(ts))
	putFields(pt[8:], []byte{MinVersion, Version}, Capabilities)
	return &HybridInit{X25519: ephC, KEMKey: kemKey, Nonce: nonce, Sealed: aead.Seal(nil, nonce, pt, concat(ephC, kemKey))}
}

// An init with a timestamp outside the window is refused though it
// authenticates, and so is one whose encapsulation key is not a key.
func TestHybridRefusesStaleAndMalformedInits(t *testing.T) {
	psk := hybridPSK()
	for _, off := range []int64{-maxSkewS - 5, maxSkewS + 5} {
		i, _ := NewHybridInitiator(psk)
		init := sealHybridInit(t, psk, i, time.Now().Unix()+off, i.ek)
		if _, _, _, err := NewResponder(psk).AcceptHybrid(init, -1, 200); !errors.Is(err, ErrStale) {
			t.Fatalf("timestamp %+d s: %v", off, err)
		}
	}
	// In the window it is accepted: the helper makes inits that work.
	i, _ := NewHybridInitiator(psk)
	if _, _, _, err := NewResponder(psk).AcceptHybrid(sealHybridInit(t, psk, i, time.Now().Unix(), i.ek), -1, 200); err != nil {
		t.Fatalf("an init made by the test helper, in the window: %v", err)
	}
	// 0xff bytes are not an encapsulation key: every coefficient is out of range.
	i, _ = NewHybridInitiator(psk)
	bad := bytes.Repeat([]byte{0xff}, HybridKEMKeySize)
	if _, _, _, err := NewResponder(psk).AcceptHybrid(sealHybridInit(t, psk, i, time.Now().Unix(), bad), -1, 200); !errors.Is(err, ErrMalformed) {
		t.Fatalf("an authenticated init with a key that is not one: %v", err)
	}
}

// Neither end accepts a value the other did not send: every part of the init
// and of the reply is bound.
func TestHybridBindsEveryPart(t *testing.T) {
	psk := hybridPSK()
	flip := func(b []byte, at int) []byte {
		c := append([]byte(nil), b...)
		c[at] ^= 0x01
		return c
	}
	for _, tc := range []struct {
		name   string
		change func(*HybridInit)
	}{
		{"the X25519 key", func(in *HybridInit) { in.X25519 = flip(in.X25519, 3) }},
		{"the encapsulation key", func(in *HybridInit) { in.KEMKey = flip(in.KEMKey, 700) }},
		{"the nonce", func(in *HybridInit) { in.Nonce = flip(in.Nonce, 0) }},
		{"the sealed part", func(in *HybridInit) { in.Sealed = flip(in.Sealed, 20) }},
	} {
		i, _ := NewHybridInitiator(psk)
		init, _ := i.Init(176)
		tc.change(init)
		if reply, _, _, err := NewResponder(psk).AcceptHybrid(init, -1, 200); !errors.Is(err, ErrAuth) || reply != nil {
			t.Errorf("init with %s changed: reply %v, error %v", tc.name, reply != nil, err)
		}
	}
	// Another handshake's ciphertext, valid for another key, is what a reply with
	// a swapped ciphertext would carry.
	other, _ := NewHybridInitiator(psk)
	otherInit, _ := other.Init(176)
	otherReply, _, _, err := NewResponder(psk).AcceptHybrid(otherInit, -1, 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*HybridReply)
	}{
		{"the X25519 key", func(r *HybridReply) { r.X25519 = flip(r.X25519, 3) }},
		{"the ciphertext", func(r *HybridReply) { r.KEMCipher = flip(r.KEMCipher, 500) }},
		{"the ciphertext, for another handshake's", func(r *HybridReply) { r.KEMCipher = otherReply.KEMCipher }},
		{"the nonce", func(r *HybridReply) { r.Nonce = flip(r.Nonce, 0) }},
		{"the sealed part", func(r *HybridReply) { r.Sealed = flip(r.Sealed, 20) }},
		{"the whole reply, for another handshake's", func(r *HybridReply) { *r = *otherReply }},
	} {
		i, _ := NewHybridInitiator(psk)
		init, _ := i.Init(176)
		reply, _, _, err := NewResponder(psk).AcceptHybrid(init, -1, 200)
		if err != nil {
			t.Fatal(err)
		}
		tc.change(reply)
		if s, err := i.Finish(reply); !errors.Is(err, ErrAuth) || s != nil {
			t.Errorf("reply with %s changed: session %v, error %v", tc.name, s != nil, err)
		}
	}
}

// Ends with no version in common: the responder replies, with no session, and
// each end's error names the other's range.
func TestHybridNoCommonVersion(t *testing.T) {
	psk := hybridPSK()
	i, _ := NewHybridInitiator(psk)
	i.Offer(1, 2)
	init, _ := i.Init(176)
	r := NewResponder(psk)
	r.Speak(5, 6)
	reply, s, _, err := r.AcceptHybrid(init, -1, 200)
	var ve *VersionError
	if s != nil || reply == nil || !errors.As(err, &ve) || *ve != (VersionError{PeerMin: 1, PeerMax: 2, Min: 5, Max: 6}) {
		t.Fatalf("responder: session %v, reply %v, error %v", s != nil, reply != nil, err)
	}
	if len(reply.X25519) != 32 || len(reply.KEMCipher) != HybridKEMCipherSize || len(reply.Sealed) != 200 {
		t.Fatalf("the refusal is not the size of a reply: %d, %d, %d", len(reply.X25519), len(reply.KEMCipher), len(reply.Sealed))
	}
	if _, err := i.Finish(reply); !errors.As(err, &ve) || *ve != (VersionError{PeerMin: 5, PeerMax: 6, Min: 1, Max: 2}) {
		t.Fatalf("initiator: %v", err)
	}
}

// Two handshakes under one password share nothing: one's packets do not open
// in the other's session.
func TestHybridSessionsAreSeparate(t *testing.T) {
	psk := hybridPSK()
	c1, s1 := hybridPair(t, psk)
	c2, s2 := hybridPair(t, psk)
	wire := c1.Seal([]byte("for the first session"))
	if _, err := s1.Open(wire); err != nil {
		t.Fatal(err)
	}
	// Under the second session's id, to get as far as the keys.
	forged := append([]byte(nil), c1.Seal([]byte("again"))...)
	binary.BigEndian.PutUint32(forged[0:4], s2.ID())
	if _, err := s2.Open(forged); err == nil {
		t.Fatal("a packet of one session opened in another")
	}
	_ = c2
}

// sealHybridReply makes the reply a responder would, to an init, but with a
// timestamp and a chosen version of the caller's choosing: for replies a
// correct responder would not send.
func sealHybridReply(t *testing.T, psk []byte, init *HybridInit, ts int64, version uint8) *HybridReply {
	t.Helper()
	r := NewResponder(psk)
	good, _, _, err := r.AcceptHybrid(init, -1, 200)
	if err != nil {
		t.Fatal(err)
	}
	// Seal again over the same keys sent, with the fields changed.
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	pt := make([]byte, 200-tagSize)
	binary.BigEndian.PutUint64(pt[0:8], uint64(ts))
	binary.BigEndian.PutUint32(pt[8:12], 77)
	putFields(pt[12:], []byte{version}, Capabilities)
	aead, err := newGCM(hybridReplyKey(psk, init.X25519, good.X25519))
	if err != nil {
		t.Fatal(err)
	}
	return &HybridReply{X25519: good.X25519, KEMCipher: good.KEMCipher, Nonce: nonce,
		Sealed: aead.Seal(nil, nonce, pt, concat(good.X25519, good.KEMCipher))}
}

// The initiator refuses a reply whose timestamp is outside the window, and one
// that settles on a version it did not offer, though both authenticate.
func TestHybridInitiatorRefusesStaleAndUnofferedReplies(t *testing.T) {
	psk := hybridPSK()
	now := time.Now().Unix()
	for _, tc := range []struct {
		name    string
		ts      int64
		version uint8
		want    error
	}{
		{"a reply in the window, of the version offered", now, Version, nil},
		{"a reply from too long ago", now - maxSkewS - 5, Version, ErrStale},
		{"a reply from too far ahead", now + maxSkewS + 5, Version, ErrStale},
		{"a version that was not offered", now, Version + 8, ErrMalformed},
	} {
		i, _ := NewHybridInitiator(psk)
		init, _ := i.Init(176)
		s, err := i.Finish(sealHybridReply(t, psk, init, tc.ts, tc.version))
		if !errors.Is(err, tc.want) || (tc.want == nil) != (s != nil) {
			t.Errorf("%s: session %v, error %v, want %v", tc.name, s != nil, err, tc.want)
		}
	}
}

// The exchange is the capability: ends that announce none still come out with
// an upgraded session, since the keys crossed in the handshake itself.
func TestHybridNeedsNoAnnouncement(t *testing.T) {
	psk := hybridPSK()
	i, _ := NewHybridInitiator(psk)
	i.Announce(0)
	init, _ := i.Init(176)
	r := NewResponder(psk)
	r.Announce(0)
	reply, srv, _, err := r.AcceptHybrid(init, -1, 200)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := i.Finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	if !cli.Upgraded() || !srv.Upgraded() || !cli.Has(CapPQ) || cli.Has(CapStream) {
		t.Fatalf("upgraded %v and %v; capabilities: post-quantum %v, streams %v", cli.Upgraded(), srv.Upgraded(), cli.Has(CapPQ), cli.Has(CapStream))
	}
	if pt, err := srv.Open(cli.Seal([]byte("data"))); err != nil || string(pt) != "data" {
		t.Fatalf("%q, %v", pt, err)
	}
}

// The session's keys rest on the ML-KEM secret and on both ML-KEM values sent,
// not only on X25519 and the password. The test rebuilds the responder's
// session from everything an eavesdropper who broke X25519 and holds the
// password would have -- the X25519 secret, the password, the public values --
// and shows that it opens the initiator's packets with the right ML-KEM secret
// and transcript (so the rebuilding is right), and with none of: a wrong
// secret, an empty one, another ciphertext, another encapsulation key.
func TestHybridKeysRestOnTheKEMSecretAndTranscript(t *testing.T) {
	psk := hybridPSK()
	i, _ := NewHybridInitiator(psk)
	init, _ := i.Init(176)
	reply, _, _, err := NewResponder(psk).AcceptHybrid(init, -1, 200)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := i.Finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().NewPublicKey(reply.X25519)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := i.priv.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := i.dk.Decapsulate(reply.KEMCipher)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(b []byte) []byte {
		c := append([]byte(nil), b...)
		c[len(c)/2] ^= 0x01
		return c
	}
	for _, tc := range []struct {
		name          string
		shared        []byte
		kemKey, kemCT []byte
		opens         bool
	}{
		{"the right secret and transcript", shared, init.KEMKey, reply.KEMCipher, true},
		{"a wrong ML-KEM secret", flip(shared), init.KEMKey, reply.KEMCipher, false},
		{"an all-zero ML-KEM secret", make([]byte, 32), init.KEMKey, reply.KEMCipher, false},
		{"no ML-KEM secret", nil, init.KEMKey, reply.KEMCipher, false},
		{"another ciphertext in the transcript", shared, init.KEMKey, flip(reply.KEMCipher), false},
		{"another encapsulation key in the transcript", shared, flip(init.KEMKey), reply.KEMCipher, false},
	} {
		rebuilt, err := hybridSession(psk, dh, init.X25519, reply.X25519, cli.ID(), false, cli.Version(), Capabilities, Capabilities, tc.shared, tc.kemKey, tc.kemCT)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_, err = rebuilt.Open(cli.Seal([]byte("secret under the second keys")))
		if (err == nil) != tc.opens {
			t.Errorf("%s: opened %v, want %v", tc.name, err == nil, tc.opens)
		}
	}
}

// The init's key and the reply's are under different labels, so that no choice
// of public keys makes one the other: an init key over 64 bytes is not the
// reply key over the same bytes as two keys of 32.
func TestHybridInitAndReplyKeysAreSeparate(t *testing.T) {
	psk := hybridPSK()
	a, b := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if bytes.Equal(hybridInitKey(psk, concat(a, b)), hybridReplyKey(psk, a, b)) {
		t.Fatal("an init key and a reply key over the same bytes are equal")
	}
	// And neither is the plain handshake's key over the same bytes.
	if bytes.Equal(hybridInitKey(psk, a), handshakeKey(psk, a)) || bytes.Equal(hybridReplyKey(psk, a, b), handshakeKey(psk, concat(a, b))) {
		t.Fatal("a hybrid handshake key equals the plain handshake's")
	}
}

// Whatever arrives, the responder neither panics nor answers: a reply comes
// only of an init sealed under its key, which the fuzzer cannot make.
func FuzzAcceptHybrid(f *testing.F) {
	psk := hybridPSK()
	i, _ := NewHybridInitiator(psk)
	init, _ := i.Init(176)
	f.Add(init.X25519, init.KEMKey, init.Nonce, init.Sealed[:len(init.Sealed)-1])
	f.Add([]byte{}, []byte{}, []byte{}, []byte{})
	r := NewResponder(psk)
	f.Fuzz(func(t *testing.T, x, k, n, s []byte) {
		reply, sess, _, err := r.AcceptHybrid(&HybridInit{X25519: x, KEMKey: k, Nonce: n, Sealed: s}, -1, 200)
		if err == nil || reply != nil || sess != nil {
			t.Fatalf("an init the fuzzer made was answered: reply %v, session %v, error %v", reply != nil, sess != nil, err)
		}
	})
}

// Whatever comes back, the initiator neither panics nor takes a session from it.
func FuzzHybridFinish(f *testing.F) {
	psk := hybridPSK()
	i, _ := NewHybridInitiator(psk)
	init, _ := i.Init(176)
	reply, _, _, _ := NewResponder(psk).AcceptHybrid(init, -1, 200)
	f.Add(reply.X25519, reply.KEMCipher, reply.Nonce, reply.Sealed[:len(reply.Sealed)-1])
	f.Add([]byte{}, []byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, x, c, n, s []byte) {
		if bytes.Equal(x, reply.X25519) && bytes.Equal(c, reply.KEMCipher) && bytes.Equal(n, reply.Nonce) && bytes.Equal(s, reply.Sealed) {
			return // the one reply that is genuine
		}
		if sess, err := i.Finish(&HybridReply{X25519: x, KEMCipher: c, Nonce: n, Sealed: s}); err == nil || sess != nil {
			t.Fatalf("a reply the fuzzer made gave a session")
		}
	})
}

// A handshake for a further path of a session says which, and the responder
// reads it back; it authenticates and is answered like any other. One that does
// not say so is for a session, and an end that does not ask is not told.
func TestHybridHandshakeForAPath(t *testing.T) {
	psk := DerivePSK("hybrid path password, long enough")
	for _, tc := range []struct {
		name string
		join *PathJoin
	}{{"a path", &PathJoin{SID: 0xdeadbeef, Path: 5}}, {"a session", nil}} {
		ini, err := NewHybridInitiator(psk)
		if err != nil {
			t.Fatal(err)
		}
		if tc.join != nil {
			ini.ForPath(*tc.join)
		}
		init, err := ini.Init(132)
		if err != nil {
			t.Fatal(err)
		}
		reply, sess, key, path, err := NewMultiResponder([][]byte{psk}).AcceptHybridPath(init, -1, 200)
		if err != nil || reply == nil || sess == nil || key != 0 {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (path == nil) != (tc.join == nil) || (path != nil && *path != *tc.join) {
			t.Fatalf("%s: the responder read %+v, the initiator said %+v", tc.name, path, tc.join)
		}
		if _, err := ini.Finish(reply); err != nil {
			t.Fatalf("%s: the reply: %v", tc.name, err)
		}
	}
	// The field does not fit the shortest init, and the initiator says so.
	ini, err := NewHybridInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	ini.ForPath(PathJoin{SID: 1, Path: 1})
	if _, err := ini.Init(HybridInitMin); err == nil {
		t.Fatal("a path field in an init with no room for it")
	}
}

// The path field is read only when it is whole: a field of its type and another
// length, or one cut short by the end of the fields, says nothing, and reading
// it does not run past what is there.
func TestPathFieldIsReadOnlyWhole(t *testing.T) {
	versions := []byte{fieldVersions, 2, 1, 1}
	whole := append(append([]byte(nil), versions...), fieldPath, 5, 0xde, 0xad, 0xbe, 0xef, 7)
	if p := pathOf(whole); p == nil || p.SID != 0xdeadbeef || p.Path != 7 {
		t.Fatalf("a whole field read as %+v", p)
	}
	for name, fields := range map[string][]byte{
		"a shorter field":         append(append([]byte(nil), versions...), fieldPath, 3, 1, 2, 3),
		"a longer field":          append(append([]byte(nil), versions...), fieldPath, 6, 1, 2, 3, 4, 5, 6),
		"cut short by the end":    append(append([]byte(nil), versions...), fieldPath, 5, 1, 2),
		"an empty field":          append(append([]byte(nil), versions...), fieldPath, 0),
		"no such field":           versions,
		"after the end of fields": append(append(append([]byte(nil), versions...), fieldEnd, 0), whole[4:]...),
	} {
		if p := pathOf(fields); p != nil {
			t.Errorf("%s: read as %+v", name, p)
		}
	}
}
