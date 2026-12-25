// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// sessionPair is a handshake between two ends that announce caps.
func sessionPair(t *testing.T, caps Caps) (client, server *Session) {
	t.Helper()
	psk := bytes.Repeat([]byte{7}, PSKSize)
	i, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	r := NewResponder(psk)
	i.caps, r.caps = caps, caps
	hello, err := i.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, server, err := r.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	if client, err = i.Finish(resp); err != nil {
		t.Fatal(err)
	}
	return client, server
}

func counterOf(wire []byte) uint64 { return binary.BigEndian.Uint64(wire[4:12]) }

// A session with one path that is never upgraded numbers its packets 0, 1, 2:
// the counter's upper fields are zero and the wire is what it was before they
// existed.
func TestPlainSessionCountsFromZero(t *testing.T) {
	c, s := sessionPair(t, 0)
	for want := uint64(0); want < 3; want++ {
		wire := c.Seal([]byte("x"))
		if got := counterOf(wire); got != want {
			t.Fatalf("packet %d carries counter %#x", want, got)
		}
		_, pk, err := s.OpenPacket(wire)
		if err != nil || pk != (Packet{Number: want, Counter: want}) {
			t.Fatalf("packet %d opened as %+v, %v", want, pk, err)
		}
	}
}

// Each path numbers its own packets and keeps its own replay window: a packet
// on a path that has carried little is not refused because another path is
// thousands of packets ahead.
func TestPathsNumberAndReplayCheckSeparately(t *testing.T) {
	c, s := sessionPair(t, 0)
	late := c.SealPath(2, []byte("slow path")) // number 0 on path 2, opened last
	for n := 0; n < replayWindowSize+500; n++ {
		wire := c.SealPath(1, []byte("fast path"))
		_, pk, err := s.OpenPacket(wire)
		if err != nil || pk.Path != 1 || pk.Number != uint64(n) {
			t.Fatalf("path 1 packet %d opened as %+v, %v", n, pk, err)
		}
	}
	pt, pk, err := s.OpenPacket(late)
	if err != nil {
		t.Fatalf("the first packet of path 2, arriving after %d on path 1: %v", replayWindowSize+500, err)
	}
	if pk != ParseCounter(2<<pathShift) || string(pt) != "slow path" {
		t.Fatalf("opened as %+v %q", pk, pt)
	}
	if _, _, err := s.OpenPacket(late); !errors.Is(err, ErrReplay) {
		t.Fatalf("the same packet again: %v, want a replay", err)
	}
}

// Between two ends that both announce it a packet's header has the last three bytes of its
// number, and the receiver finds the rest from what came before: after a run of millions
// lost, for what comes late, past every size the number grows to, and on each path and
// under either keys by itself.
func TestShortHeadersLeaveOutWhatTheReceiverKnows(t *testing.T) {
	const half = shortNumbers / 2
	c, s := sessionPair(t, CapPQ|Cap312)
	for _, end := range []*Session{c, s} {
		if err := end.Upgrade(bytes.Repeat([]byte{1}, 32), []byte("the exchange")); err != nil {
			t.Fatal(err)
		}
	}
	try := func(path uint8, initial bool, num uint64) error {
		t.Helper()
		ph, seal := 1, func(frame []byte) []byte { return c.SealPath(path, frame) }
		if initial {
			ph, seal = 0, c.SealInitial
		}
		c.sendNum[ph][path].Store(num)
		wire := seal([]byte("x"))
		if len(wire) != 1+ShortHeader+tagSize || Path(wire) != path {
			t.Fatalf("a packet of one byte is %d on the wire, and says path %d for %d", len(wire), Path(wire), path)
		}
		pt, pk, err := s.OpenPacket(wire)
		if err == nil && (string(pt) != "x" || pk != ParseCounter(uint64(ph)<<63|uint64(path)<<pathShift|num)) {
			t.Fatalf("number %d opened as %+v", num, pk)
		}
		return err
	}
	for _, num := range []uint64{0, 1, 2, half + 2, half + 1, half + 500, 2*half + 502, 3 * half, 1<<32 - 1, 1 << 32, numberMask - 3, numberMask - 1, numberMask - 2} {
		for _, path := range []uint8{0, 3} {
			// Where the numbers go further than the header can say, the packets between
			// have been, and one of each run arrived.
			w := s.windows[1][path]
			if w != nil && num > w.last+half+1 {
				w.last = num - half - 1
			}
			if err := try(path, false, num); err != nil {
				t.Fatalf("path %d, number %d: %v", path, num, err)
			}
			if err := try(path, false, num); !errors.Is(err, ErrReplay) {
				t.Fatalf("path %d, number %d again: %v, want a replay", path, num, err)
			}
		}
	}
	if err := try(0, true, 7); err != nil {
		t.Fatalf("under the first keys, whose numbers are their own: %v", err)
	}
	if err := try(5, false, half); err != nil {
		t.Fatalf("a path's first packet to arrive, after %d were lost: %v", half, err)
	}
	if err := try(5, false, 2*half+half+2); !errors.Is(err, ErrAuth) {
		t.Fatalf("a packet further on than the header can say: %v, want an authentication failure", err)
	}
}

// The path is under the authentication: a packet moved to another path's
// number space by rewriting the header does not open.
func TestPathInTheHeaderIsAuthenticated(t *testing.T) {
	for _, caps := range []Caps{0, Cap312} {
		c, s := sessionPair(t, caps)
		forged := c.SealPath(1, []byte("x"))
		forged[4] = 3 // path 3
		if _, _, err := s.OpenPacket(forged); !errors.Is(err, ErrAuth) {
			t.Fatalf("a packet with its path rewritten: %v, want an authentication failure", err)
		}
	}
	c, s := sessionPair(t, 0)
	wire := c.SealPath(1, []byte("x"))
	// A path past the last, from a peer that holds the keys (a build that numbers
	// more paths than this one): refused, not indexed.
	ctr := uint64(MaxPaths) << pathShift
	beyond := make([]byte, 12)
	binary.BigEndian.PutUint32(beyond[0:4], c.id)
	binary.BigEndian.PutUint64(beyond[4:12], ctr)
	beyond = c.phase[0].Load().send.Seal(beyond, nonceFor(ctr), []byte("x"), beyond[0:12])
	if _, _, err := s.OpenPacket(beyond); !errors.Is(err, ErrAuth) {
		t.Fatalf("a path past the last: %v", err)
	}
	if _, _, err := s.OpenPacket(wire); err != nil {
		t.Fatalf("the packet as sent: %v", err)
	}
}

// After Upgrade, Seal is under the new keys and says so in the header;
// SealInitial stays under the first ones, and the other end is told which a
// packet was under.
func TestUpgradeMovesSealToTheSecondKeys(t *testing.T) {
	c, s := sessionPair(t, CapPQ)
	shared, transcript := bytes.Repeat([]byte{1}, 32), []byte("the exchange")
	if c.Upgraded() || s.Upgraded() {
		t.Fatal("upgraded before Upgrade")
	}
	if err := c.Upgrade(shared, transcript); err != nil {
		t.Fatal(err)
	}
	if err := s.Upgrade(shared, transcript); err != nil {
		t.Fatal(err)
	}
	if !c.Upgraded() || !s.Upgraded() {
		t.Fatal("not upgraded after Upgrade")
	}

	for _, end := range []struct {
		name     string
		from, to *Session
	}{{"client to server", c, s}, {"server to client", s, c}} {
		wire := end.from.Seal([]byte("after"))
		if counterOf(wire)&phaseBit == 0 {
			t.Fatalf("%s: Seal after Upgrade is not marked as under the second keys", end.name)
		}
		pt, pk, err := end.to.OpenPacket(wire)
		if err != nil || !pk.Upgraded || pk.Number != 0 || string(pt) != "after" {
			t.Fatalf("%s: opened as %+v %q, %v", end.name, pk, pt, err)
		}
		// The same bytes with the phase bit cleared are not a packet under the
		// first keys.
		cleared := append([]byte(nil), end.from.Seal([]byte("after"))...)
		cleared[4] &^= 0x80
		if _, _, err := end.to.OpenPacket(cleared); !errors.Is(err, ErrAuth) {
			t.Fatalf("%s: second-phase packet relabelled as first-phase: %v", end.name, err)
		}

		first := end.from.SealInitial([]byte("exchange frame"))
		if counterOf(first)&phaseBit != 0 {
			t.Fatalf("%s: SealInitial is marked as under the second keys", end.name)
		}
		pt, pk, err = end.to.OpenPacket(first)
		if err != nil || pk.Upgraded || string(pt) != "exchange frame" {
			t.Fatalf("%s: SealInitial opened as %+v %q, %v", end.name, pk, pt, err)
		}
	}
}

// The second keys come from the secret and from the transcript of the exchange
// that produced it: ends that differ in either cannot read each other.
func TestUpgradeKeysNeedTheSameSecretAndTranscript(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		secretB, transcriptB string
	}{
		{"another secret", "secret B........................", "transcript"},
		{"another transcript", "secret A........................", "transcripT"},
	} {
		c, s := sessionPair(t, CapPQ)
		if err := c.Upgrade([]byte("secret A........................"), []byte("transcript")); err != nil {
			t.Fatal(err)
		}
		if err := s.Upgrade([]byte(tc.secretB), []byte(tc.transcriptB)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.OpenPacket(c.Seal([]byte("x"))); !errors.Is(err, ErrAuth) {
			t.Errorf("%s: the other end opened the packet (%v)", tc.name, err)
		}
	}
}

// And from the first handshake: the same later secret on top of two different
// handshakes gives different keys. Otherwise the upgrade would replace what the
// handshake authenticated instead of adding to it.
func TestUpgradeKeysDependOnTheFirstHandshake(t *testing.T) {
	psk := bytes.Repeat([]byte{7}, PSKSize)
	ephC, ephS := bytes.Repeat([]byte{1}, pubSize), bytes.Repeat([]byte{2}, pubSize)
	mk := func(dh byte, initiator bool) *Session {
		s, err := newSession(psk, bytes.Repeat([]byte{dh}, 32), ephC, ephS, 42, initiator, Version, CapPQ, CapPQ)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Upgrade(bytes.Repeat([]byte{9}, 32), []byte("t")); err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, sameHandshake, otherHandshake := mk(0x11, true), mk(0x11, false), mk(0x22, false)
	if _, _, err := sameHandshake.OpenPacket(a.Seal([]byte("x"))); err != nil {
		t.Fatalf("the peer of the same handshake: %v", err)
	}
	if _, _, err := otherHandshake.OpenPacket(a.Seal([]byte("x"))); !errors.Is(err, ErrAuth) {
		t.Fatalf("a session from another handshake, upgraded with the same secret, opened the packet (%v)", err)
	}
}

// A packet under the second keys reaches an end that has not upgraded yet: it
// is refused, and is not lost to the replay window -- once that end upgrades,
// the packet opens.
func TestSecondPhasePacketWaitsForUpgrade(t *testing.T) {
	c, s := sessionPair(t, CapPQ)
	shared, transcript := bytes.Repeat([]byte{1}, 32), []byte("t")
	if err := c.Upgrade(shared, transcript); err != nil {
		t.Fatal(err)
	}
	wire := c.Seal([]byte("early"))
	if _, _, err := s.OpenPacket(wire); !errors.Is(err, ErrAuth) {
		t.Fatalf("before the receiver upgraded: %v, want an authentication failure", err)
	}
	if err := s.Upgrade(shared, transcript); err != nil {
		t.Fatal(err)
	}
	if pt, pk, err := s.OpenPacket(wire); err != nil || !pk.Upgraded || string(pt) != "early" {
		t.Fatalf("after: %+v %q, %v", pk, pt, err)
	}
}

// Upgrade is for sessions whose ends both announced the capability, and once.
func TestUpgradeOnlyWhereAgreedAndOnce(t *testing.T) {
	c, _ := sessionPair(t, 0)
	if err := c.Upgrade(make([]byte, 32), nil); !errors.Is(err, ErrNoUpgrade) {
		t.Fatalf("a session without the capability: %v", err)
	}
	if c.Upgraded() || counterOf(c.Seal([]byte("x")))&phaseBit != 0 {
		t.Fatal("a refused upgrade changed the session")
	}
	c, _ = sessionPair(t, CapPQ)
	if err := c.Upgrade(make([]byte, 32), nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Upgrade(make([]byte, 32), nil); !errors.Is(err, ErrNoUpgrade) {
		t.Fatalf("a second upgrade: %v", err)
	}
}

// The two directions are under different keys, before and after an upgrade: a
// packet sent back to the end that sealed it does not open there.
func TestAnEndCannotOpenItsOwnPackets(t *testing.T) {
	c, s := sessionPair(t, CapPQ)
	check := func(when string) {
		t.Helper()
		for name, end := range map[string]*Session{"client": c, "server": s} {
			if _, _, err := end.OpenPacket(end.Seal([]byte("x"))); !errors.Is(err, ErrAuth) {
				t.Fatalf("%s, the %s opened a packet it had sealed itself (%v)", when, name, err)
			}
		}
	}
	check("before the upgrade")
	for _, end := range []*Session{c, s} {
		if err := end.Upgrade(bytes.Repeat([]byte{1}, 32), []byte("t")); err != nil {
			t.Fatal(err)
		}
	}
	check("after the upgrade")
}
