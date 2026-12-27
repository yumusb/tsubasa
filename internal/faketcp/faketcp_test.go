// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
)

var (
	cIP = netip.MustParseAddr("10.0.0.1")
	sIP = netip.MustParseAddr("10.0.0.2")
	c6  = netip.MustParseAddr("2001:db8::1")
	s6  = netip.MustParseAddr("2001:db8::2")
)

// overBoth runs a test between two ends over IPv4 and over IPv6.
func overBoth(t *testing.T, f func(t *testing.T, cIP, sIP netip.Addr)) {
	t.Run("IPv4", func(t *testing.T) { f(t, cIP, sIP) })
	t.Run("IPv6", func(t *testing.T) { f(t, c6, s6) })
}

func TestPacketRoundTrip(t *testing.T) { overBoth(t, testPacketRoundTrip) }

func testPacketRoundTrip(t *testing.T, cIP, sIP netip.Addr) {
	in := segment{
		srcIP: cIP, dstIP: sIP, srcPort: 40000, dstPort: 443,
		seq: 0x11223344, ack: 0x55667788, flags: flagPSH | flagACK,
		payload: []byte("tsubasa over fake tcp"),
	}
	pkt := buildPacket(in)
	out, err := parsePacket(pkt)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if out.srcPort != in.srcPort || out.dstPort != in.dstPort || out.seq != in.seq ||
		out.ack != in.ack || out.flags != in.flags || string(out.payload) != string(in.payload) {
		t.Fatalf("round trip mismatch: %+v", out)
	}
	if out.srcIP != cIP || out.dstIP != sIP {
		t.Fatalf("ip mismatch: %v -> %v", out.srcIP, out.dstIP)
	}
}

func TestChecksumRejectsCorruption(t *testing.T) { overBoth(t, testChecksumRejectsCorruption) }

func testChecksumRejectsCorruption(t *testing.T, cIP, sIP netip.Addr) {
	pkt := buildPacket(segment{srcIP: cIP, dstIP: sIP, srcPort: 1, dstPort: 2, seq: 9, flags: flagACK, payload: []byte("abcd")})
	pkt[len(pkt)-1] ^= 0xFF // flip a payload byte
	if _, err := parsePacket(pkt); err != errChecksum {
		t.Fatalf("corrupted packet should fail checksum, got %v", err)
	}
}

func TestNonTCPRejected(t *testing.T) {
	if _, err := parsePacket([]byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17 /*UDP*/, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2}); err != errNotTCP {
		t.Fatalf("UDP packet should be rejected as not-TCP, got %v", err)
	}
}

func TestInvalidIPTotalLengthRejected(t *testing.T) {
	pkt := buildPacket(segment{srcIP: cIP, dstIP: sIP, srcPort: 1, dstPort: 2, flags: flagACK})
	for _, total := range []uint16{0, ipv4HdrLen + tcpHdrLen - 1, uint16(len(pkt) + 1)} {
		bad := append([]byte(nil), pkt...)
		binary.BigEndian.PutUint16(bad[2:4], total)
		if _, err := parsePacket(bad); err != errShort {
			t.Fatalf("total length %d: got %v, want errShort", total, err)
		}
	}
	pkt = buildPacket(segment{srcIP: c6, dstIP: s6, srcPort: 1, dstPort: 2, flags: flagACK})
	for _, n := range []uint16{0, tcpHdrLen - 1, tcpHdrLen + 1} {
		bad := append([]byte(nil), pkt...)
		binary.BigEndian.PutUint16(bad[4:6], n)
		if _, err := parsePacket(bad); err != errShort {
			t.Fatalf("over IPv6, length %d: got %v, want errShort", n, err)
		}
	}
	if _, err := parsePacket(pkt[:ipv6HdrLen-1]); err == nil {
		t.Fatal("half a header was read")
	}
}

// meet is the two ends of a connection: a client's, and a server's as its system, a Linux, leaves it to it. The client's
// first number is 1000 and the server's isn.
func meet(t *testing.T, cIP, sIP netip.Addr, isn uint32) (cli, srv *Endpoint) {
	t.Helper()
	cli = NewEndpoint(cIP, 40000, sIP, 443, 1000)
	syn, err := parsePacket(cli.Open())
	if err != nil || syn.flags != flagSYN {
		t.Fatalf("Open returned no SYN: %+v, %v", syn, err)
	}
	mss := mssTo(cIP)
	ack, _ := cli.OnPacket(buildPacket(segment{srcIP: sIP, dstIP: cIP, srcPort: 443, dstPort: 40000, seq: isn, ack: syn.seq + 1, flags: flagSYN | flagACK,
		options: []byte{2, 4, byte(mss >> 8), byte(mss), 1, 1, 4, 2, 1, 3, 3, 7}, window: uint16(whole(65535, mss)), ttl: 64}))
	if a, err := parsePacket(ack); err != nil || a.flags != flagACK || a.seq != 1001 || a.ack != isn+1 || !cli.Established() {
		t.Fatalf("the client answers the SYN-ACK with %+v, %v", a, err)
	}
	srv = NewEndpoint(sIP, 443, cIP, 40000, isn+1)
	srv.isServer, srv.st, srv.rcvSeq, srv.theirs, srv.own, srv.hops = true, stateEstab, 1001, dialerScale, 7, 64
	srv.win = whole(srv.synWindow(), 1<<7)
	return cli, srv
}

func TestHandshakeAndExchange(t *testing.T) { overBoth(t, testHandshakeAndExchange) }

func testHandshakeAndExchange(t *testing.T, cIP, sIP netip.Addr) {
	cli, srv := meet(t, cIP, sIP, 5000)

	if _, d := srv.OnPacket(cli.Seal([]byte("hello"))); string(d) != "hello" {
		t.Fatalf("server should deliver client data, got %v", d)
	}
	if _, d := cli.OnPacket(srv.Seal([]byte("world!"))); string(d) != "world!" {
		t.Fatalf("client should deliver server reply, got %v", d)
	}
}

func TestDataSeqAdvancesLikeAStream(t *testing.T) {
	cli, _ := meet(t, cIP, sIP, 5000)

	p1, _ := parsePacket(cli.Seal([]byte("ABCDE"))) // 5 bytes
	p2, _ := parsePacket(cli.Seal([]byte("XYZ")))   // 3 bytes
	if p2.seq != p1.seq+5 {
		t.Fatalf("seq should advance by payload length: p1=%d p2=%d", p1.seq, p2.seq)
	}
	// First data sits at ISN+1 (the SYN consumed one sequence).
	if p1.seq != 1001 {
		t.Fatalf("first data seq = %d, want 1001 (ISN+1)", p1.seq)
	}
	// Our ACK reflects the peer's ISN+1 until the peer sends data.
	if p1.ack != 5001 {
		t.Fatalf("ack = %d, want 5001 (peer ISN+1)", p1.ack)
	}
}

func TestResetClosesPeer(t *testing.T) {
	cli, srv := meet(t, cIP, sIP, 5000)
	srv.OnPacket(cli.Reset())
	if srv.Established() {
		t.Fatal("server should be closed after RST")
	}
	if srv.Seal([]byte("x")) != nil {
		t.Fatal("a closed endpoint must not seal data")
	}
}

// A reset from the path, its numbers drawn at random, does not end the
// connection; one in the window is answered with an acknowledgement, as a
// stack answers it; only one at the very byte expected next ends it.
func TestAResetOffTheByteExpectedDoesNotEndTheConnection(t *testing.T) {
	cli, srv := meet(t, cIP, sIP, 5000)
	srv.OnPacket(cli.Seal([]byte("hello")))
	reset := func(seq uint32) []byte {
		return buildPacket(segment{srcIP: cIP, dstIP: sIP, srcPort: 40000, dstPort: 443, seq: seq, ack: 5001, flags: flagRST | flagACK, ttl: 64})
	}
	next := uint32(1001 + 5)
	for _, seq := range []uint32{3, 0, next - 1, next + 1<<30} {
		if send, _ := srv.OnPacket(reset(seq)); send != nil || !srv.Established() {
			t.Fatalf("a reset at %d, outside the window that begins at %d, was taken (closed %v, answered %v)", seq, next, !srv.Established(), send != nil)
		}
	}
	send, _ := srv.OnPacket(reset(next + 100))
	if !srv.Established() || send == nil {
		t.Fatalf("a reset in the window but off the byte expected: closed %v, answered %v", !srv.Established(), send != nil)
	}
	if a, err := parsePacket(send); err != nil || a.flags != flagACK || a.ack != next {
		t.Fatalf("the answer to it is not an acknowledgement of byte %d: %+v %v", next, a, err)
	}
	if _, d := srv.OnPacket(cli.Seal([]byte("still"))); d == nil {
		t.Fatal("the connection did not go on after the resets")
	}
	srv.OnPacket(reset(next + 5))
	if srv.Established() {
		t.Fatal("a reset at the very byte expected did not end the connection")
	}
}

// Before the handshake is over the client takes a reset that answers its SYN, and no other, for a no, and asks again.
func TestAResetThatDoesNotAnswerTheSYNIsDropped(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000)
	cli.Open()
	refuse := func(ack uint32) []byte {
		return buildPacket(segment{srcIP: sIP, dstIP: cIP, srcPort: 443, dstPort: 40000, ack: ack, flags: flagRST | flagACK, ttl: 64})
	}
	cli.OnPacket(refuse(77))
	if cli.refused() {
		t.Fatal("a reset that does not answer the SYN was taken")
	}
	cli.OnPacket(refuse(1001))
	if !cli.refused() {
		t.Fatal("a reset that answers the SYN was not taken")
	}
	if syn, err := parsePacket(cli.Open()); err != nil || syn.flags != flagSYN || syn.seq != 1000 {
		t.Fatalf("refused, it does not ask again: %+v, %v", syn, err)
	}
}

// A SYN is no part of a connection that is made: it is answered with where that is, and who knows of no such connection
// resets it, by the number that ends it.
func TestAPortUsedAnewEndsTheConnectionBefore(t *testing.T) {
	_, srv := meet(t, cIP, sIP, 5000)
	anew := NewEndpoint(cIP, 40000, sIP, 443, 77)
	ask, _ := srv.OnPacket(anew.Open())
	if a, err := parsePacket(ask); err != nil || a.flags != flagACK || a.seq != 5001 || a.ack != 1001 || !srv.Established() {
		t.Fatalf("a SYN on a connection that is made is answered with %+v, %v", a, err)
	}
	no, _ := anew.OnPacket(ask)
	if r, err := parsePacket(no); err != nil || r.flags != flagRST || r.seq != 1001 || anew.Established() {
		t.Fatalf("and that with %+v, %v", r, err)
	}
	if srv.OnPacket(no); srv.Established() {
		t.Fatal("the connection before is there still")
	}
	if again, err := parsePacket(anew.Open()); err != nil || again.flags != flagSYN || again.seq != 77 {
		t.Fatalf("it does not ask again: %+v, %v", again, err)
	}
}

func TestSealNilBeforeHandshake(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000)
	if cli.Seal([]byte("early")) != nil {
		t.Fatal("Seal before established must return nil")
	}
}

// The dialer says what a desktop running Windows says: with its SYN, with the last packet of the handshake and with the data
// behind it, which have no options and a window to its scale. Over IPv6 a segment carries 20 bytes less and the windows are of
// such segments; there is no identification, but a label that is the flow's.
func TestTheDialerSaysWhatWindowsSays(t *testing.T) {
	for _, c := range []struct {
		from, to      netip.Addr
		options       []byte
		syn, window   uint16
		hops          uint8
		counts, label bool
	}{
		{cIP, sIP, []byte{2, 4, 5, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2}, 64240, 262656 >> 8, 128, true, false},
		{c6, s6, []byte{2, 4, 5, 0xa0, 1, 3, 3, 8, 1, 1, 4, 2}, 64800, 263424 >> 8, 64, false, true},
	} {
		cli := NewEndpoint(c.from, 40000, c.to, 443, 1000)
		syn := cli.Open()
		s, err := parsePacket(syn)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(s.options, c.options) || s.window != c.syn || s.ttl != c.hops || (s.id != 0) != c.counts || (s.label != 0) != c.label || c.counts && syn[6] != 0x40 {
			t.Fatalf("the SYN: options %v (want %v), window %d, time to live %d, identification %d, label %#x", s.options, c.options, s.window, s.ttl, s.id, s.label)
		}
		cli, _ = meet(t, c.from, c.to, 5000)
		one, _ := parsePacket(cli.Seal([]byte("one")))
		two, _ := parsePacket(cli.Seal([]byte("two")))
		if len(one.options) != 0 || one.window != c.window || one.label != two.label || c.counts && two.id != one.id+1 {
			t.Fatalf("data: options %v, window field %d (want %d), identifications %d and %d, labels %#x and %#x", one.options, one.window, c.window, one.id, two.id, one.label, two.label)
		}
	}
}

// A window is what a receive buffer has free: it is less by what has arrived
// since the end last sent, and the buffer grows as half of it arrives.
func TestTheWindowMovesWithWhatArrives(t *testing.T) {
	cli, srv := meet(t, cIP, sIP, 5000)
	field := func() uint16 {
		s, _ := parsePacket(cli.Seal([]byte("x")))
		return s.window
	}
	if w := field(); w != 262656>>8 {
		t.Fatalf("with nothing arrived the window field is %d, want %d", w, 262656>>8)
	}
	for i := 0; i < 20; i++ { // 20 kB arrive before the dialer sends again
		cli.OnPacket(srv.Seal(make([]byte, 1000)))
	}
	if w := field(); w != (262656-20000)>>8 {
		t.Fatalf("with 20 kB arrived and unread the window field is %d, want %d", w, (262656-20000)>>8)
	}
	if w := field(); w != 262656>>8 {
		t.Fatalf("with those read the window field is %d, want %d again", w, 262656>>8)
	}
	for i := 0; i < 120; i++ { // half the buffer has arrived: it is made twice as large
		cli.OnPacket(srv.Seal(make([]byte, 1000)))
	}
	if w := field(); w != (2*262656-120000)>>8 {
		t.Fatalf("after half the buffer arrived the window field is %d, want %d: a buffer twice as large, less the 120 kB unread", w, (2*262656-120000)>>8)
	}
	for i := 0; i < 400; i++ { // far more unread than a reader leaves: a quarter of the buffer is the most
		cli.OnPacket(srv.Seal(make([]byte, 1000)))
	}
	if w := field(); w != (4*262656-4*262656/4)>>8 {
		t.Fatalf("with 400 kB arrived the window field is %d, want %d: the buffer grown again, a quarter of it unread at most", w, (4*262656-4*262656/4)>>8)
	}
}

// What is acknowledged does not go back when a segment arrives out of its
// order.
func TestTheAcknowledgementDoesNotGoBack(t *testing.T) {
	cli, srv := meet(t, cIP, sIP, 5000)
	first, second := srv.Seal(make([]byte, 500)), srv.Seal(make([]byte, 500))
	cli.OnPacket(second)
	cli.OnPacket(first)
	s, _ := parsePacket(cli.Seal([]byte("x")))
	if want := uint32(5001 + 1000); s.ack != want {
		t.Fatalf("after the second segment and then the first, %d is acknowledged, want %d", s.ack, want)
	}
}

// Where the other end offers no scale no window is scaled.
func TestAWindowIsNotScaledForWhoDoesNot(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000)
	cli.Open()
	cli.OnPacket(buildPacket(segment{srcIP: sIP, dstIP: cIP, srcPort: 443, dstPort: 40000, seq: 5000, ack: 1001, flags: flagSYN | flagACK, window: 0xFFFF, ttl: 64}))
	if d, _ := parsePacket(cli.Seal([]byte("x"))); d.window != 0xFFFF {
		t.Fatalf("the dialer's window with no scale agreed is %d in the field, want %d", d.window, 0xFFFF)
	}
	for _, c := range []struct {
		opts  []byte
		mss   uint32
		scale int8
	}{{nil, 536, -1}, {[]byte{2, 4, 5, 0xb4}, 1460, -1}, {[]byte{2, 4, 5, 0xb4, 1, 3, 3, 9}, 1460, 9}, {[]byte{3, 3, 20, 2, 4, 5, 0x78}, 1400, 14},
		{[]byte{0, 3, 3, 9}, 536, -1}, {[]byte{2, 1, 3, 3, 9}, 536, -1}, {[]byte{1, 3}, 536, -1}, {[]byte{2, 4, 0, 0}, 1, -1}} {
		if mss, scale := offered(c.opts); mss != c.mss || scale != c.scale {
			t.Errorf("of options %v a segment is of %d and the scale %d, want %d and %d", c.opts, mss, scale, c.mss, c.scale)
		}
	}
}

// What is said as a stream goes as a stack sends what it is given to write: in whole segments, as long as both ends take
// them, and the last alone is pushed. Said again it has the numbers it had. More than a segment that has come is acknowledged by
// itself, and less is not. Of a connection that was reset nothing goes.
func TestAStreamGoesAsAStackSendsIt(t *testing.T) { overBoth(t, testAStreamGoesAsAStackSendsIt) }

func testAStreamGoesAsAStackSendsIt(t *testing.T, cIP, sIP netip.Addr) {
	for _, c := range []struct{ own, theirs, want int }{{1460, 1440, 1440}, {1380, 1440, 1380}, {1460, 1360, 1360}} {
		cli := NewEndpoint(cIP, 40000, sIP, 443, 1000)
		cli.mss = uint32(c.own)
		syn, _ := parsePacket(cli.Open())
		if mss, _ := offered(syn.options); int(mss) != c.own {
			t.Fatalf("its SYN takes %d in a segment, want %d", mss, c.own)
		}
		cli.OnPacket(buildPacket(segment{srcIP: sIP, dstIP: cIP, srcPort: 443, dstPort: 40000, seq: 5000, ack: 1001, flags: flagSYN | flagACK,
			options: []byte{2, 4, byte(c.theirs >> 8), byte(c.theirs)}, window: 64000, ttl: 64}))
		hello := make([]byte, 1955)
		rand.Read(hello)
		sent := func(pkts [][]byte, most int) {
			t.Helper()
			at, got := uint32(1001), []byte(nil)
			for i, p := range pkts {
				s, err := parsePacket(p)
				if err != nil {
					t.Fatal(err)
				}
				last := i == len(pkts)-1
				if s.seq != at || !last && len(s.payload) != most || len(s.payload) > most || (s.flags&flagPSH != 0) != last {
					t.Fatalf("segment %d of %d: %d bytes at %d, flags %x; want %d at %d", i, len(pkts), len(s.payload), s.seq, s.flags, most, at)
				}
				at, got = at+uint32(len(s.payload)), append(got, s.payload...)
			}
			if !bytes.Equal(got, hello) {
				t.Fatalf("%d bytes went of %d, or others", len(got), len(hello))
			}
		}
		sent(cli.say(hello), c.want)
		sent(cli.again(1001, hello, 1500), c.want)
		sent(cli.again(1001, hello, againMost), min(c.want, againMost))
		if s, _ := parsePacket(cli.Seal([]byte("x"))); s.seq != 1001+1955 {
			t.Fatalf("what is said then has the number %d", s.seq)
		}
		for _, n := range []int{c.want, 1} {
			cli.OnPacket(buildPacket(segment{srcIP: sIP, dstIP: cIP, srcPort: 443, dstPort: 40000, seq: cli.rcvSeq, ack: 1001, flags: flagACK, payload: make([]byte, n), window: 9, ttl: 64}))
			ack := cli.acks(5001)
			if n == c.want && ack != nil {
				t.Fatal("one segment is acknowledged by itself")
			}
			if a, err := parsePacket(ack); n == 1 && (err != nil || a.flags != flagACK || len(a.payload) != 0 || a.ack != uint32(5001+c.want+1)) {
				t.Fatalf("more than a segment is acknowledged with %+v, %v", a, err)
			}
		}
		cli.OnPacket(buildPacket(segment{srcIP: sIP, dstIP: cIP, srcPort: 443, dstPort: 40000, seq: cli.rcvSeq, flags: flagRST, ttl: 64}))
		if cli.say(hello) != nil || cli.again(1001, hello, 1500) != nil || cli.acks(5001) != nil {
			t.Fatal("something is said on a connection that was reset")
		}
	}
}

// The checksum is RFC 1071's, two bytes at a time, for every length to past
// two turns of the loop, of random bytes and of those that carry the most;
// and a segment's covers its three parts as one.
func TestChecksumIsTheSumOfPairs(t *testing.T) {
	pairs := func(b []byte) uint16 {
		var s uint32
		for i, v := range b {
			s += uint32(v) << (8 * (1 - i%2))
			s = s&0xffff + s>>16
		}
		return ^uint16(s)
	}
	for n := 0; n <= 200; n++ {
		b := make([]byte, n)
		rand.Read(b)
		full := bytes.Repeat([]byte{0xff}, n)
		for _, b := range [][]byte{b, full} {
			if got, want := checksum(b), pairs(b); got != want {
				t.Fatalf("%d bytes %x: %#04x, want %#04x", n, b, got, want)
			}
		}
		for _, ends := range [][2]netip.Addr{{cIP, sIP}, {c6, s6}} {
			pkt := buildPacket(segment{srcIP: ends[0], dstIP: ends[1], srcPort: 7, dstPort: uint16(n), seq: 1 << 30, window: 9, payload: b})
			tcp := bytes.Clone(pkt[len(pkt)-n-20:])
			got := binary.BigEndian.Uint16(tcp[16:])
			tcp[16], tcp[17] = 0, 0
			all := append(append(ends[0].AsSlice(), ends[1].AsSlice()...), 0, 6, 0, byte(20+n))
			if want := pairs(append(all, tcp...)); got != want {
				t.Fatalf("a segment from %v with %d bytes: %#04x, want %#04x", ends[0], n, got, want)
			}
		}
	}
}

// joinedAsACardDoes is several segments of one run as one packet: the first's header, with the
// length of all, and in the checksum's place the sum of what is beside the segment.
func joinedAsACardDoes(t *testing.T, pkts [][]byte) []byte {
	t.Helper()
	all := bytes.Clone(pkts[0])
	for _, p := range pkts[1:] {
		prev, _ := parsePacket(all)
		next, err := parsePacket(p)
		if err != nil || next.seq != prev.seq+uint32(len(prev.payload)) || next.ack != prev.ack || next.window != prev.window {
			t.Fatalf("a segment no card would join to those before it: %+v after %+v (%v)", next, prev, err)
		}
		all = append(all, next.payload...)
		tcp := len(all) - len(prev.whole) - len(next.payload)
		all[tcp+13] |= next.flags
		if prev.srcIP.Is4() {
			binary.BigEndian.PutUint16(all[2:], uint16(len(all)))
		} else {
			binary.BigEndian.PutUint16(all[4:], uint16(len(all)-tcp))
		}
		binary.BigEndian.PutUint16(all[tcp+16:], ^finish(pseudo(prev.srcIP, prev.dstIP, len(all)-tcp)))
	}
	return all
}

// Records that go in a run go as a stack sends one, the last alone pushed, and are taken apart
// again where a stack or a card has joined them. Anything else ends what is joined.
func TestARunOfRecordsIsTakenApart(t *testing.T) { overBoth(t, testARunOfRecordsIsTakenApart) }

func testARunOfRecordsIsTakenApart(t *testing.T, cIP, sIP netip.Addr) {
	cli, srv := meet(t, cIP, sIP, 5000)
	rec := func(n int) []byte {
		b := make([]byte, 5+n)
		rand.Read(b)
		b[0], b[1], b[2] = 0x17, 3, 3
		binary.BigEndian.PutUint16(b[3:], uint16(n))
		return b
	}
	plain := make([]byte, 700)
	rand.Read(plain)
	plain[0] = 1
	run := [][]byte{rec(1400), rec(1400), rec(1400), rec(90), plain, rec(1400), rec(1000)}
	segments := func(joined bool) (pkts [][]byte, pushed []bool) {
		hdr := make([][hdrMost]byte, len(run))
		long := srv.seal(hdr, run, joined)
		if long == 0 {
			t.Fatal("not established")
		}
		for i, d := range run {
			pkts = append(pkts, append(hdr[i][:long:long], d...))
			s, err := parsePacket(pkts[i])
			if err != nil {
				t.Fatal(err)
			}
			pushed = append(pushed, s.flags&flagPSH != 0)
		}
		return pkts, pushed
	}
	for _, joined := range []bool{false, true} {
		pkts, pushed := segments(joined)
		var got [][]byte
		for i := 0; i < len(pkts); { // joined up to a push
			j := i
			for !pushed[j] {
				j++
			}
			_, more := cli.OnPacket(joinedAsACardDoes(t, pkts[i:j+1]))
			for len(more) > 0 {
				var d []byte
				d, more = cut(more)
				got = append(got, d)
			}
			i = j + 1
		}
		if !slices.EqualFunc(got, run, bytes.Equal) {
			t.Fatalf("joined %v: %d datagrams came of %d, or not as they went", joined, len(got), len(run))
		}
		want := []bool{false, false, false, false, true, false, true}
		if !joined {
			want = slices.Repeat([]bool{true}, len(run))
		}
		if !slices.Equal(pushed, want) {
			t.Fatalf("joined %v: pushed %v, want %v", joined, pushed, want)
		}
	}
	if s, _ := parsePacket(cli.Seal([]byte("x"))); s.ack != 5001+2*uint32(len(slices.Concat(run...))) {
		t.Fatalf("%d is acknowledged", s.ack)
	}
}

// What has arrived is not acknowledged by a segment whose number the way has spoilt.
func TestASpoiltNumberIsNotAcknowledged(t *testing.T) {
	cli, srv := meet(t, cIP, sIP, 5000)
	p := srv.Seal([]byte("hello"))
	p[20+4] ^= 0x20
	cli.OnPacket(p)
	if s, _ := parsePacket(cli.Seal([]byte("x"))); s.ack != 5001 {
		t.Fatalf("%d is acknowledged, want 5001", s.ack)
	}
	srv.sndSeq += 5 * farAhead // an outage
	cli.OnPacket(srv.Seal([]byte("hello")))
	if s, _ := parsePacket(cli.Seal([]byte("x"))); s.ack != 5001+5*farAhead+10 {
		t.Fatalf("after an outage %d is acknowledged, want %d", s.ack, 5001+5*farAhead+10)
	}
}
