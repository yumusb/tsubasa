// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

var (
	cIP = [4]byte{10, 0, 0, 1}
	sIP = [4]byte{10, 0, 0, 2}
)

func TestPacketRoundTrip(t *testing.T) {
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

func TestChecksumRejectsCorruption(t *testing.T) {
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
}

// drives the 3-way handshake between a client and server Endpoint; fatal if it
// does not complete.
func handshake(t *testing.T, cli, srv *Endpoint) {
	t.Helper()
	syn := cli.Open()
	if syn == nil {
		t.Fatal("Open returned no SYN")
	}
	synack, _ := srv.OnPacket(syn)
	if len(synack) != 1 {
		t.Fatalf("server should answer SYN with SYN-ACK, got %d packets", len(synack))
	}
	ack, _ := cli.OnPacket(synack[0])
	if !cli.Established() {
		t.Fatal("client not established after SYN-ACK")
	}
	if len(ack) != 1 {
		t.Fatalf("client should answer SYN-ACK with ACK, got %d", len(ack))
	}
	srv.OnPacket(ack[0])
	if !srv.Established() {
		t.Fatal("server not established after ACK")
	}
}

func TestHandshakeAndExchange(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	handshake(t, cli, srv)

	if _, d := srv.OnPacket(cli.Seal([]byte("hello"))); len(d) != 1 || string(d[0]) != "hello" {
		t.Fatalf("server should deliver client data, got %v", d)
	}
	if _, d := cli.OnPacket(srv.Seal([]byte("world!"))); len(d) != 1 || string(d[0]) != "world!" {
		t.Fatalf("client should deliver server reply, got %v", d)
	}
}

func TestDataSeqAdvancesLikeAStream(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	handshake(t, cli, srv)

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
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	handshake(t, cli, srv)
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
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	handshake(t, cli, srv)
	srv.OnPacket(cli.Seal([]byte("hello")))
	reset := func(seq uint32) []byte {
		return buildPacket(segment{srcIP: cIP, dstIP: sIP, srcPort: 40000, dstPort: 443, seq: seq, ack: 5001, flags: flagRST | flagACK, ttl: 64})
	}
	next := uint32(1001 + 5)
	for _, seq := range []uint32{3, 0, next - 1, next + 1<<30} {
		if send, _ := srv.OnPacket(reset(seq)); len(send) != 0 || !srv.Established() {
			t.Fatalf("a reset at %d, outside the window that begins at %d, was taken (closed %v, %d answers)", seq, next, !srv.Established(), len(send))
		}
	}
	send, _ := srv.OnPacket(reset(next + 100))
	if !srv.Established() || len(send) != 1 {
		t.Fatalf("a reset in the window but off the byte expected: closed %v, %d answers", !srv.Established(), len(send))
	}
	if a, err := parsePacket(send[0]); err != nil || a.flags != flagACK || a.ack != next {
		t.Fatalf("the answer to it is not an acknowledgement of byte %d: %+v %v", next, a, err)
	}
	if _, d := srv.OnPacket(cli.Seal([]byte("still"))); len(d) != 1 {
		t.Fatal("the connection did not go on after the resets")
	}
	srv.OnPacket(reset(next + 5))
	if srv.Established() {
		t.Fatal("a reset at the very byte expected did not end the connection")
	}
}

// Before the handshake is over: the client takes a reset that answers its
// SYN, and no other.
func TestAResetThatDoesNotAnswerTheSYNIsDropped(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	cli.Open()
	refuse := func(ack uint32) []byte {
		return buildPacket(segment{srcIP: sIP, dstIP: cIP, srcPort: 443, dstPort: 40000, ack: ack, flags: flagRST | flagACK, ttl: 64})
	}
	cli.OnPacket(refuse(77))
	if cli.st != stateSynSent {
		t.Fatal("a reset that does not answer the SYN was taken")
	}
	cli.OnPacket(refuse(1001))
	if cli.st != stateClosed {
		t.Fatal("a reset that answers the SYN was not taken")
	}
	// And the server, its SYN-ACK sent: one at the byte after the SYN.
	cli = NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	srv.OnPacket(cli.Open())
	abort := func(seq uint32) []byte {
		return buildPacket(segment{srcIP: cIP, dstIP: sIP, srcPort: 40000, dstPort: 443, seq: seq, flags: flagRST, ttl: 64})
	}
	srv.OnPacket(abort(1000 + 1<<20))
	if srv.st != stateSynRcvd {
		t.Fatal("a reset off the byte after the SYN was taken")
	}
	srv.OnPacket(abort(1001))
	if srv.st != stateClosed {
		t.Fatal("a reset at the byte after the SYN was not taken")
	}
}

func TestSealNilBeforeHandshake(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	if cli.Seal([]byte("early")) != nil {
		t.Fatal("Seal before established must return nil")
	}
}

// The SYNs say what real stacks say: the dialer's as a desktop running
// Windows, the listener's as a Linux server answering it.
func TestTheSYNsSayWhatStacksSay(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	syn := cli.Open()
	s, err := parsePacket(syn)
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{2, 4, 5, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2}; !bytes.Equal(s.options, want) || s.window != 64240 || s.ttl != 128 || s.id == 0 || syn[6] != 0x40 {
		t.Fatalf("the dialer's SYN: options %v (want %v), window %d, time to live %d, identification %d, flags byte %#x", s.options, want, s.window, s.ttl, s.id, syn[6])
	}
	out, _ := srv.OnPacket(syn)
	if len(out) != 1 {
		t.Fatalf("%d packets answered the SYN", len(out))
	}
	a, err := parsePacket(out[0])
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 7}; !bytes.Equal(a.options, want) || a.window != 64240 || a.ttl != 64 || a.id != 0 {
		t.Fatalf("the listener's SYN-ACK: options %v (want %v), window %d, time to live %d, identification %d", a.options, want, a.window, a.ttl, a.id)
	}
	// The handshake's last packet and the data after it have no options, and
	// each end's window is to its own scale.
	out, _ = cli.OnPacket(out[0])
	ack, _ := parsePacket(out[0])
	if len(ack.options) != 0 || ack.window != 262656>>8 || ack.id != s.id+1 {
		t.Fatalf("the dialer's ACK: options %v, window field %d (want %d), identification %d after %d", ack.options, ack.window, 262656>>8, ack.id, s.id)
	}
	srv.OnPacket(out[0])
	d1, _ := parsePacket(srv.Seal([]byte("one")))
	d2, _ := parsePacket(srv.Seal([]byte("two")))
	if len(d1.options) != 0 || d1.window != 64128>>7 || d1.id == 0 || d2.id != d1.id+1 {
		t.Fatalf("the listener's data: options %v, window field %d (want %d), identifications %d and %d", d1.options, d1.window, 64128>>7, d1.id, d2.id)
	}
}

// A window is what a receive buffer has free: it is less by what has arrived
// since the end last sent, and the buffer grows as half of it arrives.
func TestTheWindowMovesWithWhatArrives(t *testing.T) {
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	handshake(t, cli, srv)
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
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	handshake(t, cli, srv)
	first, second := srv.Seal(make([]byte, 500)), srv.Seal(make([]byte, 500))
	cli.OnPacket(second)
	cli.OnPacket(first)
	s, _ := parsePacket(cli.Seal([]byte("x")))
	if want := uint32(5001 + 1000); s.ack != want {
		t.Fatalf("after the second segment and then the first, %d is acknowledged, want %d", s.ack, want)
	}
}

// An end that says nothing with its SYN -- an earlier build -- is answered
// in kind, and no window is scaled.
func TestAPeerWithoutOptionsIsAnsweredWithoutScale(t *testing.T) {
	srv := NewEndpoint(sIP, 443, cIP, 40000, 5000, true)
	bare := buildPacket(segment{srcIP: cIP, dstIP: sIP, srcPort: 40000, dstPort: 443, seq: 1000, flags: flagSYN, window: 0xFFFF, ttl: 64})
	out, _ := srv.OnPacket(bare)
	a, _ := parsePacket(out[0])
	if want := []byte{2, 4, 5, 0xb4}; !bytes.Equal(a.options, want) {
		t.Fatalf("the SYN-ACK to a SYN without options has options %v, want %v", a.options, want)
	}
	srv.OnPacket(buildPacket(segment{srcIP: cIP, dstIP: sIP, srcPort: 40000, dstPort: 443, seq: 1001, ack: 5001, flags: flagACK, window: 0xFFFF, ttl: 64}))
	if d, _ := parsePacket(srv.Seal([]byte("x"))); d.window != 64128 {
		t.Fatalf("a window with no scale agreed is %d in the field, want the %d it is", d.window, 64128)
	}
	cli := NewEndpoint(cIP, 40000, sIP, 443, 1000, false)
	cli.Open()
	cli.OnPacket(buildPacket(segment{srcIP: sIP, dstIP: cIP, srcPort: 443, dstPort: 40000, seq: 5000, ack: 1001, flags: flagSYN | flagACK, window: 0xFFFF, ttl: 64}))
	if d, _ := parsePacket(cli.Seal([]byte("x"))); d.window != 0xFFFF {
		t.Fatalf("the dialer's window with no scale agreed is %d in the field, want %d", d.window, 0xFFFF)
	}
}

// Another stack's packets go out as a Linux server's: "don't fragment" on
// all, a SYN-ACK with Linux's window and identification 0, and after it an
// identification that counts up, each connection from a start of its own.
func TestAnotherStacksPacketsGoOutAsLinuxs(t *testing.T) {
	l := NewLinuxLook()
	pkt := func(flags uint8, port uint16, opts []byte, id uint16) []byte {
		b := buildPacket(segment{srcIP: sIP, dstIP: cIP, srcPort: 443, dstPort: port, seq: 9, ack: 5, flags: flags, options: opts, window: 29184, id: id, ttl: 64})
		b[6] = 0 // the other stack did not say "don't fragment"
		return b
	}
	ts := []byte{2, 4, 5, 0xb4, 4, 2, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8, 1, 3, 3, 7}
	plain := []byte{2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 7}
	for _, c := range []struct {
		opts   []byte
		window uint16
	}{{ts, 65160}, {plain, 64240}} {
		out := l.Out(pkt(flagSYN|flagACK, 40000, c.opts, 19089))
		s, err := parsePacket(out)
		if err != nil {
			t.Fatal(err)
		}
		if out[6]&0x40 == 0 || s.id != 0 || s.window != c.window || string(s.options) != string(c.opts) || s.ttl != 64 {
			t.Fatalf("a SYN-ACK went out with DF %v, id %d, window %d (want %d), options %v", out[6]&0x40 != 0, s.id, s.window, c.window, s.options)
		}
	}
	ids := map[uint16][]uint16{}
	for i := 0; i < 3; i++ {
		for _, port := range []uint16{40000, 40001} {
			out := l.Out(pkt(flagACK, port, nil, 0))
			s, err := parsePacket(out)
			if err != nil || out[6]&0x40 == 0 || s.window != 29184 {
				t.Fatalf("a segment went out as %+v, DF %v (%v)", s, out[6]&0x40 != 0, err)
			}
			ids[port] = append(ids[port], s.id)
		}
	}
	for port, got := range ids {
		if got[1] != got[0]+1 || got[2] != got[1]+1 {
			t.Fatalf("the identifications of the connection to port %d do not count up: %v", port, got)
		}
	}
	if ids[40000][0] == ids[40001][0] {
		t.Fatalf("two connections' identifications began at the same %d", ids[40000][0])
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
		tcp, src, dst := make([]byte, 20), [4]byte{192, 0, 2, 1}, [4]byte{198, 51, 100, 2}
		rand.Read(tcp)
		all := append(append(append(append([]byte{}, src[:]...), dst[:]...), 0, 6, 0, byte(20+n)), tcp...)
		if got, want := tcpChecksum(src, dst, tcp, b), pairs(append(all, b...)); got != want {
			t.Fatalf("a segment with %d bytes: %#04x, want %#04x", n, got, want)
		}
	}
}
