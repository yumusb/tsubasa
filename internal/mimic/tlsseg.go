// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/due"
)

// The TLS look: datagrams under TCP headers, with a TCP handshake before them and no
// retransmission after. Without it such a flow has application data where a browser's
// ClientHello would be.
//
// The client's hello is one record, of two segments as TCP cuts it. The server's answer is its
// ServerHello, a ChangeCipherSpec and records of the sizes its site sends, cut likewise; the
// sealed reply is at the front of the first of those records that begins in the first 1400
// bytes with room for it there, and runs to that record's end or to those bytes'. So a client
// needs the first segment of the answer and no other. It then sends a ChangeCipherSpec and a
// record of a Finished's size, and every segment after, either way, is one application-data
// record holding one data packet.
//
// What carries the two cuts them, as a system's TCP does (faketcp.Conn.Say, Listener.Say). Up to
// 312.25 an end cut them itself, and has to be sent what it reads: a hello in two segments, the
// first of 1400 bytes, and an answer whose first goes by itself.
//
// Nothing of a session goes again with the sequence number it had, but these two do: the hello
// when it is not answered, and the answer when the hello comes again. What is not a hello of ours
// gets no answer from here, and the server is told so as soon as it can be none (SegAcceptor).

// TLSSegment is how much of an answer holds all that a client needs, where a segment holds as
// much, and what older ends put in a segment.
const TLSSegment = 1400

// helloMost is how long a hello is at the most.
const helloMost = 2 * TLSSegment

// SegClient is a client's side of one handshake over segments.
type SegClient struct {
	psk    []byte
	hi     *crypto.HybridInitiator
	ch     *ClientHello
	x25519 []byte
	hello  [][]byte // the hello in as many pieces as have to begin a segment, the same whenever they are sent
	suite  uint16   // the server's, once its answer has come
}

// StartTLSSegments makes the client's handshake o describes and returns it with
// the hello, which Hello gives again: in one piece, or in its segments for a server
// up to 312.25 (Opening.OneKey). What of o is QUIC's alone has no part in it, and
// nothing goes behind the hello of a browser that has been to the site before
// (Opening.Returns) until the answer is there.
func StartTLSSegments(tmpl *Template, o Opening) (*SegClient, [][]byte, error) {
	hi, record, ch, x, err := buildTLSHello(tmpl, o)
	if err != nil {
		return nil, nil, err
	}
	c := &SegClient{psk: o.PSK, hi: hi, ch: ch, x25519: x}
	if !o.OneKey {
		c.hello = [][]byte{record}
		return c, c.Hello(), nil
	}
	if len(record) > TLSSegment+4 && binary.BigEndian.Uint32(record[TLSSegment:]) == 0 {
		return StartTLSSegments(tmpl, o) // such a server takes a second segment that begins so for something else
	}
	for len(record) > 0 {
		n := min(len(record), TLSSegment)
		c.hello = append(c.hello, record[:n])
		record = record[n:]
	}
	return c, c.Hello(), nil
}

// Hello is the hello: to send first, and again when no answer has come.
func (c *SegClient) Hello() [][]byte { return slices.Clone(c.hello) }

// Receive takes one segment from the server. It returns the session when the
// segment is the first of an answer whose reply authenticates; nil and no error
// for any other, which is ignored: a later segment of the answer, a stray, a
// forgery. An error is an answer that authenticated and says no.
func (c *SegClient) Receive(seg []byte) (*crypto.Session, error) {
	seg = seg[:min(len(seg), TLSSegment)] // the next may have been joined to it
	typ, body, rest, ok := cutRecord(seg)
	if !ok || typ != recHandshake {
		return nil, nil
	}
	sh, n, err := ParseServerHello(body)
	if err != nil || n != len(body) || CheckServerHello(c.ch, sh) != nil {
		return nil, nil
	}
	ks, ok := sh.ServerKeyShare()
	if !ok || ks.Group != GroupX25519MLKEM768 || len(ks.Key) != hybridServerShareLen {
		return nil, nil
	}
	ct, ephS := ks.Key[:crypto.HybridKEMCipherSize], ks.Key[crypto.HybridKEMCipherSize:]
	// The records after the ServerHello, as far as the segment goes: the reply
	// is at the front of the first that has room for it here.
	for len(rest) > recHeaderLen {
		typ, size := rest[0], int(rest[3])<<8|int(rest[4])
		if rest[1] != 3 || size == 0 {
			return nil, nil
		}
		body := rest[recHeaderLen:min(len(rest), recHeaderLen+size)]
		rest = rest[recHeaderLen+len(body):]
		if typ != recApplicationData || len(body) < tlsReplyMin {
			continue
		}
		sess, err := c.hi.Finish(&crypto.HybridReply{X25519: ephS, KEMCipher: ct, Nonce: body[:echNonceLen], Sealed: body[echNonceLen:]})
		if err == nil {
			c.suite = sh.Suite
			return sess, nil
		}
		if !errors.Is(err, crypto.ErrAuth) && !errors.Is(err, crypto.ErrShort) {
			return nil, err // it authenticated, and says no
		}
	}
	return nil, nil
}

// Finished is the segment a client sends when it has the server's answer: a
// ChangeCipherSpec, and a record of the size a Finished has under the server's
// suite. The server needs neither.
func (c *SegClient) Finished() ([]byte, error) {
	fin := make([]byte, tlsFinishedLen(c.suite))
	if _, err := rand.Read(fin); err != nil {
		return nil, err
	}
	out := appendRecord(nil, recChangeCipherSpec, 0x0303, []byte{1})
	return appendRecord(out, recApplicationData, 0x0303, fin), nil
}

// cutRecord takes the record that begins b, if it is all there.
func cutRecord(b []byte) (typ byte, body, rest []byte, ok bool) {
	if len(b) < recHeaderLen || b[1] != 3 {
		return 0, nil, nil, false
	}
	size := int(b[3])<<8 | int(b[4])
	if size == 0 || recHeaderLen+size > len(b) {
		return 0, nil, nil, false
	}
	return b[0], b[recHeaderLen : recHeaderLen+size], b[recHeaderLen+size:], true
}

// buildTLSHello makes the hello record of a client's handshake over TCP, with
// the handshake's keys in it and the sealed init in its placeholder.
func buildTLSHello(tmpl *Template, o Opening) (hi *crypto.HybridInitiator, record []byte, ch *ClientHello, x25519 []byte, err error) {
	if hi, err = crypto.NewHybridInitiator(o.PSK); err != nil {
		return nil, nil, nil, nil, err
	}
	if o.Path != nil {
		hi.ForPath(*o.Path)
	}
	if o.Caps != 0 {
		hi.Announce(o.Caps)
	}
	init, err := hi.Init(echPayloadLens[mrand.IntN(len(echPayloadLens))] - echNonceLen)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	alone, enc, err := shares(init.X25519, o.OneKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var random [32]byte
	sessionID, cfg := make([]byte, 32), make([]byte, 1)
	payload := append(append([]byte(nil), init.Nonce...), init.Sealed...)
	var ticket []byte
	if o.Returns {
		n, more := givenBefore(o.ServerName)
		if more > 0 {
			n -= 23
		}
		ticket = make([]byte, n)
	}
	for _, b := range [][]byte{random[:], sessionID, cfg, ticket} {
		if _, err := rand.Read(b); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	hello, err := tmpl.Build(Fill{
		Random:     random,
		SessionID:  sessionID,
		ServerName: o.ServerName,
		HybridKey:  append(append([]byte(nil), init.KEMKey...), init.X25519...),
		X25519Key:  alone,
		ECHPayload: echBody(cfg[0], enc, payload),
		Ticket:     ticket,
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if ch, _, err = ParseClientHello(hello); err != nil {
		return nil, nil, nil, nil, err
	}
	return hi, appendRecord(nil, recHandshake, 0x0301, hello), ch, init.X25519, nil
}

// answerTLSSegments answers a hello record that holds a hybrid init under one of
// the server's passwords: the answer, in as many pieces as have to begin a segment
// where one is of so much at the most, the session and which password. ErrNotOurs is
// any other record; ErrRefusedKey a hello under a refused password.
func (s *Server) answerTLSSegments(record []byte, most int, refuse func(key int) bool) (segments [][]byte, sess *crypto.Session, key int, path *crypto.PathJoin, err error) {
	typ, body, rest, ok := cutRecord(record)
	if !ok || len(rest) != 0 || typ != recHandshake || len(body) < 4 || body[0] != 1 || 4+(int(body[1])<<16|int(body[2])<<8|int(body[3])) != len(body) {
		return nil, nil, 0, nil, ErrNotOurs
	}
	ch, _, err := ParseClientHello(body)
	if err != nil {
		return nil, nil, 0, nil, ErrNotOurs
	}
	init, suite, ok := hybridInitOf(ch)
	if !ok || len(ch.SessionID) != 32 {
		return nil, nil, 0, nil, ErrNotOurs
	}
	// The records after the ServerHello and the ChangeCipherSpec: the site's, if
	// the reply fits the first segment in one of them, else one of a drawn size.
	helloLen := recHeaderLen + 4 + 2 + 32 + 1 + 32 + 2 + 1 + 2 + 6 + 4 + 4 + hybridServerShareLen // a ServerHello record with the hybrid share
	_, returns := ch.Extension(ExtPreSharedKey)
	if returns {
		helloLen += ticketTaken
	}
	front := helloLen + recHeaderLen + 1
	most = max(min(most, TLSSegment), front+recHeaderLen+tlsReplyMin) // the reply is in the first
	sizes, at, room := []int{tlsFlightMin + mrand.IntN(tlsFlightMax-tlsFlightMin+1)}, 0, 0
	if returns { // no certificate, as captured: its extensions, and its Finished
		sizes = []int{tlsAgainMin + mrand.IntN(tlsAgainMax-tlsAgainMin+1), tlsFinishedLen(suite)}
	} else if shape, ok := s.tlsFlight(ch.ServerName()); ok {
		if isTLS13Suite(shape.Suite) && slices.Contains(ch.CipherSuites, shape.Suite) {
			suite = shape.Suite
		}
		off := front
		for i, n := range shape.Records {
			off += recHeaderLen
			if r := min(n, most-off); r >= tlsReplyMin {
				sizes, at, room = shape.Records, i, r
				break
			}
			off += n
		}
	}
	if room == 0 {
		room = min(sizes[0], most-front-recHeaderLen)
	}
	reply, sess, key, path, err := s.resp.AcceptHybridPath(init, -1, room-echNonceLen)
	if reply == nil {
		return nil, nil, 0, nil, fmt.Errorf("%w: %v", ErrNotOurs, err)
	}
	if refuse != nil && refuse(key) {
		return nil, nil, key, nil, ErrRefusedKey
	}
	refusal := err
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, nil, 0, nil, err
	}
	sh, err := BuildServerHello(ServerHelloFill{
		Random:      random,
		SessionID:   ch.SessionID,
		Suite:       suite,
		Group:       GroupX25519MLKEM768,
		KeyExchange: append(append([]byte(nil), reply.KEMCipher...), reply.X25519...),
		Ticket:      returns,
	})
	if err != nil {
		return nil, nil, 0, nil, err
	}
	stream := appendRecord(nil, recHandshake, 0x0303, sh)
	if len(stream) != helloLen {
		return nil, nil, 0, nil, errors.New("mimic: the ServerHello record is not the length the answer was laid out for")
	}
	stream = appendRecord(stream, recChangeCipherSpec, 0x0303, []byte{1})
	for i, n := range sizes {
		body := make([]byte, n)
		if _, err := rand.Read(body); err != nil {
			return nil, nil, 0, nil, err
		}
		if i == at {
			copy(body, reply.Nonce)
			copy(body[echNonceLen:], reply.Sealed)
		}
		stream = appendRecord(stream, recApplicationData, 0x0303, body)
	}
	segments = [][]byte{stream}
	if whole := sess != nil && sess.PeerAnnounced(crypto.CapAnyCut) && most == TLSSegment; !whole && len(stream) > most {
		segments = [][]byte{stream[:most], stream[most:]} // the first is to come by itself
	}
	if refusal != nil {
		return segments, nil, key, nil, refusal
	}
	return segments, sess, key, path, nil
}

// SegVerdict is what became of a segment offered to a SegAcceptor.
type SegVerdict int

const (
	SegWait     SegVerdict = iota // part of a hello, perhaps: more is needed
	SegAnswered                   // it completed a hello of ours: Out is the answer, Session the session
	SegRepeat                     // of a hello answered before: Out is the answer again, or nothing if it went out a moment ago
	SegRefused                    // a hello under a password that is not answered
	SegNotOurs                    // no client's connection begins so
	SegFalse                      // nor goes on so behind an answered hello: Out is what a server says to it, and ends
)

// SegFrom is where a segment came from.
type SegFrom struct {
	Addr netip.AddrPort
	At   int // how much its connection had brought ahead of it, -1 where that is not known
	Most int // as much as a segment to there holds, 0 where that is not known
}

// SegOffered is what a SegAcceptor says of a segment.
type SegOffered struct {
	Verdict SegVerdict
	Out     [][]byte
	Session *crypto.Session
	Path    *crypto.PathJoin // the hello opens a further path of a session: there is no session to adopt
	Key     int
	Name    string // the site a session's handshake asked for
	Err     error  // the refusal an answer carries, for a log
}

// SegAcceptor gathers the segments of a hello from each address and answers it. A
// hello's first segment says how long the hello is; the rest is what follows it in
// its connection, or, up to 312.25 and where that is not known, a segment of the
// right length. A client begins its connection with a hello, and what does not is no
// client's. It is safe for concurrent use.
type SegAcceptor struct {
	srv    *Server
	now    func() time.Time
	Refuse func(key int) bool // as an Acceptor's

	mu      sync.Mutex
	flights map[netip.AddrPort]*segFlight
	old     due.Timer
}

type segFlight struct {
	born   time.Time
	head   segPart   // what a hello begins with, as far as it is there without a gap
	others []segPart // segments that came without one, or behind a gap
	answer [][]byte
	sentAt time.Time
	hello  []byte // the hello that was answered
}

type segPart struct {
	at int // SegFrom.At
	b  []byte
}

// NewSegAcceptor makes the front of srv for a wire of segments. now is the clock;
// nil is time.Now.
func NewSegAcceptor(srv *Server, now func() time.Time) *SegAcceptor {
	if now == nil {
		now = time.Now
	}
	return &SegAcceptor{srv: srv, now: now, flights: make(map[netip.AddrPort]*segFlight)}
}

// Offer takes a segment that is no data packet of a session and says what
// became of it.
func (a *SegAcceptor) Offer(from SegFrom, seg []byte) SegOffered {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.flights[from.Addr]
	if f != nil && (now.Sub(f.born) > acceptorRemember || from.At == 0 && f.answer != nil && !bytes.HasPrefix(f.hello, seg)) {
		delete(a.flights, from.Addr) // old, or of the connection before this
		f = nil
	}
	if f == nil {
		if len(a.flights) >= acceptorMaxFlights {
			for addr, old := range a.flights {
				if now.Sub(old.born) > acceptorRemember {
					delete(a.flights, addr)
				}
			}
			if len(a.flights) >= acceptorMaxFlights {
				return SegOffered{Verdict: SegWait}
			}
		}
		f = &segFlight{born: now}
		a.flights[from.Addr] = f
		a.old.In(acceptorRemember, a.Sweep)
	}
	if f.answer != nil {
		// The hello again, or the rest of the client's handshake: the answer goes
		// out again for the first, when it has not just gone.
		again := isHelloHead(seg) && bytes.HasPrefix(f.hello, seg)
		switch {
		case !again && !bytes.Contains(f.hello, seg) && !isFinished(seg):
			no := make([]byte, tlsAlertLen)
			_, _ = rand.Read(no)
			return SegOffered{Verdict: SegFalse, Out: [][]byte{appendRecord(nil, recApplicationData, 0x0303, no)}}
		case !again || now.Sub(f.sentAt) < segResendGap:
			return SegOffered{Verdict: SegRepeat}
		}
		f.sentAt = now
		return SegOffered{Verdict: SegRepeat, Out: f.answer}
	}
	record, ours := f.gather(from.At, seg)
	if ours && record == nil {
		return SegOffered{Verdict: SegWait}
	}
	var segments [][]byte
	var sess *crypto.Session
	var path *crypto.PathJoin
	key, err := 0, ErrNotOurs
	if ours {
		most := from.Most
		if most <= 0 {
			most = TLSSegment
		}
		segments, sess, key, path, err = a.srv.answerTLSSegments(record, most, a.Refuse)
	}
	switch {
	case errors.Is(err, ErrRefusedKey):
		delete(a.flights, from.Addr)
		return SegOffered{Verdict: SegRefused, Key: key}
	case segments == nil:
		delete(a.flights, from.Addr)
		return SegOffered{Verdict: SegNotOurs, Err: err}
	}
	f.head, f.others = segPart{}, nil
	f.answer, f.hello, f.sentAt = segments, record, now
	return SegOffered{Verdict: SegAnswered, Out: segments, Session: sess, Path: path, Key: key, Name: askedName(record[recHeaderLen:]), Err: err}
}

// gather puts a segment to those that came, and is the hello's record once it is whole. It is not ours when a connection
// begins with something else, and when what begins it is too long.
func (f *segFlight) gather(at int, seg []byte) (record []byte, ours bool) {
	switch {
	case isHelloHead(seg):
		if at < 0 || at != f.head.at || len(seg) > len(f.head.b) { // or it is there already
			f.head = segPart{at, bytes.Clone(seg)}
		}
	case at == 0:
		return nil, false
	case len(f.others) < segOthers:
		f.others = append(f.others, segPart{at, bytes.Clone(seg)})
	}
	if f.head.b == nil {
		return nil, true
	}
	whole := recHeaderLen + int(binary.BigEndian.Uint16(f.head.b[3:]))
	if len(f.head.b) > whole || whole > helloMost {
		return nil, false
	}
	for more := true; more && f.head.at >= 0; {
		more = false
		f.others = slices.DeleteFunc(f.others, func(o segPart) bool {
			known := f.head.at + len(f.head.b) - o.at // how much of it is there already
			if o.at < f.head.at || known < 0 {
				return false
			}
			if rest := o.b[min(known, len(o.b)):]; len(rest) > 0 {
				f.head.b = append(f.head.b, rest[:min(len(rest), whole-len(f.head.b))]...)
				more = true
			}
			return true
		})
	}
	if len(f.head.b) == whole {
		return f.head.b, true
	}
	for _, o := range f.others {
		if len(o.b) == whole-len(f.head.b) {
			return slices.Concat(f.head.b, o.b), true
		}
	}
	return nil, true
}

const (
	segOthers    = 4                    // how many segments are kept behind a gap
	segResendGap = 5 * time.Millisecond // a hello again that comes sooner than this after the answer came with the one before
)

// isFinished reports whether a segment is what a client sends when it has its answer (SegClient.Finished).
func isFinished(seg []byte) bool {
	typ, body, rest, ok := cutRecord(seg)
	if !ok || typ != recChangeCipherSpec || len(body) != 1 {
		return false
	}
	typ, body, rest, ok = cutRecord(rest)
	return ok && len(rest) == 0 && typ == recApplicationData && (len(body) == tlsFinishedLen(SuiteAES128GCMSHA256) || len(body) == tlsFinishedLen(SuiteAES256GCMSHA384))
}

// isHelloHead reports whether a segment begins as a hello's record does.
func isHelloHead(seg []byte) bool {
	return len(seg) >= recHeaderLen+4 && seg[0] == recHandshake && seg[1] == 3 && seg[2] <= 3 && seg[recHeaderLen] == 1
}

// Sweep forgets the hellos that are old. The SegAcceptor does it by itself, when
// the first of them is.
func (a *SegAcceptor) Sweep() {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	first := acceptorRemember // until the first of those left is
	for addr, f := range a.flights {
		if left := acceptorRemember - now.Sub(f.born); left > 0 {
			first = min(first, left)
		} else {
			delete(a.flights, addr)
		}
	}
	if len(a.flights) > 0 {
		a.old.In(first, a.Sweep)
	}
}

// RecordOverhead is what a RecordShaper adds to a data packet, either way: a
// record's header.
const RecordOverhead = recHeaderLen

// RecordShaper gives data packets the form of TLS application-data records, one
// packet to a record, for a wire of segments: the record's header, then the
// packet with its session id and counter masked as a DataShaper masks them, so
// that after the header an observer sees bytes that look random.
type RecordShaper struct {
	hp    cipher.Block
	inner int // the bytes of a packet's header, which are masked
}

// NewRecordShaper makes the shaper for the password psk. The two ends' are the
// same.
func NewRecordShaper(psk []byte) *RecordShaper {
	k, err := hkdf.Expand(sha256.New, psk, "tsubasa tls record hp v1", 16)
	if err != nil {
		panic(err) // unreachable: 16 bytes is far below HKDF's limit
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		panic(err) // unreachable: 16 bytes is an AES key
	}
	return &RecordShaper{hp: b, inner: crypto.HeaderSize}
}

// Short is r for the packets of a session with short headers (crypto.Cap312).
func (r *RecordShaper) Short() *RecordShaper { return &RecordShaper{r.hp, crypto.ShortHeader} }

// Overhead is the bytes Wrap adds.
func (r *RecordShaper) Overhead() int { return RecordOverhead }

func (r *RecordShaper) mask(sample []byte) [aes.BlockSize]byte {
	var m [aes.BlockSize]byte
	r.hp.Encrypt(m[:], sample[:shortSample])
	return m
}

// Wrap returns pkt as it goes on the wire. pkt must be a data packet: its header
// and at least sixteen sealed bytes.
func (r *RecordShaper) Wrap(pkt []byte) []byte {
	return r.WrapIn(append(make([]byte, recHeaderLen, recHeaderLen+len(pkt)), pkt...), recHeaderLen)
}

// WrapIn is Wrap of the packet that begins at bytes into b, Overhead of them or more:
// the datagram is made there.
func (r *RecordShaper) WrapIn(b []byte, at int) []byte {
	pkt := b[at:]
	if len(pkt) < r.inner+shortSample {
		panic("mimic: a data packet shorter than its header and tag")
	}
	b = b[at-recHeaderLen:]
	b[0], b[1], b[2] = recApplicationData, 3, 3
	binary.BigEndian.PutUint16(b[3:], uint16(len(pkt)))
	r.turn(pkt)
	return b
}

// UnwrapIn returns the data packet a segment carries, where it lies: b is spent.
// ErrNotData for a segment that is not one application-data record of a packet's
// size.
func (r *RecordShaper) UnwrapIn(b []byte) ([]byte, error) {
	typ, body, rest, ok := cutRecord(b)
	if !ok || len(rest) != 0 || typ != recApplicationData || len(body) < r.inner+shortSample {
		return nil, ErrNotData
	}
	r.turn(body)
	return body, nil
}

// turn hides a data packet's header, or shows it again.
func (r *RecordShaper) turn(pkt []byte) {
	m := r.mask(pkt[r.inner:])
	for i := range r.inner {
		pkt[i] ^= m[i]
	}
}

// PeekSID is the session id of a segment's data packet, without unwrapping the
// rest.
func (r *RecordShaper) PeekSID(b []byte) (sid uint32, ok bool) {
	typ, body, rest, ok := cutRecord(b)
	if !ok || len(rest) != 0 || typ != recApplicationData || len(body) < r.inner+shortSample {
		return 0, false
	}
	m := r.mask(body[r.inner:])
	return binary.BigEndian.Uint32(body) ^ binary.BigEndian.Uint32(m[:]), true
}

var _ = subtle.ConstantTimeCompare // the shaper compares nothing: a record's session id is checked by what opens it
