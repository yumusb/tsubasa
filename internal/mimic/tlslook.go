// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// The hybrid handshake over TCP, in the form of a browser's TLS 1.3 handshake.
//
// The client sends one record: a ClientHello from the template of Chrome's
// hello over TCP, with the hybrid keys in its key shares and the sealed init in
// the payload of its encrypted_client_hello extension, exactly as over QUIC.
// The server answers as a TLS 1.3 server does on the wire: a ServerHello record
// (its key share the ML-KEM ciphertext and its X25519 key), a ChangeCipherSpec
// record, and an application-data record, which is where a server's encrypted
// extensions, certificate and Finished would be and here holds the sealed reply.
// The client answers that with a ChangeCipherSpec record and an application-data
// record of the size of a Finished, and from then on each side sends
// application-data records.
//
// What the records after the handshake carry is the tunnel's byte stream under
// a stream cipher keyed from the password and the two ephemeral keys. Like the
// obfuscation, that cipher hides structure from those without the password and
// authenticates nothing: every packet inside is sealed already.
//
// TCP loses nothing, so there is no flight to repeat. A connection that does
// not open with a hello of ours is not answered here at all: the caller carries
// it, from its first byte, to a real site (SpliceTCP).

const (
	recChangeCipherSpec = 20
	recHandshake        = 22
	recApplicationData  = 23

	recHeaderLen = 5
	// recMaxPlain is the most a record may carry in TLS 1.3, and so the most this
	// writes; recMaxCipher is the most a peer may send.
	recMaxPlain  = 1 << 14
	recMaxCipher = 1<<14 + 256

	// A server's encrypted flight is its extensions, certificate chain,
	// signature and Finished: a few kilobytes, the size depending on the
	// certificate, in one record or in several. A server that has not been told
	// its site's (SetTLSFlights) sends one record of a size drawn from this range.
	tlsFlightMin = 2400
	tlsFlightMax = 4400

	// tlsReplyMin is the smallest record that can hold the sealed reply, and
	// tlsFlightRecords the most records of a server's flight a client looks
	// through for it.
	tlsReplyMin      = echNonceLen + crypto.HybridReplyMin
	tlsFlightRecords = 8
)

// tlsFinishedLen is a client's Finished as a TLS 1.3 record under a suite: the
// message (four bytes and a hash), its content type and the tag.
func tlsFinishedLen(suite uint16) int {
	if suite == SuiteAES256GCMSHA384 {
		return 4 + 48 + 1 + 16
	}
	return 4 + 32 + 1 + 16
}

// TLSFlight is the shape of a server's answer over TCP: the cipher suite its
// ServerHello names and the sizes of the application-data records that follow.
// A server takes its look's site's (ProbeSiteTLS), so that its answers measure
// what that site's do.
type TLSFlight struct {
	Suite   uint16
	Records []int
}

// SetTLSFlights gives the server the shapes its answers over TCP take from now
// on: each answer takes one of them, drawn. A site's own answers differ by a
// byte or two from one connection to the next (a signature's length does), so a
// server that has seen several of them answers as variously.
func (s *Server) SetTLSFlights(fs []TLSFlight) {
	own := make([]TLSFlight, len(fs))
	for i, f := range fs {
		own[i] = TLSFlight{Suite: f.Suite, Records: append([]int(nil), f.Records...)}
	}
	s.tlsFlights.Store(&own)
}

// ErrRefusedKey is a hello that authenticates under a password the server has
// been told to refuse.
var ErrRefusedKey = errors.New("mimic: a handshake under a refused key")

// tlsStreams are the two directions' stream ciphers of a connection.
func tlsStreams(psk, ephC, ephS []byte) (c2s, s2c cipher.Stream, err error) {
	one := func(label string) (cipher.Stream, error) {
		k, err := hkdf.Expand(sha256.New, psk, label+string(ephC)+string(ephS), 32)
		if err != nil {
			return nil, err
		}
		b, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		return cipher.NewCTR(b, make([]byte, aes.BlockSize)), nil
	}
	if c2s, err = one("tsubasa tls stream c2s|"); err != nil {
		return nil, nil, err
	}
	s2c, err = one("tsubasa tls stream s2c|")
	return c2s, s2c, err
}

// TLSConn is a connection after the handshake: what is written to it goes out
// as application-data records and what is read comes from them. One reader and
// one writer may use it at the same time.
//
// A Write does not wait for the network. What is written goes into a short
// queue, and a record takes whatever the queue holds when the one before it has
// gone out, up to a record's limit: a tunnel that writes a packet at a time
// sends a record for each while the connection keeps up, and records of many
// packets when it does not, which is when a stream of bulk data has the large
// records TLS gives it. Nothing waits for more to come. An error from the
// network is returned by the Write after the one it struck.
type TLSConn struct {
	net.Conn
	rmu    sync.Mutex
	in     cipher.Stream
	remain int // bytes of the record being read that have not been read yet
	skip   int // application-data records still to discard: a client's Finished

	wmu      sync.Mutex
	wwake    *sync.Cond    // signalled when the queue shrinks, empties or fails
	out      cipher.Stream // advanced only by the one flusher, in the stream's order
	pend     []byte        // the queue: stream bytes not yet in a record, from poff on
	poff     int
	flushing bool // a flusher is at work
	werr     error
	wbuf     []byte // the flusher's record
}

// tlsPendMax is how much may wait in the queue before a Write waits too: one
// record's worth, so that a writer is held back by the network nearly as closely
// as it was when each Write went straight to it.
const tlsPendMax = recMaxPlain

func newTLSConn(conn net.Conn, in, out cipher.Stream, skip int) *TLSConn {
	c := &TLSConn{Conn: conn, in: in, out: out, skip: skip}
	c.wwake = sync.NewCond(&c.wmu)
	return c
}

// readRecord reads one record's header and body from r. Every byte read is
// appended to *seen when seen is not nil.
func readRecord(r io.Reader, limit int, seen *[]byte) (typ byte, body []byte, err error) {
	var hdr [recHeaderLen]byte
	n, err := io.ReadFull(r, hdr[:])
	if seen != nil {
		*seen = append(*seen, hdr[:n]...)
	}
	if err != nil {
		return 0, nil, err
	}
	size := int(binary.BigEndian.Uint16(hdr[3:]))
	if hdr[1] != 3 || size == 0 || size > limit {
		return 0, nil, fmt.Errorf("mimic: a record of type %d, version %#x and %d bytes", hdr[0], hdr[1:3], size)
	}
	body = make([]byte, size)
	n, err = io.ReadFull(r, body)
	if seen != nil {
		*seen = append(*seen, body[:n]...)
	}
	return hdr[0], body, err
}

func appendRecord(b []byte, typ byte, version uint16, body []byte) []byte {
	b = append(b, typ, byte(version>>8), byte(version), byte(len(body)>>8), byte(len(body)))
	return append(b, body...)
}

// Read gives the stream's bytes as they arrive, not a record at a time: the
// cipher is a stream's, so a byte can be read as soon as it is there, and a
// packet at the front of a large record is not kept waiting for the record's
// end. A record's size is then only what the wire shows.
func (c *TLSConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for c.remain == 0 {
		var hdr [recHeaderLen]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		size := int(binary.BigEndian.Uint16(hdr[3:]))
		if hdr[1] != 3 || size == 0 { // its size bounds nothing here: no record is held whole
			return 0, fmt.Errorf("mimic: a record of type %d, version %#x and %d bytes", hdr[0], hdr[1:3], size)
		}
		switch {
		case hdr[0] == recChangeCipherSpec, hdr[0] == recApplicationData && c.skip > 0:
			// A ChangeCipherSpec means nothing in TLS 1.3 and is sent for old
			// middleboxes' sake; a client's Finished is there to be seen.
			if hdr[0] == recApplicationData {
				c.skip--
			}
			if _, err := io.CopyN(io.Discard, c.Conn, int64(size)); err != nil {
				return 0, err
			}
		case hdr[0] != recApplicationData:
			return 0, fmt.Errorf("mimic: a record of type %d after the handshake", hdr[0])
		default:
			c.remain = size
		}
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := c.Conn.Read(p[:min(len(p), c.remain)])
	c.in.XORKeyStream(p[:n], p[:n])
	c.remain -= n
	if n > 0 {
		err = nil // what was read is given first; the error comes with the next Read
	}
	return n, err
}

func (c *TLSConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for c.werr == nil && len(c.pend)-c.poff >= tlsPendMax {
		c.wwake.Wait()
	}
	if c.werr != nil {
		return 0, c.werr
	}
	if c.poff > 0 && len(c.pend)+len(p) > cap(c.pend) { // make room at the front before growing
		c.pend = c.pend[:copy(c.pend, c.pend[c.poff:])]
		c.poff = 0
	}
	c.pend = append(c.pend, p...)
	if !c.flushing {
		c.flushing = true
		go c.flush()
	}
	return len(p), nil
}

// flush sends the queue as records until it is empty, then ends: there is one
// at a time, started by the Write that finds none.
func (c *TLSConn) flush() {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for c.werr == nil && c.poff < len(c.pend) {
		chunk := c.pend[c.poff:min(len(c.pend), c.poff+recMaxPlain)]
		c.wbuf = append(c.wbuf[:0], recApplicationData, 3, 3, byte(len(chunk)>>8), byte(len(chunk)))
		c.wbuf = append(c.wbuf, chunk...)
		c.out.XORKeyStream(c.wbuf[recHeaderLen:], c.wbuf[recHeaderLen:])
		if c.poff += len(chunk); c.poff == len(c.pend) {
			c.pend, c.poff = c.pend[:0], 0
		}
		c.wwake.Broadcast() // the queue has room again while this record is on its way
		c.wmu.Unlock()
		_, err := c.Conn.Write(c.wbuf)
		c.wmu.Lock()
		if err != nil {
			c.werr = err
		}
		c.wwake.Broadcast()
	}
	c.flushing = false
	c.wwake.Broadcast()
}

// Flush waits until everything written has been handed to the network, or the
// network has refused it.
func (c *TLSConn) Flush() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for c.werr == nil && (c.flushing || c.poff < len(c.pend)) {
		c.wwake.Wait()
	}
	return c.werr
}

// hybridInitOf reads the hybrid init a ClientHello carries and the cipher suite
// a server answers it with. ok is false for a hello that is not one of this
// build's: no hybrid key share beside an X25519 one with the same key, or a
// placeholder of a length a browser's never has.
func hybridInitOf(ch *ClientHello) (init *crypto.HybridInit, suite uint16, ok bool) {
	if _, ok := ChooseGroup(ch); !ok {
		return nil, 0, false
	}
	if suite, ok = ChooseSuite(ch.CipherSuites); !ok {
		return nil, 0, false
	}
	ech, _ := ch.Extension(ExtEncryptedClientHello)
	payload, err := parseECHBody(ech)
	if err != nil || !isECHPayloadLen(len(payload)) {
		return nil, 0, false
	}
	share, _ := hybridShareOf(ch) // ChooseGroup found it
	x, ok := x25519ShareOf(ch)
	if !ok || !bytes.Equal(x, share[crypto.HybridKEMKeySize:]) {
		return nil, 0, false
	}
	return &crypto.HybridInit{
		X25519: x,
		KEMKey: share[:crypto.HybridKEMKeySize],
		Nonce:  payload[:echNonceLen],
		Sealed: payload[echNonceLen:],
	}, suite, true
}

// TLSClientHandshake opens a session over conn for the password psk, as a
// browser opens a TLS connection to serverName. It returns the connection to
// carry the session's stream on. The caller bounds it in time with conn's
// deadline.
func TLSClientHandshake(conn net.Conn, tmpl *Template, psk []byte, serverName string) (*TLSConn, *crypto.Session, error) {
	hi, err := crypto.NewHybridInitiator(psk)
	if err != nil {
		return nil, nil, err
	}
	init, err := hi.Init(echPayloadLens[mrand.IntN(len(echPayloadLens))] - echNonceLen)
	if err != nil {
		return nil, nil, err
	}
	var random [32]byte
	sessionID, enc, cfg := make([]byte, 32), make([]byte, 32), make([]byte, 1)
	for _, b := range [][]byte{random[:], sessionID, enc, cfg} {
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
	}
	hello, err := tmpl.Build(Fill{
		Random:     random,
		SessionID:  sessionID,
		ServerName: serverName,
		HybridKey:  append(append([]byte(nil), init.KEMKey...), init.X25519...),
		X25519Key:  init.X25519,
		ECHPayload: echBody(cfg[0], enc, append(append([]byte(nil), init.Nonce...), init.Sealed...)),
	})
	if err != nil {
		return nil, nil, err
	}
	ch, _, err := ParseClientHello(hello)
	if err != nil {
		return nil, nil, err
	}
	if _, err := conn.Write(appendRecord(nil, recHandshake, 0x0301, hello)); err != nil {
		return nil, nil, err
	}

	typ, body, err := readRecord(conn, recMaxCipher, nil)
	if err != nil {
		return nil, nil, err
	}
	if typ != recHandshake {
		return nil, nil, fmt.Errorf("mimic: the server's first record is of type %d", typ)
	}
	sh, n, err := ParseServerHello(body)
	if err != nil || n != len(body) {
		return nil, nil, errors.New("mimic: the server's first record is not a ServerHello")
	}
	if err := CheckServerHello(ch, sh); err != nil {
		return nil, nil, err
	}
	ks, ok := sh.ServerKeyShare()
	if !ok || ks.Group != GroupX25519MLKEM768 || len(ks.Key) != hybridServerShareLen {
		return nil, nil, errors.New("mimic: the ServerHello has no hybrid key share")
	}
	ct, ephS := ks.Key[:crypto.HybridKEMCipherSize], ks.Key[crypto.HybridKEMCipherSize:]
	// The reply is in one of the first application-data records of the server's
	// flight: the first that is large enough and authenticates. A server that is
	// not ours, or has not our password, is a real TLS server here (ours carries
	// what it does not answer to one): none of its records authenticates.
	var sess *crypto.Session
	for seen := 0; sess == nil; {
		if typ, body, err = readRecord(conn, recMaxCipher, nil); err != nil {
			if seen > 0 { // the server's flight is over, and it waits for a Finished: a real server
				return nil, nil, fmt.Errorf("%w: no reply among the server's %d records (%v)", crypto.ErrAuth, seen, err)
			}
			return nil, nil, err
		}
		if typ == recChangeCipherSpec {
			continue
		}
		if seen++; typ != recApplicationData || seen > tlsFlightRecords {
			return nil, nil, fmt.Errorf("%w: no reply among the server's first records", crypto.ErrAuth)
		}
		if len(body) < tlsReplyMin {
			continue
		}
		sess, err = hi.Finish(&crypto.HybridReply{X25519: ephS, KEMCipher: ct, Nonce: body[:echNonceLen], Sealed: body[echNonceLen:]})
		if err != nil && !errors.Is(err, crypto.ErrAuth) {
			return nil, nil, err // it authenticated, and says no
		}
	}
	c2s, s2c, err := tlsStreams(psk, init.X25519, ephS)
	if err != nil {
		return nil, nil, err
	}
	// What a client sends when it has the server's flight: ChangeCipherSpec, and
	// its Finished, which here is that many random bytes.
	fin := make([]byte, tlsFinishedLen(sh.Suite))
	if _, err := rand.Read(fin); err != nil {
		return nil, nil, err
	}
	out := appendRecord(nil, recChangeCipherSpec, 0x0303, []byte{1})
	if _, err := conn.Write(appendRecord(out, recApplicationData, 0x0303, fin)); err != nil {
		return nil, nil, err
	}
	return newTLSConn(conn, s2c, c2s, 0), sess, nil
}

// AcceptTLS reads the opening of a TCP connection and, if it is a hello with a
// hybrid init that authenticates under one of the server's passwords, answers
// it and returns the connection to carry the session's stream on, the session
// and which password it was.
//
// Any other opening is ErrNotOurs (wrapping the reason), with nothing written
// to conn: seen is then every byte read from it, for the caller to carry to the
// real site ahead of the rest. A hello that authenticates and cannot be served
// (no protocol version in common) is answered, so that the client can say why,
// and returned as its error with no session. A hello under a password that
// refuse (if not nil) says is refused is not answered either: it is
// ErrRefusedKey, with key and seen set, and the caller carries it to the site as
// it would a stranger's. The caller bounds the reading in time with conn's
// deadline.
//
// The answer takes a shape the server was given (SetTLSFlights): the reply
// goes in the first record large enough for it, the records before it are
// random bytes, and those after it are part of the stream already, filled by
// junk, which returns n bytes of stream that the reader of it will discard. With
// no junk the answer ends at the reply.
func (s *Server) AcceptTLS(conn net.Conn, refuse func(key int) bool, junk func(n int) []byte) (tc *TLSConn, sess *crypto.Session, key int, seen []byte, err error) {
	notOurs := func(why any) (*TLSConn, *crypto.Session, int, []byte, error) {
		return nil, nil, 0, seen, fmt.Errorf("%w: %v", ErrNotOurs, why)
	}
	// A browser's hello is one record of under 2 KiB.
	typ, body, err := readRecord(conn, recHeaderLen+maxHello, &seen)
	if err != nil {
		return notOurs(err)
	}
	if typ != recHandshake || len(body) < 4 || body[0] != 1 || 4+(int(body[1])<<16|int(body[2])<<8|int(body[3])) != len(body) {
		return notOurs("the first record is not one ClientHello")
	}
	ch, _, err := ParseClientHello(body)
	if err != nil {
		return notOurs(err)
	}
	init, suite, ok := hybridInitOf(ch)
	if !ok || len(ch.SessionID) != 32 {
		return notOurs("no hybrid init in the hello")
	}
	sizes, at := []int{tlsFlightMin + mrand.IntN(tlsFlightMax-tlsFlightMin+1)}, 0
	if shapes := s.tlsFlights.Load(); shapes != nil && len(*shapes) > 0 {
		shape := (*shapes)[mrand.IntN(len(*shapes))]
		if isTLS13Suite(shape.Suite) && slices.Contains(ch.CipherSuites, shape.Suite) {
			suite = shape.Suite
		}
		if i := slices.IndexFunc(shape.Records, func(n int) bool { return n >= tlsReplyMin && n <= recMaxCipher }); i >= 0 {
			sizes, at = shape.Records, i
		}
	}
	reply, sess, key, err := s.resp.AcceptHybrid(init, -1, sizes[at]-echNonceLen)
	if reply == nil {
		return notOurs(err)
	}
	if refuse != nil && refuse(key) {
		return nil, nil, key, seen, ErrRefusedKey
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
	})
	if err != nil {
		return nil, nil, 0, nil, err
	}
	out := appendRecord(nil, recHandshake, 0x0303, sh)
	out = appendRecord(out, recChangeCipherSpec, 0x0303, []byte{1})
	for _, n := range sizes[:at] {
		filler := make([]byte, n)
		if _, err := rand.Read(filler); err != nil {
			return nil, nil, 0, nil, err
		}
		out = appendRecord(out, recApplicationData, 0x0303, filler)
	}
	out = appendRecord(out, recApplicationData, 0x0303, append(append([]byte(nil), reply.Nonce...), reply.Sealed...))
	if refusal != nil {
		_, _ = conn.Write(out)
		return nil, nil, key, nil, refusal
	}
	c2s, s2c, err := tlsStreams(s.key(key), init.X25519, reply.X25519)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	// The rest of the flight is the beginning of the stream.
	for _, n := range sizes[at+1:] {
		if junk == nil {
			break
		}
		body := junk(n)
		if len(body) != n || n > recMaxPlain {
			break
		}
		s2c.XORKeyStream(body, body)
		out = appendRecord(out, recApplicationData, 0x0303, body)
	}
	if _, err := conn.Write(out); err != nil {
		return nil, nil, 0, nil, err
	}
	return newTLSConn(conn, c2s, s2c, 1), sess, key, nil, nil
}

// SpliceTCP carries a connection that is not ours to the real site: head, the
// bytes already read from conn, then everything either end sends, until one of
// them closes or neither has sent anything for idle. Both connections are
// closed when it returns.
func SpliceTCP(conn net.Conn, head []byte, site net.Conn, idle time.Duration) {
	defer conn.Close()
	defer site.Close()
	if len(head) > 0 {
		_ = site.SetWriteDeadline(time.Now().Add(idle))
		if _, err := site.Write(head); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idle))
			n, err := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		// One direction is over: let the other finish what it is sending, as a
		// half-closed TCP connection does, and no longer.
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(site, conn)
	go pipe(conn, site)
	<-done
	<-done
}
