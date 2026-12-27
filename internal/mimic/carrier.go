// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// The hybrid handshake carried in a browser-shaped flight, on a path that loses datagrams.
//
// The client's flight is a ClientHello built from the template, in Initial packets. Its hybrid
// key share is the ML-KEM-768 key and the X25519 one, and its encrypted_client_hello extension,
// of a form and length that a browser's placeholder takes, carries the sealed init. The server
// answers with a ServerHello in an Initial packet, whose key share is the ciphertext and its
// X25519 key, and a Handshake packet that carries the sealed reply, header-protected under a key
// the two ends derive from the password and the ephemeral keys.
//
// It is carried as QUIC carries one over loss: a client that is not answered sends the same
// ClientHello again in new packets, a server that sees a flight again sends its answer again, and
// either end takes its datagrams in any order and any number of times.
//
// Only a flight that authenticates is answered. The caller decides what becomes of any other
// (ProbeRelay).

// Shape is what a handshake looks like on the wire.
type Shape struct {
	// Datagram is the size of every datagram of the handshake: 1250 bytes for the
	// browser this imitates, which is above the lengths the paths this is for are
	// known to drop.
	Datagram int
	// Filler is how many Handshake datagrams a server sends after the one that
	// carries its reply. They hold nothing and none is needed; a site's own first
	// flight is longer than two datagrams, and these make the answer as long.
	// Each is one more datagram the three-times limit must have room for.
	Filler int
}

// DefaultShape is the browser's datagram size and no filler: the shortest
// answer, which is the one a lossy path completes soonest.
var DefaultShape = Shape{Datagram: 1250}

// ErrNotOurs is a flight that this build does not answer: no hybrid share, no
// payload of a browser's size in the extension, or packets that do not parse as
// a flight at all. Nothing is sent back for it.
var ErrNotOurs = errors.New("mimic: the flight is not a hybrid handshake of this build")

// ErrIncomplete is a flight whose ClientHello has not all arrived yet.
var ErrIncomplete = errors.New("mimic: the flight's ClientHello is not complete yet")

// ErrNotLong is a packet whose long header is not the version 1 kind expected.
var ErrNotLong = errors.New("mimic: not a version 1 long-header packet of the expected type")

// echNonceLen is the length of the nonce that opens the ECH payload.
const echNonceLen = 12

// echPayloadLens are the lengths the payload of a browser's placeholder
// encrypted_client_hello takes: 32 times four to seven, and a tag. The capture
// has all four. A client draws one; a server takes any of them.
var echPayloadLens = [...]int{144, 176, 208, 240}

// maxHello bounds the ClientHello a server waits for: a browser's, with a
// post-quantum key share, is under 2 KiB.
const maxHello = 8 << 10

// echBody is an encrypted_client_hello extension in its outer form: HKDF-SHA256,
// AES-128-GCM, a configuration id, a 32-byte encapsulated key and the payload.
// A browser without an ECH configuration sends this shape with random bytes
// (GREASE); here the payload carries the sealed init.
func echBody(config byte, enc, payload []byte) []byte {
	b := []byte{0} // outer
	b = binary.BigEndian.AppendUint16(b, 0x0001)
	b = binary.BigEndian.AppendUint16(b, 0x0001)
	b = append(b, config)
	b = binary.BigEndian.AppendUint16(b, uint16(len(enc)))
	b = append(b, enc...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(payload)))
	return append(b, payload...)
}

// parseECHBody returns the payload of an outer encrypted_client_hello body.
func parseECHBody(b []byte) ([]byte, error) {
	r := reader{b: b}
	if r.u8() != 0 {
		return nil, ErrNotOurs
	}
	r.u16()
	r.u16()
	r.u8()
	r.vec16() // the encapsulated key
	payload := r.vec16()
	if r.bad || len(r.b) != 0 {
		return nil, ErrNotOurs
	}
	return payload, nil
}

// handshakeHP is the header-protection key of the Handshake packets. It is
// derived from the password and the two ephemeral keys, which both ends know
// once the ServerHello is read. It hides packet numbers from an observer who
// does not hold the password; it authenticates nothing.
func handshakeHP(psk, ephC, ephS []byte) (cipher.Block, error) {
	k, err := hkdf.Expand(sha256.New, psk, "tsubasa handshake hp|"+string(ephC)+string(ephS), 16)
	if err != nil {
		return nil, err
	}
	return aes.NewCipher(k)
}

// parseHandshakeHeader reads the version 1 long header that begins b, of a
// Handshake packet: its connection IDs, where its packet number begins and where
// the packet ends.
func parseHandshakeHeader(b []byte) (dcid, scid []byte, pnOff, end int, err error) {
	if len(b) < 7 || b[0]&0xf0 != 0xe0 || binary.BigEndian.Uint32(b[1:5]) != 1 {
		return nil, nil, 0, 0, ErrNotLong
	}
	p := 5
	if p >= len(b) {
		return nil, nil, 0, 0, ErrShortPacket
	}
	dl := int(b[p])
	p++
	if dl > 20 || dl > len(b)-p {
		return nil, nil, 0, 0, ErrShortPacket
	}
	dcid = b[p : p+dl]
	p += dl
	if p >= len(b) {
		return nil, nil, 0, 0, ErrShortPacket
	}
	sl := int(b[p])
	p++
	if sl > 20 || sl > len(b)-p {
		return nil, nil, 0, 0, ErrShortPacket
	}
	scid = b[p : p+sl]
	p += sl
	length, n := readVarint(b[p:])
	if n == 0 {
		return nil, nil, 0, 0, ErrShortPacket
	}
	p += n
	if length < 4+16 || length > uint64(len(b)-p) {
		return nil, nil, 0, 0, ErrShortPacket
	}
	return dcid, scid, p, p + int(length), nil
}

// handshakeHeaderLen is the bytes of a Handshake packet before its payload, for
// the given connection IDs, a two-byte length and a four-byte packet number.
func handshakeHeaderLen(dcid, scid []byte) int {
	return 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 2 + 4
}

// handshakePacket is one Handshake packet filling a datagram of size bytes: the
// long header, packet number pn, and payload, which must be the datagram's
// remainder. Its header is protected as QUIC protects one, under hp.
func handshakePacket(hp cipher.Block, dcid, scid []byte, pn uint32, payload []byte, size int) ([]byte, error) {
	hdr := handshakeHeaderLen(dcid, scid)
	if len(payload) != size-hdr || len(payload) < 16 {
		return nil, errors.New("mimic: a Handshake packet's payload must fill its datagram and hold a sample")
	}
	pkt := []byte{0xe3} // long header, Handshake, a four-byte packet number
	pkt = append(pkt, 0, 0, 0, 1, byte(len(dcid)))
	pkt = append(pkt, dcid...)
	pkt = append(pkt, byte(len(scid)))
	pkt = append(pkt, scid...)
	pkt = appendVarint(pkt, uint64(4+len(payload)), 2)
	pkt = binary.BigEndian.AppendUint32(pkt, pn)
	pkt = append(pkt, payload...)
	pnOff := hdr - 4
	mask := InitialKeys{hp: hp}.headerMask(pkt[pnOff+4 : pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	for k := 0; k < 4; k++ {
		pkt[pnOff+k] ^= mask[1+k]
	}
	return pkt, nil
}

// openHandshakePacket unprotects the header of the Handshake packet that is the
// whole of datagram d, under hp, and returns its packet number and payload. Under
// a key that is not the packet's the number comes out as noise, and the caller,
// who wants one number, sees that it is not it.
func openHandshakePacket(hp cipher.Block, d []byte) (pn uint32, payload []byte, err error) {
	_, _, pnOff, end, err := parseHandshakeHeader(d)
	if err != nil {
		return 0, nil, err
	}
	if end != len(d) || pnOff+20 > len(d) {
		return 0, nil, ErrShortPacket
	}
	mask := InitialKeys{hp: hp}.headerMask(d[pnOff+4 : pnOff+20])
	if (d[0]^(mask[0]&0x0f))&0x03 != 3 {
		return 0, nil, errors.New("mimic: a Handshake packet without a four-byte packet number")
	}
	var pnb [4]byte
	for k := range pnb {
		pnb[k] = d[pnOff+k] ^ mask[1+k]
	}
	return binary.BigEndian.Uint32(pnb[:]), d[pnOff+4 : end], nil
}

// hybridShareOf is the X25519MLKEM768 key share of a ClientHello, if it has one
// of the client's length.
func hybridShareOf(ch *ClientHello) ([]byte, bool) {
	for _, ks := range ch.KeyShares() {
		if ks.Group == GroupX25519MLKEM768 && len(ks.Key) == hybridClientShareLen {
			return ks.Key, true
		}
	}
	return nil, false
}

// x25519ShareOf is the standalone X25519 key share of a ClientHello, if it has one.
func x25519ShareOf(ch *ClientHello) ([]byte, bool) {
	for _, ks := range ch.KeyShares() {
		if ks.Group == GroupX25519 && len(ks.Key) == x25519ShareLen {
			return ks.Key, true
		}
	}
	return nil, false
}

// shares are the X25519 keys a hello has beside the one in its hybrid share: that of the share
// of X25519 alone, and that which the ECH placeholder names. A browser makes each of them anew.
// With oneKey the first is the hybrid share's own (Opening.OneKey).
func shares(hybrid []byte, oneKey bool) (alone, enc []byte, err error) {
	for _, k := range []*[]byte{&alone, &enc} {
		made, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		*k = made.PublicKey().Bytes()
	}
	if oneKey {
		alone = hybrid
	}
	return alone, enc, nil
}

// ClientHandshake is a client's side of one handshake, from its first flight
// until the server's answer has arrived.
type ClientHandshake struct {
	psk    []byte
	shape  Shape
	dcid   []byte // the Destination Connection ID the flight is keyed from
	token  []byte // what the site gave the last time, in every Initial packet
	back   bool   // there was such a time (Opening.Returns)
	hello  []byte // the ClientHello, the same in every transmission
	ch     *ClientHello
	x25519 []byte // the client's X25519 public key
	hybrid *crypto.HybridInitiator
	rng    *mrand.Rand
	nextPN uint64
	front  int // how much of its beginning the first packet has (share)

	// Of the answer, once it has come: what the rest of a client's handshake is
	// addressed to and acknowledges.
	serverSCID []byte
	heard      []uint64 // the numbers of the server's Initial packets that have
	suite      uint16
	hp         cipher.Block

	// What has arrived and not been ruled out: Initial datagrams that may hold
	// the ServerHello, and Handshake datagrams that may hold the reply.
	inits [][]byte
	hs    [][]byte
}

// What a client keeps of what arrives: a path may deliver strays and copies,
// and an answer is two datagrams, so a few of each is all it can need.
const (
	maxHeldInitials  = 8
	maxHeldHandshake = 16
)

// StartHandshake makes a client's handshake for the password psk: a ClientHello
// from the template, to serverName, carrying quicParams as its transport
// parameters, with the hybrid init in its ECH payload. It returns the handshake
// and the first flight to send. rng shapes the frames of every flight.
func StartHandshake(tmpl *Template, psk []byte, serverName string, quicParams []byte, shape Shape, rng *mrand.Rand) (*ClientHandshake, [][]byte, error) {
	return tmpl.Open(Opening{PSK: psk, ServerName: serverName, QUICParams: quicParams, Shape: shape, Rand: rng, Caps: crypto.Capabilities})
}

// Opening is what a client's handshake is to be.
type Opening struct {
	PSK        []byte
	ServerName string
	QUICParams []byte
	Shape      Shape
	Rand       *mrand.Rand
	Caps       crypto.Caps // what the client announces

	// Path, if not nil, is the further path of a session that the handshake is for: the one a
	// QUIC connection on that path's socket would open with. It is answered like any other, and
	// the session Receive returns for it is to be let go: the path carries the session named.
	Path *crypto.PathJoin

	// Returns: the browser has been to the site before. Its hello offers the ticket it was
	// given then, and what it has to say goes behind the flight, before any answer (Early).
	Returns bool

	// OneKey: the X25519 share has the hybrid one's key again, for a server that takes no other
	// hello (crypto.CapTwoKeys).
	OneKey bool
}

// givenBefore is what a site gave a browser the last time, by length: the ticket its hello
// offers, and the token its packets carry (over QUIC). As captured, most give a ticket of 192
// bytes and no token; Google's names, one that grows with the name, and is 23 shorter over TCP.
func givenBefore(name string) (ticket, token int) {
	for _, of := range []string{"google.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com"} {
		if name == of || strings.HasSuffix(name, "."+of) {
			return 416 + len(name), 70
		}
	}
	return 192, 0
}

// Open makes the client's handshake o describes, and its first flight.
func (t *Template) Open(o Opening) (*ClientHandshake, [][]byte, error) {
	psk, rng := o.PSK, o.Rand
	hi, err := crypto.NewHybridInitiator(psk)
	if err != nil {
		return nil, nil, err
	}
	hi.Announce(o.Caps)
	if o.Path != nil {
		hi.ForPath(*o.Path)
	}
	var ticket, token []byte
	if o.Returns {
		n, m := givenBefore(o.ServerName)
		ticket, token = make([]byte, n), make([]byte, m)
	}
	payloadLen := echPayloadLens[rng.IntN(len(echPayloadLens))]
	init, err := hi.Init(payloadLen - echNonceLen)
	if err != nil {
		return nil, nil, err
	}
	alone, enc, err := shares(init.X25519, o.OneKey)
	if err != nil {
		return nil, nil, err
	}
	var random [32]byte
	cfg := make([]byte, 1)
	dcid := make([]byte, 8)
	for _, b := range [][]byte{random[:], cfg, dcid, ticket, token} {
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
	}
	payload := append(append([]byte(nil), init.Nonce...), init.Sealed...)
	hybrid := append(append([]byte(nil), init.KEMKey...), init.X25519...)
	hello, err := t.Build(Fill{
		Random:     random,
		ServerName: o.ServerName,
		HybridKey:  hybrid,
		X25519Key:  alone,
		QUICParams: o.QUICParams,
		ECHPayload: echBody(cfg[0], enc, payload),
		Ticket:     ticket,
		Early:      o.Returns,
	})
	if err != nil {
		return nil, nil, err
	}
	ch, _, err := ParseClientHello(hello)
	if err != nil {
		return nil, nil, err
	}
	c := &ClientHandshake{psk: psk, shape: o.Shape, dcid: dcid, token: token, back: o.Returns, hello: hello, ch: ch, x25519: init.X25519, hybrid: hi, rng: rng, nextPN: 1, front: front(rng)}
	flight, err := c.Resend()
	if err != nil {
		return nil, nil, err
	}
	return c, flight, nil
}

// Resend is the flight again: the same ClientHello, in new packets with the
// next packet numbers and frames laid out afresh, as a QUIC client sends its
// handshake again when it has not been answered in time.
func (c *ClientHandshake) Resend() ([][]byte, error) {
	secrets, err := DeriveInitialSecrets(c.dcid)
	if err != nil {
		return nil, err
	}
	flight, err := secrets.AssembleClientInitial(c.hello, FlightParams{DCID: c.dcid, DatagramSize: c.shape.Datagram, FirstPacket: c.nextPN, Token: c.token, Rand: c.rng, Front: c.front})
	if err != nil {
		return nil, err
	}
	c.nextPN += uint64(len(flight))
	return flight, nil
}

// Early is a data packet as it goes behind the flight, before there is an answer.
func (c *ClientHandshake) Early(d *DataShaper, pkt []byte) []byte { return d.wrapEarly(c.dcid, pkt) }

// Shaper shapes the client's data packets on this flow, for a path that came back
// (crypto.PathJoin.Back): under a connection ID of the flow's own.
func (c *ClientHandshake) Shaper() *DataShaper {
	d := NewDataShaper(c.psk, true)
	d.flow = flowID(c.psk, c.x25519)
	return d
}

// Gone reports that the server answered and does not have the session the path is of.
func (c *ClientHandshake) Gone() bool { return c.hybrid.Gone() }

// held adds d to list if it is not there, dropping the oldest when the list is
// at its bound.
func held(list [][]byte, d []byte, bound int) [][]byte {
	for _, h := range list {
		if bytes.Equal(h, d) {
			return list
		}
	}
	if len(list) >= bound {
		list = list[1:]
	}
	return append(list, append([]byte(nil), d...))
}

// Receive takes one datagram from the server: in any order, any number of
// times, strays among them. It returns the session once the ServerHello and the
// reply have both arrived and the reply authenticates; nil and no error while
// more is needed. An error is an answer that authenticated and says no (the two
// ends share no protocol version, or its timestamp is out of the window).
//
// A datagram may hold several packets, as a server's do: Initial packets, then
// Handshake packets, then whatever else, which is not read. A packet that is not
// part of a genuine answer is ignored, not fatal: on a path anyone can write to,
// a forged ServerHello must not end a handshake that a genuine one, arriving
// after it, completes.
func (c *ClientHandshake) Receive(d []byte) (*crypto.Session, error) {
	added := false
	for len(d) > 0 {
		end := 0
		switch d[0] & 0xf0 {
		case 0xc0:
			if h, err := ParseInitialHeader(d); err == nil {
				end = h.End
				c.inits = held(c.inits, d[:end], maxHeldInitials)
			}
		case 0xe0:
			if _, _, _, e, err := parseHandshakeHeader(d); err == nil {
				end = e
				c.hs = held(c.hs, d[:end], maxHeldHandshake)
			}
		}
		if end == 0 {
			break
		}
		added = true
		d = d[end:]
	}
	if !added {
		return nil, nil
	}
	kept := c.inits[:0]
	for _, in := range c.inits {
		sess, keep, err := c.try(in)
		if sess != nil || err != nil {
			return sess, err
		}
		if keep {
			kept = append(kept, in)
		}
	}
	c.inits = kept
	return nil, nil
}

// helloTail is how many of its ServerHello's last bytes a server's reply packet
// carries again, masked. A site may cut its ServerHello in two, a few dozen
// bytes going in a second Initial packet, and a server that follows the site
// cuts its own there too; with the tail in the reply's packet as well, a client
// still needs only the first of the two and the reply.
const helloTail = 64

// helloTailMask hides the tail in the reply's packet from those without the
// password. It is keyed by the client's ephemeral key, which the client has
// before it has read anything of the server's.
func helloTailMask(psk, ephC []byte) ([]byte, error) {
	return hkdf.Expand(sha256.New, psk, "tsubasa hello tail|"+string(ephC), helloTail)
}

// try sees whether the Initial packet in begins a ServerHello that, with a
// Handshake packet held, completes the handshake. keep is false for a packet
// that can never be part of one.
func (c *ClientHandshake) try(in []byte) (sess *crypto.Session, keep bool, err error) {
	stream, _, scid, numbers, err := openInitial([][]byte{in}, c.dcid, func(s InitialSecrets) InitialKeys { return s.Server })
	for _, pn := range numbers {
		if len(c.heard) < maxHeldInitials && !slices.Contains(c.heard, pn) {
			c.heard = append(c.heard, pn)
		}
	}
	if err != nil || len(stream) < 4 || stream[0] != 2 {
		return nil, false, nil // an acknowledgement, a later piece, or nothing of a server's
	}
	missing := 4 + (int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3])) - len(stream)
	if missing < 0 || missing > helloTail {
		return nil, false, nil
	}
	mask, err := helloTailMask(c.psk, c.x25519)
	if err != nil {
		return nil, false, err
	}
	for _, d := range c.hs {
		if len(d) < helloTail {
			continue
		}
		// What the Initial packet lacks of the ServerHello is at the end of the
		// reply's packet. Taken from a packet that is not the reply's it gives
		// a ServerHello that does not check, or keys the reply does not open under.
		hello := append([]byte(nil), stream...)
		for i := helloTail - missing; i < helloTail; i++ {
			hello = append(hello, d[len(d)-helloTail+i]^mask[i])
		}
		sh, n, err := ParseServerHello(hello)
		if err != nil || n != len(hello) || CheckServerHello(c.ch, sh) != nil {
			continue
		}
		ks, ok := sh.ServerKeyShare()
		if !ok || ks.Group != GroupX25519MLKEM768 || len(ks.Key) != hybridServerShareLen {
			continue
		}
		ct, ephS := ks.Key[:crypto.HybridKEMCipherSize], ks.Key[crypto.HybridKEMCipherSize:]
		hp, err := handshakeHP(c.psk, c.x25519, ephS)
		if err != nil {
			return nil, false, err
		}
		pn, body, err := openHandshakePacket(hp, d)
		if err != nil || pn != 0 || len(body) < echNonceLen+crypto.HybridReplyMin+helloTail {
			continue // not the reply's packet, or not under this ServerHello's key
		}
		body = body[:len(body)-helloTail]
		sess, err := c.hybrid.Finish(&crypto.HybridReply{X25519: ephS, KEMCipher: ct, Nonce: body[:echNonceLen], Sealed: body[echNonceLen:]})
		if err == nil {
			c.serverSCID, c.suite, c.hp = append([]byte(nil), scid...), sh.Suite, hp
			return sess, true, nil
		}
		if !errors.Is(err, crypto.ErrAuth) && !errors.Is(err, crypto.ErrShort) {
			return nil, true, err // it authenticated, and says no
		}
	}
	return nil, true, nil
}

// Server answers the flights of a hybrid handshake, for the passwords it holds.
// It keeps the responder that remembers the ephemeral keys it has accepted, so
// it must live as long as a flight could be replayed.
type Server struct {
	psks        atomic.Pointer[[][]byte] // as the responder has them (SetKeys)
	resp        *crypto.Responder
	shape       Shape
	tlsFlights  sync.Map // the shapes its answers over TCP take, []TLSFlight by the name asked for
	quicFlights sync.Map // and the flights its answers over QUIC follow, [][]flightPart
}

// NewServer makes a server for the passwords psks, one per client, with the
// shape its handshakes take.
func NewServer(psks [][]byte, shape Shape) *Server {
	s := &Server{resp: crypto.NewMultiResponder(psks), shape: shape}
	ks := append([][]byte(nil), psks...)
	s.psks.Store(&ks)
	return s
}

// SetKeys replaces the passwords, each keeping its place as the responder's
// do (crypto.Responder.SetKeys).
func (s *Server) SetKeys(psks [][]byte) {
	ks := append([][]byte(nil), psks...)
	s.psks.Store(&ks)
	s.resp.SetKeys(psks)
}

// key is the password at place i.
func (s *Server) key(i int) []byte { return (*s.psks.Load())[i] }

// Responder is the responder the server accepts handshakes with, for a caller to
// say what it announces.
func (s *Server) Responder() *crypto.Responder { return s.resp }

// Answer takes the datagrams of a client's flight received so far, in any
// order, with repeats, and, if they hold a hybrid init that authenticates under
// one of the passwords, returns the server's flight, the session and which
// password it was. serverSCID is the Source Connection ID the server gives
// itself.
//
// ErrIncomplete says the ClientHello has not all arrived: offer the datagrams
// again with the next. Any other error is a flight not to answer: ErrNotOurs for
// one that is not a hybrid handshake, the crypto package's ErrAuth or ErrReplay
// for one that is and does not authenticate or was accepted before.
func (s *Server) Answer(datagrams [][]byte, serverSCID []byte) (flight [][]byte, sess *crypto.Session, key int, err error) {
	flight, sess, key, _, err = s.answer(datagrams, serverSCID, -1)
	return flight, sess, key, err
}

// answer is Answer that also says whether the flight was a handshake for a
// further path of a session (path is then not nil, and there is no session to
// keep), and, with only >= 0, tries the password at that place alone.
func (s *Server) answer(datagrams [][]byte, serverSCID []byte, only int) (flight [][]byte, sess *crypto.Session, key int, path *crypto.PathJoin, err error) {
	flight, sess, key, path, err = s.answerFlight(datagrams, serverSCID, only)
	if path != nil {
		sess = nil
	}
	return flight, sess, key, path, err
}

func (s *Server) answerFlight(datagrams [][]byte, serverSCID []byte, only int) (flight [][]byte, sess *crypto.Session, key int, path *crypto.PathJoin, err error) {
	stream, clientDCID, clientSCID, numbers, err := openInitial(datagrams, nil, func(k InitialSecrets) InitialKeys { return k.Client })
	if err != nil {
		return nil, nil, 0, nil, fmt.Errorf("%w: %v", ErrNotOurs, err)
	}
	if len(stream) > 0 && stream[0] != 1 {
		return nil, nil, 0, nil, ErrNotOurs // not a ClientHello, however much more of it comes
	}
	if len(stream) < 4 {
		return nil, nil, 0, nil, ErrIncomplete
	}
	need := 4 + (int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3]))
	if need > maxHello || len(stream) > need {
		return nil, nil, 0, nil, ErrNotOurs
	}
	if len(stream) < need {
		return nil, nil, 0, nil, ErrIncomplete
	}
	ch, _, err := ParseClientHello(stream)
	if err != nil {
		return nil, nil, 0, nil, ErrNotOurs
	}
	if _, ok := ChooseGroup(ch); !ok {
		return nil, nil, 0, nil, ErrNotOurs
	}
	suite, ok := ChooseSuite(ch.CipherSuites)
	if !ok {
		return nil, nil, 0, nil, ErrNotOurs
	}
	ech, _ := ch.Extension(ExtEncryptedClientHello)
	payload, err := parseECHBody(ech)
	if err != nil || !isECHPayloadLen(len(payload)) {
		return nil, nil, 0, nil, ErrNotOurs
	}
	share, _ := hybridShareOf(ch) // ChooseGroup found it
	if _, ok := x25519ShareOf(ch); !ok {
		return nil, nil, 0, nil, ErrNotOurs
	}
	// The reply fills one Handshake packet. A datagram too small to hold one is
	// refused by AcceptHybrid, before it looks at the init.
	hsHdr := handshakeHeaderLen(clientSCID, serverSCID)
	_, returns := ch.Extension(ExtPreSharedKey)
	parts, replyAt := s.flightPlan(ch.ServerName(), returns, hsHdr)
	chunk := parts[replyAt[0]][replyAt[1]].size - hsHdr - helloTail
	init := &crypto.HybridInit{
		X25519: share[crypto.HybridKEMKeySize:],
		KEMKey: share[:crypto.HybridKEMKeySize],
		Nonce:  payload[:echNonceLen],
		Sealed: payload[echNonceLen:],
	}
	reply, sess, key, path, err := s.resp.AcceptHybridPath(init, only, chunk-echNonceLen)
	if reply == nil {
		return nil, nil, 0, nil, err
	}
	// With a reply and an error the init authenticated and cannot be served (no
	// protocol version in common): the reply says so, and is sent like any other.
	refusal := err
	if sess != nil && len(serverSCID) == connIDLen {
		// The server's connection ID is the one the client's data packets will
		// be sent to, as a QUIC server's is: the session's first path's, or that
		// of the path the handshake is for.
		id := ConnID(s.key(key), sess.ID(), 0)
		if path != nil {
			id = ConnID(s.key(key), path.SID, path.Path)
			if path.Back {
				id = pathConnID(s.key(key), init.X25519, path.SID, path.Path)
			}
		}
		serverSCID = id[:]
	}

	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, nil, 0, nil, err
	}
	kx := append(append([]byte(nil), reply.KEMCipher...), reply.X25519...)
	sh, err := BuildServerHello(ServerHelloFill{
		Random:      random,
		SessionID:   ch.SessionID,
		Suite:       suite,
		Group:       GroupX25519MLKEM768,
		KeyExchange: kx,
		Ticket:      returns,
	})
	if err != nil {
		return nil, nil, 0, nil, err
	}
	secrets, err := DeriveInitialSecrets(clientDCID)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	ack := ackFrame(numbers)
	hp, err := handshakeHP(s.key(key), init.X25519, reply.X25519)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	// The reply's packet ends with the ServerHello's last bytes again, masked.
	mask, err := helloTailMask(s.key(key), init.X25519)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	replyBody := append(append([]byte(nil), reply.Nonce...), reply.Sealed...)
	for i := 0; i < helloTail; i++ {
		replyBody = append(replyBody, sh[len(sh)-helloTail+i]^mask[i])
	}
	// The flight as planned, datagram by datagram and packet by packet: Initial
	// packets that acknowledge and that carry the ServerHello, Handshake packets
	// of which one carries the reply and the rest nothing a client reads, and
	// whatever a site puts after them, which nothing reads either.
	initialPN, fillerPN := uint64(0), uint32(1)
	for di, dg := range parts {
		var out []byte
		for pi, p := range dg {
			var pkt []byte
			switch p.kind {
			case partInitial:
				var frames []byte
				if p.ack {
					frames = append(frames, ack...)
				}
				for _, c := range p.crypto {
					off, n := c[0], c[1]
					if n == 0 { // the whole of it
						off, n = 0, len(sh)
					}
					if off+n > len(sh) {
						return nil, nil, 0, nil, errors.New("mimic: a planned piece runs past the ServerHello")
					}
					size := 0
					if p.wide {
						size = 2
					}
					frames = AppendCryptoFrame(frames, uint64(off), sh[off:off+n], 0, size)
				}
				if len(frames) == 0 {
					frames = append(frames, FramePing)
				}
				// The planned size, or as much more as these frames need: a site's
				// packet has room for what it carried, but a client that numbers its
				// packets high makes the acknowledgement longer than the site's was.
				need := initialHeaderOverhead(clientSCID, serverSCID, nil) + max(len(frames), 4) + secrets.Server.aead.Overhead()
				pkt, err = initialPacket(secrets.Server, clientSCID, serverSCID, nil, initialPN, frames, max(p.size, need))
				initialPN++
			case partHandshake:
				body, pn := replyBody, uint32(0)
				if [2]int{di, pi} != replyAt {
					body, pn = make([]byte, p.size-hsHdr), fillerPN
					fillerPN++
					if _, err := rand.Read(body); err != nil {
						return nil, nil, 0, nil, err
					}
				}
				pkt, err = handshakePacket(hp, clientSCID, serverSCID, pn, body, p.size)
			default:
				pkt = make([]byte, p.size)
				if p.random {
					if _, err := rand.Read(pkt); err != nil {
						return nil, nil, 0, nil, err
					}
					pkt[0] = 0x40 | pkt[0]&0x1f // a short header's first byte (DataShaper.Wrap)
				}
			}
			if err != nil {
				return nil, nil, 0, nil, err
			}
			out = append(out, pkt...)
		}
		flight = append(flight, out)
	}
	return flight, sess, key, path, refusal
}

func isECHPayloadLen(n int) bool {
	for _, l := range echPayloadLens {
		if n == l {
			return true
		}
	}
	return false
}

// The kinds of packet in a server's flight.
const (
	partInitial   = 'i'
	partHandshake = 'h'
	partOther     = 'o' // bytes after the packets that nothing reads: a site's short-header packet, or its padding
)

// flightPacket is one packet of a server's flight, of size bytes.
type flightPacket struct {
	kind   byte
	size   int
	ack    bool     // an Initial packet: it acknowledges the client's
	crypto [][2]int // an Initial packet: the pieces of the ServerHello it carries, each an offset and a length; {0, 0} is the whole of it
	wide   bool     // and gives the length of each in two bytes, also where one would do
	random bool     // other bytes: random, as a packet's are, where padding is zeroes
}

// flightPart is one datagram of a server's flight: its packets.
type flightPart []flightPacket

// replyPacketMin is the smallest Handshake packet that can carry the sealed
// reply and the ServerHello's tail, for a header of hdr bytes.
func replyPacketMin(hdr int) int { return hdr + echNonceLen + crypto.HybridReplyMin + helloTail }

// quicServerHelloLen is the length of the ServerHello this build sends over
// QUIC: the same for every handshake, and the same as a site's that answers
// with the hybrid group.
var quicServerHelloLen = sync.OnceValue(func() int {
	sh, err := BuildServerHello(ServerHelloFill{Suite: SuiteAES128GCMSHA256, Group: GroupX25519MLKEM768, KeyExchange: make([]byte, hybridServerShareLen)})
	if err != nil {
		panic(err) // unreachable: the fill is this build's own
	}
	return len(sh)
})

// flightPlan is the datagrams of the next answer to a hello that asks for name,
// and where in them the reply goes: the site's first flight if the server has
// been given one it can follow (SetQUICFlights), and otherwise the shortest
// answer there is, the ServerHello and the reply, with the shape's filler after.
// Who returns is answered without the certificate (returning).
func (s *Server) flightPlan(name string, returns bool, hsHdr int) (parts []flightPart, replyAt [2]int) {
	defer func() {
		if returns {
			parts, replyAt = returning(parts)
		}
	}()
	plans, ok := s.quicFlights.Load(name)
	if !ok {
		plans, ok = s.quicFlights.Load("")
	}
	if ok {
		flights := plans.([][]flightPart)
		parts = flights[mrand.IntN(len(flights))]
		for di, dg := range parts {
			for pi, p := range dg {
				if p.kind == partHandshake && p.size >= replyPacketMin(hsHdr) {
					return parts, [2]int{di, pi}
				}
			}
		}
	}
	parts = []flightPart{{{kind: partInitial, size: s.shape.Datagram, ack: true, crypto: [][2]int{{0, 0}}}}}
	for i := 0; i <= s.shape.Filler; i++ {
		parts = append(parts, flightPart{{kind: partHandshake, size: s.shape.Datagram}})
	}
	return parts, [2]int{1, 0}
}

// returning is the flight a site answers a browser with that offers its ticket, by the one it
// answers others with: the datagrams up to the end of its ServerHello, and the rest of the
// handshake in one short packet where the certificate began, with what the site says next
// behind it in the same datagram.
func returning(first []flightPart) (parts []flightPart, replyAt [2]int) {
	const rest = 235 // the Handshake packet, as captured: 230 to 265
	end := 0
	for i, dg := range first {
		for _, p := range dg {
			if p.kind == partInitial && len(p.crypto) > 0 {
				end = i
			}
		}
	}
	for i, dg := range first[:end+1] {
		var out flightPart
		room := 0
		for _, p := range dg {
			if room += p.size; p.kind != partInitial {
				continue
			}
			room -= p.size
			if n := len(p.crypto); n > 0 && p.crypto[n-1][0]+p.crypto[n-1][1] == quicServerHelloLen() {
				p.crypto = slices.Clone(p.crypto)
				p.crypto[n-1][1] += ticketTaken
				p.size, room = p.size+ticketTaken, room-ticketTaken
			}
			out = append(out, p)
		}
		if i == end && room > rest+crypto.HeaderSize+shortSample {
			replyAt = [2]int{i, len(out)}
			out = append(out, flightPacket{kind: partHandshake, size: rest}, flightPacket{kind: partOther, size: room - rest, random: true})
		}
		parts = append(parts, out)
	}
	if replyAt == [2]int{} {
		replyAt = [2]int{len(parts), 0}
		parts = append(parts, flightPart{{kind: partHandshake, size: rest}, {kind: partOther, size: 60 + mrand.IntN(320), random: true}})
	}
	return parts, replyAt
}

// ticketTaken is what the ServerHello is longer by when it takes a ticket.
const ticketTaken = 6

// SetQUICFlights gives the server what the site named name, or any that it was
// not told of (""), was seen to answer a first flight with (ProbeSiteQUIC): each
// answer to a hello that asks for it follows from now on the first
// flight of one of them, drawn, datagram for datagram and packet for packet, in
// size and in kind. Where a site cuts its ServerHello in two and the second
// piece is short, the server cuts its own at the same byte (a client can do
// without the second piece: see helloTail); where it is cut otherwise, the
// server's goes whole in the packet the site's begins in. A flight the server
// cannot follow at all is left out, and ok says whether any was taken.
func (s *Server) SetQUICFlights(name string, sites []SiteQUIC) (ok bool) {
	var plans [][]flightPart
	for _, site := range sites {
		first := site.FirstFlight()
		// Can the site's cutting of its ServerHello be followed to the byte? Its
		// pieces must be this build's ServerHello's length in all, in order, and
		// all but a tail of them in the first packet that carries any.
		exact, next, inFirst, carriers := site.Hello == quicServerHelloLen(), 0, 0, 0
		for _, d := range first {
			for _, p := range d.Packets {
				if p.Kind != 'i' || len(p.Crypto) == 0 {
					continue
				}
				carriers++
				for _, c := range p.Crypto {
					exact = exact && c[0] == next && c[1] > 0
					next += c[1]
					if carriers == 1 {
						inFirst += c[1]
					}
				}
			}
		}
		exact = exact && next == quicServerHelloLen() && next-inFirst+ticketTaken <= helloTail

		var parts []flightPart
		hello, reply := false, false
		for _, d := range first {
			var dg flightPart
		packets:
			for _, p := range d.Packets {
				switch p.Kind {
				case 'i':
					fp := flightPacket{kind: partInitial, size: p.Size, ack: p.Ack, wide: p.Wide}
					switch {
					case len(p.Crypto) == 0:
					case exact:
						fp.crypto = append([][2]int(nil), p.Crypto...)
						hello = true
					case !hello:
						fp.crypto = [][2]int{{0, 0}}
						hello = true
					}
					dg = append(dg, fp)
				case 'h':
					fp := flightPacket{kind: partHandshake, size: max(p.Size, handshakePacketMin)}
					reply = reply || fp.size >= replyPacketMin(handshakeHeaderLen(nil, make([]byte, connIDLen)))
					dg = append(dg, fp)
				case 's', 'z':
					dg = append(dg, flightPacket{kind: partOther, size: p.Size, random: p.Kind == 's'})
				default:
					break packets
				}
			}
			if len(dg) > 0 {
				parts = append(parts, dg)
			}
		}
		if hello && reply && len(parts) <= 16 {
			plans = append(plans, parts)
		}
	}
	if len(plans) == 0 {
		s.quicFlights.Delete(name)
		return false
	}
	s.quicFlights.Store(name, plans)
	return true
}

// handshakePacketMin is the smallest Handshake packet this writes to a client
// with no connection ID of its own: the header, and sixteen bytes to protect it
// by.
const handshakePacketMin = 1 + 4 + 1 + 1 + connIDLen + 2 + 4 + 16

// initialPacket is one Initial packet of exactly size bytes: frames, and PADDING
// after them to fill it.
func initialPacket(keys InitialKeys, dcid, scid, token []byte, pn uint64, frames []byte, size int) ([]byte, error) {
	room := size - initialHeaderOverhead(dcid, scid, token) - keys.aead.Overhead()
	if room < len(frames) || room < 4 {
		return nil, fmt.Errorf("mimic: an Initial packet of %d bytes has no room for %d bytes of frames", size, len(frames))
	}
	frames = append(append([]byte(nil), frames...), make([]byte, room-len(frames))...)
	pkt, err := keys.Seal(buildInitialHeader(dcid, scid, token, 1+len(frames)+keys.aead.Overhead(), pn, 1), 1, pn, frames)
	if err != nil {
		return nil, err
	}
	if len(pkt) != size {
		return nil, errors.New("mimic: an Initial packet is not the size asked for")
	}
	return pkt, nil
}

// SecondFlight is what a QUIC client sends when it has its server's flight, and
// here is sent for the look of it, in the sizes of Chrome 159's: a datagram of the
// first flight's size with an Initial packet that acknowledges the server's, a short one
// with a Handshake packet that does, and one with the client's Finished. Who returns has no
// certificate to acknowledge, and sends the Finished behind the Initial packet.
// The server needs none of it and answers none. It is nil before the answer has
// come.
func (c *ClientHandshake) SecondFlight() ([][]byte, error) {
	if c.hp == nil {
		return nil, nil
	}
	secrets, err := DeriveInitialSecrets(c.dcid)
	if err != nil {
		return nil, err
	}
	// A Handshake packet with so many bytes of frames: a browser's packet number
	// has one byte in it, and handshakePacket's four.
	packet := func(pn uint32, frames int) ([]byte, error) {
		body := make([]byte, frames+16-3)
		if _, err := rand.Read(body); err != nil {
			return nil, err
		}
		return handshakePacket(c.hp, c.serverSCID, nil, pn, body, handshakeHeaderLen(c.serverSCID, nil)+len(body))
	}
	initial := func(size int) ([]byte, error) {
		return initialPacket(secrets.Client, c.serverSCID, nil, c.token, c.nextPN, ackFrame(c.heard), size)
	}
	const ack = 5
	finished := 3 + 4 + 32 // a CRYPTO frame's header, the message's, and a hash
	if c.suite == SuiteAES256GCMSHA384 {
		finished += 16
	}
	if c.back {
		fin, err := packet(0, ack+finished)
		if err != nil {
			return nil, err
		}
		first, err := initial(c.shape.Datagram - len(fin))
		return [][]byte{append(first, fin...)}, err
	}
	first, err := initial(c.shape.Datagram)
	if err != nil {
		return nil, err
	}
	second, err := packet(0, ack)
	if err != nil {
		return nil, err
	}
	fin, err := packet(1, finished)
	if err != nil {
		return nil, err
	}
	c.nextPN++
	return [][]byte{first, second, fin}, nil
}
