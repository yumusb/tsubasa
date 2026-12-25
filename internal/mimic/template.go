// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	mrand "math/rand/v2"
	"slices"
)

// A Template is a browser's ClientHello with the fields that carry meaning or
// change between connections lifted out: the random, the server name, the key
// shares, the QUIC transport parameters and the GREASE encrypted_client_hello
// payload. Everything else -- the cipher suites, the groups and versions
// offered, the signature algorithms, the ALPN, the GREASE values a browser
// sprinkles in -- is kept exactly as captured, so that what Build produces is
// that browser's ClientHello but for our keys, our cover name and a fresh
// extension order.
//
// A Template is built from a capture (NewTemplate), not written by hand: the
// point is to match a real browser, which no hand-written list stays abreast of.
type Template struct {
	version      uint16
	sessionIDLen int
	cipherSuites []uint16
	compression  []byte
	exts         []tmplExt
	hybridGroup  uint16 // the group whose key share carries the hybrid (ML-KEM) key
	hybridLen    int    // its length in the capture
	x25519Len    int    // the standalone X25519 key share's length in the capture, or 0 if there was none
	reservedKey  []byte // the key of the reserved-group entry that opens the key shares, nil if the capture had none
}

// tmplExt is one extension of the template: either fixed bytes copied as they
// were, or a slot Build fills.
type tmplExt struct {
	typ   uint16
	slot  slotKind
	fixed []byte // for slotNone: the extension body, verbatim
	// For a fixed body that lists code points: where in it a reserved value
	// stands (byte offsets), and which of a connection's reserved values goes
	// there.
	reservedAt []int
	reserved   reservedUse
	pin        int // -1: an extension that is always first; +1: always last; 0: shuffled with the rest
}

// A browser over TCP sprinkles reserved values (RFC 8701, "GREASE") through its
// ClientHello and draws them afresh for every connection: one among the cipher
// suites, one among the groups (and the same again as a key share), one among
// the versions, one among the signature algorithms, and two as extension types,
// the first and the last extension. A hello that repeated a capture's values on
// every connection would be recognisable by them. Chrome's QUIC hello has none.
type reservedUse int

const (
	reservedNone reservedUse = iota
	reservedSuite
	reservedGroup
	reservedVersion
	reservedSigAlg
	reservedExtFirst
	reservedExtLast
	reservedUses // how many there are
)

// reservedValues are one connection's reserved values, by use.
type reservedValues [reservedUses]uint16

// drawReserved draws a connection's reserved values as the browser does: each
// one of the sixteen, independently, except that the two extension types differ.
func drawReserved() reservedValues {
	var v reservedValues
	for i := range v {
		b := uint16(mrand.IntN(16))<<4 | 0x0a
		v[i] = b<<8 | b
	}
	if v[reservedExtLast] == v[reservedExtFirst] {
		v[reservedExtLast] ^= 0x1010
	}
	return v
}

// reservedIn finds the reserved values in a list of 16-bit code points that
// begins at byte from of body.
func reservedIn(body []byte, from int) []int {
	var at []int
	for i := from; i+1 < len(body); i += 2 {
		if IsGREASE(uint16(body[i])<<8 | uint16(body[i+1])) {
			at = append(at, i)
		}
	}
	return at
}

type slotKind int

const (
	slotNone       slotKind = iota // fixed: fixed holds the body
	slotKeyShare                   // the key_share extension
	slotSNI                        // server_name
	slotQUICParams                 // quic_transport_parameters
	slotECH                        // encrypted_client_hello (GREASE)
)

// Fill is what Build puts into the slots of a template.
type Fill struct {
	Random     [32]byte // the ClientHello random
	SessionID  []byte   // 0 bytes for QUIC, 32 for a browser over TCP
	ServerName string   // the cover name in server_name

	// HybridKey is the key exchange of the hybrid (ML-KEM) key share: our
	// ML-KEM-768 encapsulation key then our X25519 public key, the length the
	// template's capture had. X25519Key is the standalone X25519 key share.
	HybridKey []byte
	X25519Key []byte

	QUICParams []byte // the body of quic_transport_parameters
	ECHPayload []byte // bytes for the GREASE encrypted_client_hello slot

	// Ticket, if there is one, is what the site gave the browser the last time: the hello
	// offers it. With Early it says that data comes behind, as over QUIC.
	Ticket []byte
	Early  bool
}

// NewTemplate reads a captured ClientHello into a template: its fixed parts and
// the slots to fill. It fails if the hello lacks a key share with a hybrid
// (ML-KEM) group, which is what carries our keys.
func NewTemplate(raw []byte) (*Template, error) {
	h, n, err := ParseClientHello(raw)
	if err != nil {
		return nil, err
	}
	if n != len(raw) {
		return nil, errors.New("mimic: trailing bytes after the ClientHello")
	}
	t := &Template{
		version:      h.Version,
		sessionIDLen: len(h.SessionID),
		cipherSuites: h.CipherSuites,
		compression:  h.Compression,
	}
	for i, ks := range h.KeyShares() {
		switch {
		case ks.Group == GroupX25519MLKEM768:
			t.hybridGroup, t.hybridLen = ks.Group, len(ks.Key)
		case ks.Group == GroupX25519:
			t.x25519Len = len(ks.Key)
		case IsGREASE(ks.Group) && i == 0:
			t.reservedKey = append([]byte{}, ks.Key...)
		default:
			return nil, errors.New("mimic: the captured ClientHello has a key share this cannot rebuild")
		}
	}
	if t.hybridGroup == 0 {
		return nil, errors.New("mimic: the captured ClientHello has no hybrid key share")
	}
	for i, e := range h.Extensions {
		te := tmplExt{typ: e.Type}
		switch {
		case e.Type == ExtKeyShare:
			te.slot = slotKeyShare
		case e.Type == ExtServerName:
			te.slot = slotSNI
		case e.Type == ExtQUICTransportParams:
			te.slot = slotQUICParams
		case e.Type == ExtEncryptedClientHello:
			te.slot = slotECH
		case IsGREASE(e.Type):
			// A reserved extension type: the browser's first extension and its
			// last. One anywhere else is not a shape this knows how to draw.
			te.fixed = e.Data
			switch i {
			case 0:
				te.reserved, te.pin = reservedExtFirst, -1
			case len(h.Extensions) - 1:
				te.reserved, te.pin = reservedExtLast, 1
			default:
				return nil, errors.New("mimic: a reserved extension that is neither the first nor the last")
			}
		default:
			te.fixed = e.Data
			switch e.Type {
			case ExtSupportedGroups:
				te.reserved, te.reservedAt = reservedGroup, reservedIn(e.Data, 2)
			case ExtSupportedVersions:
				te.reserved, te.reservedAt = reservedVersion, reservedIn(e.Data, 1)
			case ExtSignatureAlgorithms:
				te.reserved, te.reservedAt = reservedSigAlg, reservedIn(e.Data, 2)
			}
		}
		t.exts = append(t.exts, te)
	}
	return t, nil
}

// Build fills the template's slots and returns the ClientHello handshake
// message. The fixed extensions keep their bodies; the slots take f's values;
// the extensions go in a fresh random order, the way a current browser draws one
// for each connection, but for a pre_shared_key extension, which is last.
func (t *Template) Build(f Fill) ([]byte, error) {
	if len(f.HybridKey) != t.hybridLen {
		return nil, errors.New("mimic: HybridKey is not the template's length")
	}
	if len(f.SessionID) != t.sessionIDLen {
		return nil, errors.New("mimic: SessionID is not the template's length")
	}
	if len(f.X25519Key) != t.x25519Len {
		return nil, errors.New("mimic: X25519Key is not the template's length")
	}
	return t.build(f, t.drawOrder(), drawReserved()), nil
}

// build is Build with the extension order and the reserved values given, so
// that a test can ask for a capture's own and get the capture back.
func (t *Template) build(f Fill, order []int, rv reservedValues) []byte {
	h := &ClientHello{
		Version:      t.version,
		Random:       f.Random[:],
		SessionID:    f.SessionID,
		CipherSuites: append([]uint16(nil), t.cipherSuites...),
		Compression:  t.compression,
	}
	for i, cs := range h.CipherSuites {
		if IsGREASE(cs) {
			h.CipherSuites[i] = rv[reservedSuite]
		}
	}
	for _, i := range order {
		te := t.exts[i]
		typ, body := te.typ, te.fixed
		switch te.slot {
		case slotSNI:
			body = buildSNI(f.ServerName)
		case slotKeyShare:
			body = t.buildKeyShare(f, rv[reservedGroup])
		case slotQUICParams:
			body = f.QUICParams
		case slotECH:
			body = f.ECHPayload
		default:
			if te.pin != 0 {
				typ = rv[te.reserved]
			}
			if len(te.reservedAt) > 0 {
				body = append([]byte(nil), body...)
				for _, at := range te.reservedAt {
					body[at], body[at+1] = byte(rv[te.reserved]>>8), byte(rv[te.reserved])
				}
			}
		}
		h.Extensions = append(h.Extensions, Extension{Type: typ, Data: body})
	}
	if f.Early {
		h.Extensions = slices.Insert(h.Extensions, mrand.IntN(len(h.Extensions)+1), Extension{Type: ExtEarlyData})
	}
	if f.Ticket != nil {
		h.Extensions = append(h.Extensions, Extension{Type: ExtPreSharedKey, Data: offerTicket(f.Ticket)})
	}
	return h.Marshal()
}

// offerTicket is the body of a pre_shared_key extension that offers one ticket: its age, which
// is masked, and the binder are bytes that only the site can read anything in.
func offerTicket(ticket []byte) []byte {
	age, binder := make([]byte, 4), make([]byte, 32)
	_, _ = rand.Read(age)
	_, _ = rand.Read(binder)
	b := binary.BigEndian.AppendUint16(nil, uint16(2+len(ticket)+len(age)))
	b = binary.BigEndian.AppendUint16(b, uint16(len(ticket)))
	b = append(append(b, ticket...), age...)
	b = binary.BigEndian.AppendUint16(b, uint16(1+len(binder)))
	return append(append(b, byte(len(binder))), binder...)
}

// drawOrder is a fresh permutation of the extensions, with any that must keep
// their place kept: the browser's reserved extensions stay first and last, and
// a pre_shared_key extension is always the very last (TLS 1.3). The captures
// this is built from have no pre_shared_key, so that is only a guard against a
// future capture that does.
func (t *Template) drawOrder() []int {
	var first, free, last, psk []int
	for i, e := range t.exts {
		switch {
		case e.typ == ExtPreSharedKey:
			psk = append(psk, i)
		case e.pin < 0:
			first = append(first, i)
		case e.pin > 0:
			last = append(last, i)
		default:
			free = append(free, i)
		}
	}
	mrand.Shuffle(len(free), func(a, b int) { free[a], free[b] = free[b], free[a] })
	return append(append(append(first, free...), last...), psk...)
}

const (
	ExtPreSharedKey = 41
	ExtEarlyData    = 42
)

func buildSNI(name string) []byte {
	// server_name: a list of one host_name entry.
	entry := append([]byte{0}, byte(len(name)>>8), byte(len(name)))
	entry = append(entry, name...)
	return append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
}

func (t *Template) buildKeyShare(f Fill, reservedGroup uint16) []byte {
	var list []byte
	add := func(group uint16, key []byte) {
		list = append(list, byte(group>>8), byte(group), byte(len(key)>>8), byte(len(key)))
		list = append(list, key...)
	}
	if t.reservedKey != nil { // the browser's key share for the reserved group it offers
		add(reservedGroup, t.reservedKey)
	}
	add(t.hybridGroup, f.HybridKey)
	if t.x25519Len > 0 {
		add(GroupX25519, f.X25519Key)
	}
	return append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
}
