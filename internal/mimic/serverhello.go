// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	"crypto/mlkem"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// The TLS 1.3 cipher suites a server here picks from (RFC 8446 appendix B.4).
const (
	SuiteAES128GCMSHA256        = 0x1301
	SuiteAES256GCMSHA384        = 0x1302
	SuiteCHACHA20POLY1305SHA256 = 0x1303
)

// versionTLS13 is the supported_versions value that names TLS 1.3, and
// legacyVersion the ServerHello's legacy_version, which TLS 1.3 fixes at 0x0303.
const (
	versionTLS13  = 0x0304
	legacyVersion = 0x0303
)

// x25519ShareLen is the length of an X25519 public key. It is also the length
// of the X25519 key share on either side of the handshake.
const x25519ShareLen = 32

// The X25519MLKEM768 key shares. The client's is an ML-KEM-768 encapsulation
// key then an X25519 public key; the server's is the ML-KEM-768 ciphertext then
// an X25519 public key.
const (
	hybridClientShareLen = mlkem.EncapsulationKeySize768 + x25519ShareLen // 1216
	hybridServerShareLen = mlkem.CiphertextSize768 + x25519ShareLen       // 1120
)

// hrrRandom is the random that marks a HelloRetryRequest: the SHA-256 of the
// ASCII string "HelloRetryRequest" (RFC 8446 section 4.1.3). This build neither
// sends one nor accepts one.
var hrrRandom = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// ErrHelloRetryRequest is a ServerHello that asks for a second ClientHello.
var ErrHelloRetryRequest = errors.New("mimic: a HelloRetryRequest, which this build does not send or accept")

// ServerHello is a TLS 1.3 ServerHello handshake message. Its extensions are
// kept in the order they came, so that a parsed message marshals back to the
// bytes it was parsed from.
type ServerHello struct {
	Random     []byte // 32 bytes
	SessionID  []byte // the client's legacy_session_id, echoed
	Suite      uint16
	Extensions []Extension
}

// ServerHelloFill is what a server writes into its ServerHello.
type ServerHelloFill struct {
	Random      [32]byte
	SessionID   []byte // the client's legacy_session_id, echoed back
	Suite       uint16
	Group       uint16 // the group the server chose from the client's shares
	KeyExchange []byte // the server's share for that group
	Ticket      bool   // the client's ticket is taken
}

// BuildServerHello writes the ServerHello that answers a client's first flight.
// It carries the two extensions a TLS 1.3 ServerHello has: supported_versions
// naming TLS 1.3, and a key_share holding the one share the server chose.
func BuildServerHello(f ServerHelloFill) ([]byte, error) {
	if !isTLS13Suite(f.Suite) {
		return nil, fmt.Errorf("mimic: suite %#04x is not a TLS 1.3 suite", f.Suite)
	}
	if err := checkShare(f.Group, f.KeyExchange, false); err != nil {
		return nil, err
	}
	if bytes.Equal(f.Random[:], hrrRandom[:]) {
		return nil, ErrHelloRetryRequest
	}
	sh := ServerHello{
		Random:    f.Random[:],
		SessionID: f.SessionID,
		Suite:     f.Suite,
		Extensions: []Extension{
			{Type: ExtSupportedVersions, Data: binary.BigEndian.AppendUint16(nil, versionTLS13)},
			{Type: ExtKeyShare, Data: keyShareEntry(f.Group, f.KeyExchange)},
		},
	}
	if f.Ticket {
		sh.Extensions = append(sh.Extensions, Extension{Type: ExtPreSharedKey, Data: []byte{0, 0}}) // the first there was
	}
	return sh.Marshal(), nil
}

// ParseServerHello reads a ServerHello handshake message: the four-byte
// handshake header and the body. It returns how many bytes the message took.
func ParseServerHello(b []byte) (*ServerHello, int, error) {
	if len(b) < 4 || b[0] != 2 {
		return nil, 0, ErrBadHello
	}
	n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if n > len(b)-4 {
		return nil, 0, ErrBadHello
	}
	r := reader{b: b[4 : 4+n]}
	ver := r.u16()
	rnd := r.bytes(32)
	sid := r.vec8()
	suite := r.u16()
	comp := r.u8()
	exts := r.vec16()
	if r.bad || len(r.b) != 0 || ver != legacyVersion || comp != 0 {
		return nil, 0, ErrBadHello
	}
	if bytes.Equal(rnd, hrrRandom[:]) {
		return nil, 0, ErrHelloRetryRequest
	}
	sh := &ServerHello{
		Random:    append([]byte(nil), rnd...),
		SessionID: append([]byte(nil), sid...),
		Suite:     suite,
	}
	er := reader{b: exts}
	for len(er.b) > 0 {
		t := er.u16()
		d := er.vec16()
		if er.bad {
			return nil, 0, ErrBadHello
		}
		sh.Extensions = append(sh.Extensions, Extension{Type: t, Data: append([]byte(nil), d...)})
	}
	return sh, 4 + n, nil
}

// Marshal writes the ServerHello as a handshake message.
func (s *ServerHello) Marshal() []byte {
	body := binary.BigEndian.AppendUint16(nil, legacyVersion)
	body = append(body, s.Random...)
	body = append(body, byte(len(s.SessionID)))
	body = append(body, s.SessionID...)
	body = binary.BigEndian.AppendUint16(body, s.Suite)
	body = append(body, 0) // legacy_compression_method
	var exts []byte
	for _, e := range s.Extensions {
		exts = binary.BigEndian.AppendUint16(exts, e.Type)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(e.Data)))
		exts = append(exts, e.Data...)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	out := []byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

// SelectedVersion is the version the supported_versions extension names.
func (s *ServerHello) SelectedVersion() (uint16, bool) {
	d, ok := s.extension(ExtSupportedVersions)
	if !ok || len(d) != 2 {
		return 0, false
	}
	return binary.BigEndian.Uint16(d), true
}

// ServerKeyShare is the one key_share entry a ServerHello carries.
func (s *ServerHello) ServerKeyShare() (KeyShare, bool) {
	d, ok := s.extension(ExtKeyShare)
	if !ok || len(d) < 4 || int(binary.BigEndian.Uint16(d[2:])) != len(d)-4 {
		return KeyShare{}, false
	}
	return KeyShare{Group: binary.BigEndian.Uint16(d), Key: d[4:]}, true
}

func (s *ServerHello) extension(t uint16) ([]byte, bool) {
	for _, e := range s.Extensions {
		if e.Type == t {
			return e.Data, true
		}
	}
	return nil, false
}

// SupportedVersions is the list in the ClientHello's supported_versions
// extension, or nil if it has none or the list does not parse.
func (h *ClientHello) SupportedVersions() []uint16 {
	d, ok := h.Extension(ExtSupportedVersions)
	if !ok || len(d) == 0 || int(d[0]) != len(d)-1 || (len(d)-1)%2 != 0 {
		return nil
	}
	var out []uint16
	for i := 1; i < len(d); i += 2 {
		out = append(out, binary.BigEndian.Uint16(d[i:]))
	}
	return out
}

// ChooseSuite picks the suite a server answers with from those a client offers:
// the first of TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 and
// TLS_CHACHA20_POLY1305_SHA256 that the client offers, in that order.
func ChooseSuite(offered []uint16) (uint16, bool) {
	for _, s := range []uint16{SuiteAES128GCMSHA256, SuiteAES256GCMSHA384, SuiteCHACHA20POLY1305SHA256} {
		if slices.Contains(offered, s) {
			return s, true
		}
	}
	return 0, false
}

// ChooseGroup picks the group a server answers with: X25519MLKEM768, when the
// client sent a share for it of the hybrid's length. This build answers with
// that group alone, so a client that sent none gets no answer from it.
func ChooseGroup(h *ClientHello) (uint16, bool) {
	for _, ks := range h.KeyShares() {
		if ks.Group == GroupX25519MLKEM768 && len(ks.Key) == hybridClientShareLen {
			return ks.Group, true
		}
	}
	return 0, false
}

// CheckServerHello is the check a client makes of a ServerHello against the
// ClientHello it answers (RFC 8446 sections 4.1.3 and 4.2): the session id is
// the one it sent, the suite and the group are ones it offered, the version is
// TLS 1.3, the share has the group's length, and the ServerHello carries no
// extension the ClientHello did not send, nor one twice.
func CheckServerHello(ch *ClientHello, sh *ServerHello) error {
	if !bytes.Equal(sh.SessionID, ch.SessionID) {
		return errors.New("mimic: the ServerHello does not echo the session id")
	}
	if !slices.Contains(ch.CipherSuites, sh.Suite) {
		return fmt.Errorf("mimic: the ServerHello chose suite %#04x, which the ClientHello did not offer", sh.Suite)
	}
	if v, ok := sh.SelectedVersion(); !ok || v != versionTLS13 {
		return errors.New("mimic: the ServerHello does not select TLS 1.3")
	}
	if !slices.Contains(ch.SupportedVersions(), versionTLS13) {
		return errors.New("mimic: the ClientHello does not offer TLS 1.3")
	}
	ks, ok := sh.ServerKeyShare()
	if !ok {
		return errors.New("mimic: the ServerHello has no key share")
	}
	offered := false
	for _, c := range ch.KeyShares() {
		if c.Group == ks.Group {
			offered = true
		}
	}
	if !offered {
		return fmt.Errorf("mimic: the ServerHello's group %#04x was not offered", ks.Group)
	}
	if err := checkShare(ks.Group, ks.Key, false); err != nil {
		return err
	}
	seen := map[uint16]bool{}
	for _, e := range sh.Extensions {
		if seen[e.Type] {
			return fmt.Errorf("mimic: the ServerHello repeats extension %d", e.Type)
		}
		seen[e.Type] = true
		if _, ok := ch.Extension(e.Type); !ok {
			return fmt.Errorf("mimic: the ServerHello carries extension %d, which the ClientHello did not send", e.Type)
		}
	}
	return nil
}

func isTLS13Suite(s uint16) bool {
	return s == SuiteAES128GCMSHA256 || s == SuiteAES256GCMSHA384 || s == SuiteCHACHA20POLY1305SHA256
}

// checkShare says whether key is a share of group the way this build writes and
// reads it. The hybrid group's share is longer on the client's side than on the
// server's; the X25519 share is 32 bytes either way. Other groups are not spoken.
func checkShare(group uint16, key []byte, fromClient bool) error {
	switch group {
	case GroupX25519MLKEM768:
		want := hybridServerShareLen
		if fromClient {
			want = hybridClientShareLen
		}
		if len(key) != want {
			return fmt.Errorf("mimic: an X25519MLKEM768 share of %d bytes, want %d", len(key), want)
		}
	case GroupX25519:
		if len(key) != x25519ShareLen {
			return fmt.Errorf("mimic: an X25519 share of %d bytes, want %d", len(key), x25519ShareLen)
		}
	default:
		return fmt.Errorf("mimic: group %#04x is not one this build speaks", group)
	}
	return nil
}

// keyShareEntry is one KeyShareEntry: the group, the length of the key, the key.
func keyShareEntry(group uint16, key []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, group)
	b = binary.BigEndian.AppendUint16(b, uint16(len(key)))
	return append(b, key...)
}
