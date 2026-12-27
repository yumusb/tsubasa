// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"slices"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// The hybrid handshake under TCP headers, in the form of a browser's TLS 1.3 handshake.
//
// The client sends one record: a ClientHello from the template of Chrome's
// hello over TCP, with the hybrid keys in its key shares and the sealed init in
// the payload of its encrypted_client_hello extension, exactly as over QUIC.
// The server answers as a TLS 1.3 server does on the wire: a ServerHello record
// (its key share the ML-KEM ciphertext and its X25519 key), a ChangeCipherSpec
// record, and application-data records, which is where a server's encrypted
// extensions, certificate and Finished would be and here holds the sealed reply.
// The client answers that with a ChangeCipherSpec record and an application-data
// record of the size of a Finished, and from then on each side sends
// application-data records (tlsseg.go).

const (
	recChangeCipherSpec = 20
	recHandshake        = 22
	recApplicationData  = 23

	recHeaderLen = 5
	recMaxCipher = 1<<14 + 256 // the most a record may carry

	// A server's encrypted flight is its extensions, certificate chain,
	// signature and Finished: a few kilobytes, the size depending on the
	// certificate, in one record or in several. A server that has not been told
	// its site's (SetTLSFlights) sends one record of a size drawn from this range.
	tlsFlightMin = 2400
	tlsFlightMax = 4400
	// To who comes again its extensions alone are the first of two records.
	tlsAgainMin = 72
	tlsAgainMax = 96

	tlsReplyMin = echNonceLen + crypto.HybridReplyMin // the smallest record that can hold the sealed reply
	tlsAlertLen = 2 + 1 + 16                          // a server's word that it does not go on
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

// SetTLSFlights gives the server what the site named name, or any that it was given nothing of
// with name "", answered a browser over TCP: its own answers to who asks for that name take one of
// these shapes from now on, drawn, for a site's answers differ by a byte or two from one connection
// to the next. With none it forgets the site.
func (s *Server) SetTLSFlights(name string, fs []TLSFlight) {
	if len(fs) == 0 {
		s.tlsFlights.Delete(name)
		return
	}
	s.tlsFlights.Store(name, slices.Clone(fs))
}

// tlsFlight is the shape of an answer to who asks for name, if there is one to take.
func (s *Server) tlsFlight(name string) (f TLSFlight, ok bool) {
	fs, ok := s.tlsFlights.Load(name)
	if !ok {
		if fs, ok = s.tlsFlights.Load(""); !ok {
			return f, false
		}
	}
	shapes := fs.([]TLSFlight)
	return shapes[mrand.IntN(len(shapes))], true
}

// ErrRefusedKey is a hello that authenticates under a password the server has
// been told to refuse.
var ErrRefusedKey = errors.New("mimic: a handshake under a refused key")

// readRecord reads one record from r.
func readRecord(r io.Reader) (typ byte, body []byte, err error) {
	var hdr [recHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	size := int(binary.BigEndian.Uint16(hdr[3:]))
	if hdr[1] != 3 || size == 0 || size > recMaxCipher {
		return 0, nil, fmt.Errorf("mimic: a record of type %d, version %#x and %d bytes", hdr[0], hdr[1:3], size)
	}
	body = make([]byte, size)
	_, err = io.ReadFull(r, body)
	return hdr[0], body, err
}

func appendRecord(b []byte, typ byte, version uint16, body []byte) []byte {
	b = append(b, typ, byte(version>>8), byte(version), byte(len(body)>>8), byte(len(body)))
	return append(b, body...)
}

// hybridInitOf reads the hybrid init a ClientHello carries and the cipher suite
// a server answers it with. ok is false for a hello that is not one of this
// build's: no hybrid key share beside an X25519 one, or a placeholder of a
// length a browser's never has.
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
	if _, ok := x25519ShareOf(ch); !ok {
		return nil, 0, false
	}
	return &crypto.HybridInit{
		X25519: share[crypto.HybridKEMKeySize:],
		KEMKey: share[:crypto.HybridKEMKeySize],
		Nonce:  payload[:echNonceLen],
		Sealed: payload[echNonceLen:],
	}, suite, true
}
