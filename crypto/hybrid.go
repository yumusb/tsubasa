// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"time"
)

// The hybrid handshake: the handshake of this package and the post-quantum exchange that
// otherwise follows it, in one round trip, for a carrier whose first flight has room for an
// ML-KEM-768 key, as a TLS 1.3 ClientHello has:
//
//	initiator -> responder   ephC, the ML-KEM encapsulation key, nonce, sealed(timestamp | fields | padding)
//	responder -> initiator   ephS, the ML-KEM ciphertext,        nonce, sealed(timestamp | session id | fields | padding)
//
// The session has the keys the two-step way would have given it, by the same derivation:
// newSession over the X25519 secret and the pre-shared key, then Upgrade with the ML-KEM secret.
//
// What authenticates is the pre-shared key, as in the plain handshake. Each sealed part is
// under a key derived from it and from the ephemeral keys, with the ML-KEM value of its
// direction bound in as associated data, so that neither end accepts a key or a ciphertext the
// other did not send. How the values are laid out on the wire, and how long the sealed parts
// are, is the carrier's business.
const (
	// HybridKEMKeySize and HybridKEMCipherSize are the lengths of the ML-KEM-768
	// encapsulation key the initiator sends and of the ciphertext it gets back.
	HybridKEMKeySize    = mlkem.EncapsulationKeySize768
	HybridKEMCipherSize = mlkem.CiphertextSize768

	// HybridInitMin and HybridReplyMin are the shortest sealed parts: the
	// timestamp (and, in a reply, the session id), room for the two fields this
	// version writes, and the tag.
	HybridInitMin  = 8 + 16 + tagSize
	HybridReplyMin = 8 + 4 + 16 + tagSize

	hybridLabel = "tsubasa-hybrid-v1|"
)

// HybridInit is what the initiator sends: its X25519 public key, its ML-KEM-768
// encapsulation key, and the sealed part with its nonce.
type HybridInit struct {
	X25519 []byte // 32 bytes
	KEMKey []byte // HybridKEMKeySize bytes
	Nonce  []byte // 12 bytes
	Sealed []byte
}

// HybridReply is what the responder sends back: its X25519 public key, the
// ML-KEM-768 ciphertext, and the sealed part with its nonce.
type HybridReply struct {
	X25519    []byte // 32 bytes
	KEMCipher []byte // HybridKEMCipherSize bytes
	Nonce     []byte // 12 bytes
	Sealed    []byte
}

func hybridInitKey(psk, ephC []byte) []byte {
	return handshakeKey(psk, concat([]byte(hybridLabel+"init|"), ephC))
}

func hybridReplyKey(psk, ephC, ephS []byte) []byte {
	return handshakeKey(psk, concat([]byte(hybridLabel+"reply|"), concat(ephC, ephS)))
}

// hybridSession is the session both ends derive: the plain handshake's, over
// the X25519 secret, upgraded at once with the ML-KEM secret. The capability is
// part of the handshake itself, so it is in the session's set whatever the two
// ends announced.
func hybridSession(psk, dh, ephC, ephS []byte, sid uint32, initiator bool, version uint8, mine, peer Caps, shared, kemKey, kemCipher []byte) (*Session, error) {
	s, err := newSession(psk, dh, ephC, ephS, sid, initiator, version, mine|CapPQ, peer|CapPQ)
	if err != nil {
		return nil, err
	}
	transcript := concat([]byte(hybridLabel), concat(kemKey, kemCipher))
	if err := s.Upgrade(shared, transcript); err != nil {
		return nil, err
	}
	// Nothing is ever sent under the first keys of such a session -- there is no
	// exchange to carry under them -- so it does not keep them: a packet under
	// them, which someone who broke X25519 and held the password could forge,
	// does not open.
	s.phase[0].Store(nil)
	return s, nil
}

// HybridInitiator is the initiator's side of one hybrid handshake.
type HybridInitiator struct {
	psk  []byte
	priv *ecdh.PrivateKey
	dk   *mlkem.DecapsulationKey768
	ek   []byte

	min, max uint8
	caps     Caps
	path     *PathJoin
	gone     bool
}

// PathJoin names a further path of a session. A carrier whose every flow must
// open with a handshake (a look: a flow that began with data would not be the
// connection it looks like) opens each further path of a session with a
// handshake that says so: it authenticates like any other and is answered like
// any other, and no session comes of it at either end.
type PathJoin struct {
	SID  uint32
	Path uint8
	// Back: the flow is in place of one that is over, and what the path has to say goes
	// behind the hello. The answer says whether the session is there (HybridInitiator.Gone).
	Back bool
}

// ForPath makes the handshake one for a further path of a session.
func (i *HybridInitiator) ForPath(j PathJoin) { i.path = &j }

// Gone reports, of a handshake that is finished, that it was for a path of a session the
// responder does not have.
func (i *HybridInitiator) Gone() bool { return i.gone }

// field is the field t of fields, nil if there is none.
func field(fields []byte, t byte) []byte {
	for len(fields) >= 2 && fields[0] != fieldEnd {
		l := int(fields[1])
		if 2+l > len(fields) {
			return nil
		}
		if fields[0] == t {
			return fields[2 : 2+l]
		}
		fields = fields[2+l:]
	}
	return nil
}

// pathOf reads the path field of an init's fields, if there is one.
func pathOf(fields []byte) *PathJoin {
	v := field(fields, fieldPath)
	back := len(v) == 6 && v[5] == 1
	if len(v) != 5 && !back {
		return nil
	}
	return &PathJoin{SID: binary.BigEndian.Uint32(v), Path: v[4], Back: back}
}

// NewHybridInitiator makes the ephemeral keys of one handshake.
func NewHybridInitiator(psk []byte) (*HybridInitiator, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &HybridInitiator{psk: psk, priv: priv, dk: dk, ek: dk.EncapsulationKey().Bytes(),
		min: MinVersion, max: Version, caps: Capabilities}, nil
}

// Offer and Announce are Initiator's, for the same uses.
func (i *HybridInitiator) Offer(min, max uint8) { i.min, i.max = min, max }
func (i *HybridInitiator) Announce(c Caps)      { i.caps = c }

// Init returns what to send. The sealed part is sealedLen bytes, at least
// HybridInitMin: the carrier says how long, to fill the room it has.
func (i *HybridInitiator) Init(sealedLen int) (*HybridInit, error) {
	if sealedLen < HybridInitMin {
		return nil, errors.New("crypto: hybrid init shorter than its fields")
	}
	ephC := i.priv.PublicKey().Bytes()
	aead, err := newGCM(hybridInitKey(i.psk, ephC))
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	pt := make([]byte, sealedLen-tagSize)
	binary.BigEndian.PutUint64(pt, uint64(time.Now().Unix()))
	putFields(pt[8:], []byte{i.min, i.max}, i.caps)
	if i.path != nil {
		// After the two fields every init has: four bytes and ten.
		const at = 8 + 4 + 10
		if len(pt) < at+8 {
			return nil, errors.New("crypto: hybrid init too short for its path field")
		}
		pt[at], pt[at+1] = fieldPath, 5
		binary.BigEndian.PutUint32(pt[at+2:], i.path.SID)
		pt[at+6] = i.path.Path
		if i.path.Back {
			pt[at+1], pt[at+7] = 6, 1
		}
	}
	return &HybridInit{
		X25519: ephC,
		KEMKey: i.ek,
		Nonce:  nonce,
		Sealed: aead.Seal(nil, nonce, pt, concat(ephC, i.ek)), // bound to both keys sent
	}, nil
}

// Finish takes the responder's reply and returns the session, upgraded.
func (i *HybridInitiator) Finish(r *HybridReply) (*Session, error) {
	if len(r.X25519) != pubSize || len(r.KEMCipher) != HybridKEMCipherSize || len(r.Nonce) != nonceSize || len(r.Sealed) < HybridReplyMin {
		return nil, ErrShort
	}
	ephC := i.priv.PublicKey().Bytes()
	aead, err := newGCM(hybridReplyKey(i.psk, ephC, r.X25519))
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, r.Nonce, r.Sealed, concat(r.X25519, r.KEMCipher))
	if err != nil {
		return nil, ErrAuth
	}
	rawTS := binary.BigEndian.Uint64(pt[0:8])
	if rawTS > math.MaxInt64 {
		return nil, ErrStale
	}
	ts, now := int64(rawTS), time.Now().Unix()
	if ts < now-maxSkewS || ts > now+maxSkewS {
		return nil, ErrStale
	}
	sid := binary.BigEndian.Uint32(pt[8:12])
	versions, peerCaps, ok := parseFields(pt[12:])
	if !ok {
		return nil, ErrMalformed
	}
	if sid == 0 { // no session: the responder says which versions it speaks instead
		if len(versions) == 2 {
			return nil, &VersionError{PeerMin: versions[0], PeerMax: versions[1], Min: i.min, Max: i.max}
		}
		return nil, ErrMalformed
	}
	if len(versions) != 1 || versions[0] < i.min || versions[0] > i.max {
		return nil, ErrMalformed // a version that was not offered
	}
	i.gone = bytes.Equal(field(pt[12:], fieldHere), []byte{0})
	peer, err := ecdh.X25519().NewPublicKey(r.X25519)
	if err != nil {
		return nil, err
	}
	dh, err := i.priv.ECDH(peer)
	if err != nil {
		return nil, err
	}
	shared, err := i.dk.Decapsulate(r.KEMCipher)
	if err != nil {
		return nil, ErrAuth
	}
	return hybridSession(i.psk, dh, ephC, r.X25519, sid, true, versions[0], i.caps, peerCaps, shared, i.ek, r.KEMCipher)
}

// AcceptHybrid is AcceptKey for a hybrid handshake: it authenticates the init
// under one of the responder's keys (only >= 0: that one alone), and returns
// the reply to send, of replyLen sealed bytes, with the session and which key
// it was. An init that does not authenticate gets no reply: ErrAuth, and
// nothing to send. With a *VersionError there is a reply and no session, as for
// Accept.
//
// It shares the plain handshake's record of ephemeral keys, so an init is
// accepted once whichever way it came.
func (r *Responder) AcceptHybrid(in *HybridInit, only int, replyLen int) (reply *HybridReply, s *Session, key int, err error) {
	reply, s, key, _, err = r.AcceptHybridPath(in, only, replyLen)
	return reply, s, key, err
}

// AcceptHybridPath is AcceptHybrid that also says whether the handshake was for
// a further path of a session (path is then not nil). Such a handshake is
// answered like any other; the session returned with it is to be let go.
func (r *Responder) AcceptHybridPath(in *HybridInit, only int, replyLen int) (reply *HybridReply, s *Session, key int, path *PathJoin, err error) {
	reply, s, key, pt, err := r.acceptHybrid(in, only, replyLen)
	if len(pt) > 8 {
		path = pathOf(pt[8:])
	}
	return reply, s, key, path, err
}

// acceptHybrid does AcceptHybrid's work, and returns with it the init's
// plaintext, once the init has authenticated and been vetted.
func (r *Responder) acceptHybrid(in *HybridInit, only int, replyLen int) (reply *HybridReply, s *Session, key int, plain []byte, err error) {
	if len(in.X25519) != pubSize || len(in.KEMKey) != HybridKEMKeySize || len(in.Nonce) != nonceSize || len(in.Sealed) < HybridInitMin {
		return nil, nil, 0, nil, ErrShort
	}
	if replyLen < HybridReplyMin {
		return nil, nil, 0, nil, errors.New("crypto: hybrid reply shorter than its fields")
	}
	var pt []byte
	key = -1
	aad := concat(in.X25519, in.KEMKey)
	psks := *r.psks.Load()
	for i, psk := range psks {
		if (only >= 0 && i != only) || psk == nil {
			continue
		}
		aead, err := newGCM(hybridInitKey(psk, in.X25519))
		if err != nil {
			return nil, nil, 0, nil, err
		}
		if pt, err = aead.Open(nil, in.Nonce, in.Sealed, aad); err == nil {
			key = i
			break
		}
	}
	if key < 0 {
		return nil, nil, 0, nil, ErrAuth
	}
	psk := psks[key]
	init, err := readInit(pt)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	if _, err := r.once(in.X25519, init.now, nil); err != nil {
		return nil, nil, 0, nil, err
	}

	version, refused := r.speak(init)
	if refused != nil {
		// A refusal only the holder of the key can read: no session, so the
		// "keys" sent are random bytes of the right lengths.
		none := make([]byte, pubSize+HybridKEMCipherSize)
		if _, err := rand.Read(none); err != nil {
			return nil, nil, 0, nil, err
		}
		reply, err := r.hybridReply(psk, in.X25519, none[:pubSize], none[pubSize:], init.now, 0, []byte{r.min, r.max}, nil, replyLen)
		if err != nil {
			return nil, nil, 0, nil, err
		}
		return reply, nil, key, pt, refused
	}

	ephS, ct, sess, err := r.hybrid(psk, in.X25519, in.KEMKey, version, init.caps)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	var here []byte
	if path := pathOf(pt[8:]); path != nil && path.Back {
		here = []byte{1}
		if r.Here != nil && !r.Here(key, path.SID) {
			here[0] = 0
		}
	}
	reply, err = r.hybridReply(psk, in.X25519, ephS, ct, init.now, sess.ID(), []byte{version}, here, replyLen)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	return reply, sess, key, pt, nil
}

// hybrid is what a responder makes of an initiator's two keys: its own key and the ciphertext,
// which the initiator is to have, and the session.
func (r *Responder) hybrid(psk, ephC, kemKey []byte, version uint8, peerCaps Caps) (ephS, ct []byte, s *Session, err error) {
	ek, err := mlkem.NewEncapsulationKey768(kemKey)
	if err != nil {
		return nil, nil, nil, ErrMalformed // authenticated, and not a key: the peer's fault, and it will not get better
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(ephC)
	if err != nil {
		return nil, nil, nil, err
	}
	dh, err := priv.ECDH(peer)
	if err != nil {
		return nil, nil, nil, err
	}
	ephS = priv.PublicKey().Bytes()
	shared, ct := ek.Encapsulate()
	s, err = hybridSession(psk, dh, ephC, ephS, randSessionID(), false, version, r.caps, peerCaps, shared, kemKey, ct)
	return ephS, ct, s, err
}

// hybridReply seals a reply: timestamp, session id, fields, padding.
func (r *Responder) hybridReply(psk, ephC, ephS, ct []byte, now int64, sid uint32, versions, here []byte, replyLen int) (*HybridReply, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	pt := make([]byte, replyLen-tagSize)
	binary.BigEndian.PutUint64(pt[0:8], uint64(now))
	binary.BigEndian.PutUint32(pt[8:12], sid)
	putFields(pt[12:], versions, r.caps)
	if at := 12 + 2 + len(versions) + 2 + 8; here != nil && len(pt) >= at+3 {
		pt[at], pt[at+1], pt[at+2] = fieldHere, 1, here[0]
	}
	aead, err := newGCM(hybridReplyKey(psk, ephC, ephS))
	if err != nil {
		return nil, err
	}
	return &HybridReply{
		X25519:    ephS,
		KEMCipher: ct,
		Nonce:     nonce,
		Sealed:    aead.Seal(nil, nonce, pt, concat(ephS, ct)), // bound to both values sent
	}, nil
}
