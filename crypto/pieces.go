// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"bytes"
	"crypto/mlkem"
	"errors"
	mrand "math/rand/v2"
	"net/netip"
	"sync"

	"github.com/AFK-in-RL/tsubasa/internal/fec"
)

// The handshake in pieces: the hybrid handshake (hybrid.go) where no datagram has room for an
// ML-KEM key, each being of a length that passes before anything is known of the path.
//
// The init is sent several times over, each time with another piece of the key where its
// padding was, and any n of them make the key. So is the response, with the ciphertext: the
// init that makes the key whole is answered n times, and each that comes after it once. The
// session has the keys that a hybrid handshake gives, after one round trip, and in the place
// of a datagram that is lost another does as well.
//
// A responder that knows nothing of pieces takes the first init for one without, and the
// others for the same again. Its response has none, and the exchange follows (link/pq.go).
const (
	piecesLeast = 8 // a key is cut in so many, or up to piecesMost, drawn: a bigger piece would not fit (HSMax)
	piecesMost  = 10

	pieceHead   = 4  // type and length of the field, n, which of them
	answeredFor = 30 // seconds that a responder keeps what it takes to answer once more
)

// ErrMore is a piece that was taken, of a handshake that is not whole yet or has been already.
var ErrMore = errors.New("crypto: a piece of a handshake")

// cut is a value that goes in pieces, as many as are asked for.
type cut struct {
	b    *fec.Block
	next int
}

func cutIn(v []byte, n int) *cut {
	each := (len(v) + n - 1) / n
	all := make([]byte, n*each)
	copy(all, v)
	src := make([][]byte, n)
	for i := range src {
		src[i] = all[i*each:][:each]
	}
	return &cut{b: fec.NewBlock(src)}
}

// room is how much of a plaintext a piece takes; nothing if there is none to go.
func (c *cut) room() int {
	if c == nil {
		return 0
	}
	return pieceHead + c.b.E()
}

// put writes the next piece as a field: first those the value is cut in, then sums of them.
func (c *cut) put(b []byte) {
	if c == nil {
		return
	}
	n, i := c.b.K(), c.next&0xff
	c.next++
	var p []byte
	if i < n {
		p = c.b.Source(i)
	} else {
		_, p = c.b.Repair(i - n)
	}
	b[0], b[1], b[2], b[3] = fieldPiece, byte(2+len(p)), byte(n), byte(i)
	copy(b[pieceHead:], p)
}

// pieces is a value of size bytes, as it comes.
type pieces struct {
	size int
	have [][]byte // those it was cut in, nil for one that is not here
	sums []fec.Repair
	had  [4]uint64 // which have come
}

// add takes a piece, a field's value, and says whether it is one of these and new.
func (p *pieces) add(v []byte) bool {
	if len(v) < 2 || v[0] == 0 || v[0] > 2*piecesMost {
		return false
	}
	n, i := int(v[0]), int(v[1])
	each := (p.size + n - 1) / n
	if p.have == nil {
		p.have = make([][]byte, n)
	}
	want := each
	if i >= n {
		want += 2 // a sum has the length in front
	}
	if n != len(p.have) || len(v)-2 != want || p.had[i/64]>>(i%64)&1 != 0 {
		return false
	}
	p.had[i/64] |= 1 << (i % 64)
	if v = bytes.Clone(v[2:]); i < n {
		p.have[i] = v
	} else {
		p.sums = append(p.sums, fec.Repair{Seed: fec.RepairSeed(0, i-n), Coded: v})
	}
	return true
}

// whole is the value, nil while there are too few.
func (p *pieces) whole() []byte {
	missing := 0
	for _, s := range p.have {
		if s == nil {
			missing++
		}
	}
	if missing > 0 {
		if !fec.Rebuild(p.have, p.sums, (p.size+len(p.have)-1)/len(p.have)+2, func(i int, s []byte) { p.have[i] = bytes.Clone(s) }) {
			return nil
		}
	}
	v := bytes.Join(p.have, nil)
	if len(v) < p.size {
		return nil // sums of something else than was said
	}
	return v[:p.size]
}

// InPieces has the handshake bring post-quantum keys with it, before the first Hello.
func (i *Initiator) InPieces() error {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return err
	}
	i.dk, i.ek = dk, dk.EncapsulationKey().Bytes()
	i.out = cutIn(i.ek, piecesLeast+mrand.IntN(piecesMost-piecesLeast+1))
	return nil
}

// Pieces is how many Hellos it takes, each another datagram, to have the responder answer.
func (i *Initiator) Pieces() int {
	if i.out == nil {
		return 1
	}
	return i.out.b.K()
}

// began is a handshake in pieces at the responder.
type began struct {
	from netip.Addr
	key  int // it is under, of the responder's

	mu      sync.Mutex
	in      pieces // of the initiator's key
	out     *cut   // the ciphertext, once that is whole
	ephS    []byte
	sid     uint32
	version uint8
}

// takePiece takes piece p of a handshake under key, and returns what to answer now. The
// session comes with the piece that makes it whole; with any other the error is ErrMore.
func (r *Responder) takePiece(key int, psk, ephC, p []byte, init initSaid, version uint8, from netip.Addr) (resp [][]byte, s *Session, err error) {
	b, err := r.once(ephC, init.now, &began{from: from, key: key, in: pieces{size: HybridKEMKeySize}})
	if err != nil {
		return nil, nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.from != from || b.key != key || !b.in.add(p) {
		return nil, nil, ErrReplay // somebody has recorded it
	}
	say, more := 1, ErrMore
	if b.out == nil {
		kemKey := b.in.whole()
		if kemKey == nil {
			return nil, nil, ErrMore
		}
		var ct []byte
		if b.ephS, ct, s, err = r.hybrid(psk, ephC, kemKey, version, init.caps); err != nil {
			return nil, nil, err
		}
		n := len(b.in.have)
		b.out, b.sid, b.version = cutIn(ct, n), s.ID(), version
		b.in.have, b.in.sums = make([][]byte, n), nil
		say, more = n, nil
	}
	for range say {
		one, err := r.respond(psk, ephC, b.ephS, init.now, b.sid, []byte{b.version}, b.out)
		if err != nil {
			return nil, nil, err
		}
		resp = append(resp, one)
	}
	return resp, s, more
}
