// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"crypto/mlkem"
	"errors"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/fec"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
)

// The post-quantum exchange (crypto.CapPQ).
//
// The handshake's two datagrams are 128 bytes each on purpose: small enough to
// pass a path that drops datagrams by size before anything is known about it. An
// ML-KEM-768 encapsulation key is 1184 bytes and its ciphertext 1088, so they
// cannot ride there. They cross inside the session the handshake made instead,
// cut into symbols that each fill a datagram of a handshake's size: from
// crypto.HSPadTo to crypto.HSMax, drawn for each, so that the exchange is not a
// run of datagrams of one length:
//
//	initiator -> responder   the encapsulation key, as n sources and n repairs
//	responder -> initiator   the ciphertext, the same way
//
// Any n symbols rebuild what was cut, so losing up to half of a flight costs
// nothing. The initiator drives what follows: on a timer it sends more of the
// key while it has heard nothing back, and a count of the ciphertext symbols it
// holds, which the responder answers with the number still missing. The
// responder keeps no timer of its own.
//
// Both ends then give the session its second keys (crypto.Session.Upgrade) from
// the shared secret, bound to the key and the ciphertext. Symbols travel under
// the first keys; nothing else does, in either direction, on a session whose
// ends announced the capability, and no application datagram is sealed before
// the second keys exist.
const (
	pqFrame    = crypto.HSPadTo - crypto.Overhead // 100: so that the datagram is a handshake's size
	pqFrameMax = crypto.HSMax - crypto.Overhead   // 252: the largest a handshake datagram is
	pqSymbol   = pqFrame - frame.KEMHdr - 2       // 89 source bytes; a repair carries 2 more

	pqExtra = 8 // repairs past n, the most a decoder takes

	pqKeySymbols    = (mlkem.EncapsulationKeySize768 + pqSymbol - 1) / pqSymbol // 14
	pqCipherSymbols = (mlkem.CiphertextSize768 + pqSymbol - 1) / pqSymbol       // 13
)

var (
	// ErrNotReady is application data offered to a link whose post-quantum
	// exchange has not finished.
	ErrNotReady = errors.New("link: the post-quantum exchange has not finished")
	// ErrFirstKeys is a frame that arrived under the handshake's keys on a session
	// that takes only the exchange under them, or a frame of the exchange that
	// arrived under the second.
	ErrFirstKeys = errors.New("link: frame under the wrong keys for a post-quantum session")
)

// pqSender is one end's symbols of the thing it sends: sources first, then
// repairs, walked round and round.
type pqSender struct {
	frames [][]byte // built KEM frames, not yet sealed
	n      int      // sources
	next   int
}

func newPQSender(blob []byte, source, repair uint8) *pqSender {
	n := (len(blob) + pqSymbol - 1) / pqSymbol
	padded := make([]byte, n*pqSymbol)
	copy(padded, blob)
	s := &pqSender{n: n}
	enc := fec.NewEncoder()
	for i := 0; i < n; i++ {
		src := padded[i*pqSymbol : (i+1)*pqSymbol]
		enc.AddSource(src)
		f, err := frame.BuildKEM(source, uint8(n), uint8(i), 0, src, pqPad())
		if err != nil {
			panic(err) // unreachable: a symbol is far below the frame's limit
		}
		s.frames = append(s.frames, f)
	}
	metas, coded := enc.Seal(n + pqExtra)
	for i, m := range metas {
		f, err := frame.BuildKEM(repair, uint8(n), 0, m.Seed, coded[i], pqPad())
		if err != nil {
			panic(err)
		}
		s.frames = append(s.frames, f)
	}
	return s
}

// take returns the next m symbols.
func (s *pqSender) take(m int) [][]byte {
	out := make([][]byte, 0, m)
	for ; m > 0; m-- {
		out = append(out, s.frames[s.next%len(s.frames)])
		s.next++
	}
	return out
}

// pqReceiver rebuilds what the other end cut.
type pqReceiver struct {
	n, size        int // sources, and the bytes they make
	source, repair uint8
	dec            *fec.Decoder
	got            map[int][]byte      // sources, received or rebuilt
	seen           map[uint32]struct{} // repairs held, by seed
}

func newPQReceiver(size int, source, repair uint8) *pqReceiver {
	return &pqReceiver{
		n: (size + pqSymbol - 1) / pqSymbol, size: size, source: source, repair: repair,
		dec: fec.NewDecoder(1), got: make(map[int][]byte), seen: make(map[uint32]struct{}),
	}
}

// add takes one symbol and reports whether everything is now here.
func (r *pqReceiver) add(f frame.Frame) bool {
	if int(f.KEMN) != r.n || len(r.got) == r.n {
		return len(r.got) == r.n
	}
	var out []fec.Recovered
	switch f.KEMKind {
	case r.source:
		if len(f.Data) != pqSymbol || int(f.KEMIdx) >= r.n {
			return false
		}
		if _, have := r.got[int(f.KEMIdx)]; have {
			return false
		}
		out = r.dec.AddSource(0, int(f.KEMIdx), f.Data)
	case r.repair:
		if len(f.Data) != pqSymbol+2 {
			return false
		}
		r.seen[f.KEMSeed] = struct{}{} // a set: a repair that comes round again is counted once
		out = r.dec.AddRepair(fec.RepairMeta{Gen: 0, K: uint16(r.n), E: uint16(len(f.Data)), Seed: f.KEMSeed}, f.Data)
	}
	for _, rec := range out {
		if rec.Idx < r.n && len(rec.Payload) == pqSymbol {
			r.got[rec.Idx] = rec.Payload
		}
	}
	return len(r.got) == r.n
}

// held is how many symbols count towards rebuilding: sources that arrived as
// themselves and repairs.
func (r *pqReceiver) held() int {
	if len(r.got) == r.n {
		return r.n
	}
	return min(len(r.got)+len(r.seen), r.n-1)
}

func (r *pqReceiver) blob() []byte {
	b := make([]byte, 0, r.n*pqSymbol)
	for i := 0; i < r.n; i++ {
		b = append(b, r.got[i]...)
	}
	return b[:r.size]
}

// pqState is one end of the exchange.
type pqState struct {
	mu sync.Mutex

	initiator bool // PQInitiate was called on this end
	dk        *mlkem.DecapsulationKey768
	key       []byte // the initiator's encapsulation key
	try       uint8  // how many counts it has sent

	out *pqSender   // the key (initiator) or the ciphertext (responder)
	in  *pqReceiver // the ciphertext (initiator) or the key (responder)

	done      atomic.Bool    // the session has its second keys
	confirmed atomic.Bool    // and the other end has shown that it has them too
	answered  map[uint8]bool // responder: the counts it has answered, by try
	failed    error          // the exchange cannot finish on this session

	// lossless: the wire under the link is a stream. A flight is then its sources
	// alone, each sent once: nothing will be lost for the repairs to replace.
	lossless bool
}

// pqPad draws the length one frame of the exchange is padded to. The padding is
// inside the encryption and a receiver ignores it, so this asks nothing of the
// other end.
func pqPad() int { return pqFrame + mrand.IntN(pqFrameMax-pqFrame+1) }

// flight is how many symbols the first sending of a key or a ciphertext is: the
// sources, as many repairs, and up to pqExtra/2 repairs more, drawn, so that the
// flight is not of one length either. Any n symbols rebuild what was cut, so the
// receiver is told nothing about the count.
func (p *pqState) flight() int {
	if p.lossless {
		return p.out.n
	}
	return 2*p.out.n + mrand.IntN(pqExtra/2+1)
}

// SetLossless says that the wire under the link is a stream, which loses
// nothing and waits twice as long each time to send again what it must: a
// question is waited on so too, never longer than most. Call it before the
// link is used.
func (l *Link) SetLossless(most time.Duration) {
	if l.pq != nil {
		l.pq.lossless = true
	}
	l.ps.lossless, l.ps.waitMost = true, most
}

// Lateness is, of a stream's reports whose round trip was sampled, how many
// came later than an answer's time: what the next session over the same way
// starts from (SeedLateness).
func (l *Link) Lateness() (late, answers uint64) {
	l.ps.mu.Lock()
	defer l.ps.mu.Unlock()
	return l.ps.send[0].late, l.ps.send[0].answers
}

// SeedLateness has the link start from what an earlier session over the same
// way counted. Call it before the link is used.
func (l *Link) SeedLateness(late, answers uint64) {
	l.ps.mu.Lock()
	l.ps.send[0].late, l.ps.send[0].answers = late, answers
	l.ps.mu.Unlock()
}

// PQInitiate begins the exchange as the end that made the handshake and returns
// the first datagrams to send. Nil on a session without the capability.
func (l *Link) PQInitiate() ([][]byte, error) {
	if l.pq == nil {
		return nil, nil
	}
	l.pq.mu.Lock()
	defer l.pq.mu.Unlock()
	if l.pq.initiator {
		return nil, errors.New("link: the post-quantum exchange was begun already")
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	p := l.pq
	p.initiator, p.dk, p.key = true, dk, dk.EncapsulationKey().Bytes()
	p.out = newPQSender(p.key, frame.KEMKeySource, frame.KEMKeyRepair)
	p.in = newPQReceiver(mlkem.CiphertextSize768, frame.KEMCipherSource, frame.KEMCipherRepair)
	return l.sealInitial(p.out.take(p.flight())), nil
}

// PQPending reports whether the link is waiting for the exchange: true from the
// handshake until the session has its second keys, false on a session that does
// not do the exchange at all.
func (l *Link) PQPending() bool {
	return l.pq != nil && !l.pq.done.Load()
}

// PQErr is why the exchange cannot finish on this session, if it cannot.
func (l *Link) PQErr() error {
	if l.pq == nil {
		return nil
	}
	l.pq.mu.Lock()
	defer l.pq.mu.Unlock()
	return l.pq.failed
}

// PQTick is the initiator's timer: the datagrams to send when a wait for the
// other end has run out. While nothing of the ciphertext has arrived the key
// may not have either, so more of it goes; and always the count of ciphertext
// symbols held, which the responder answers with what is missing.
func (l *Link) PQTick() [][]byte {
	if l.pq == nil {
		return nil
	}
	l.pq.mu.Lock()
	defer l.pq.mu.Unlock()
	p := l.pq
	if !p.initiator || p.done.Load() {
		return nil
	}
	var frames [][]byte
	held := p.in.held()
	if held == 0 {
		frames = p.out.take((p.out.n + 1) / 2)
	}
	p.try++
	have, err := frame.BuildKEM(frame.KEMHave, uint8(held), p.try, 0, nil, pqPad())
	if err != nil {
		panic(err)
	}
	return l.sealInitial(append(frames, have))
}

// sealInitial seals exchange frames under the handshake's keys. They are not
// part of the traffic the estimator measures.
func (l *Link) sealInitial(frames [][]byte) [][]byte {
	out := make([][]byte, len(frames))
	for i, f := range frames {
		out[i] = l.sess.SealInitial(f)
	}
	return out
}

// pqHandle takes one frame of the exchange and returns the datagrams to send
// back, if any.
func (l *Link) pqHandle(f frame.Frame) [][]byte {
	p := l.pq
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed != nil {
		return nil
	}
	switch f.KEMKind {
	case frame.KEMKeySource, frame.KEMKeyRepair: // responder: the initiator's key
		if p.initiator || p.done.Load() {
			return nil
		}
		if p.in == nil {
			p.in = newPQReceiver(mlkem.EncapsulationKeySize768, frame.KEMKeySource, frame.KEMKeyRepair)
		}
		if !p.in.add(f) {
			return nil
		}
		key := p.in.blob()
		ek, err := mlkem.NewEncapsulationKey768(key)
		if err != nil {
			p.failed = err // not a key: the peer holds the session keys and sent this, so it will not get better
			return nil
		}
		shared, ct := ek.Encapsulate()
		if err := l.sess.Upgrade(shared, append(key, ct...)); err != nil {
			p.failed = err
			return nil
		}
		p.out = newPQSender(ct, frame.KEMCipherSource, frame.KEMCipherRepair)
		p.in, p.answered = nil, make(map[uint8]bool)
		p.done.Store(true)
		return l.sealInitial(p.out.take(p.flight()))

	case frame.KEMHave: // responder: what the initiator holds of the ciphertext
		if p.initiator || !p.done.Load() || p.out == nil || p.answered[f.KEMIdx] {
			return nil
		}
		p.answered[f.KEMIdx] = true
		missing := p.out.n - int(f.KEMN)
		if missing <= 0 {
			return nil
		}
		return l.sealInitial(p.out.take(missing + 2))

	case frame.KEMCipherSource, frame.KEMCipherRepair: // initiator: the ciphertext
		if !p.initiator || p.done.Load() {
			return nil
		}
		if !p.in.add(f) {
			return nil
		}
		ct := p.in.blob()
		shared, err := p.dk.Decapsulate(ct)
		if err != nil {
			p.failed = err
			return nil
		}
		if err := l.sess.Upgrade(shared, append(append([]byte(nil), p.key...), ct...)); err != nil {
			p.failed = err
			return nil
		}
		p.dk, p.out, p.in = nil, nil, nil
		p.done.Store(true)
		// Something under the new keys, at once: it is how the responder learns that
		// the ciphertext arrived, and stops keeping it. A packet of no frame: a
		// keepalive says this end is there on the session, which it may yet
		// leave unused (relay answerSilence).
		return [][]byte{l.sealWith(l.ps.pick(), []byte{byte(frame.TypeNone)}, 0, false)}
	}
	return nil
}

// pqConfirm notes a frame that opened under the second keys: the other end has
// them, and the responder's copy of the ciphertext is no longer needed.
func (p *pqState) confirm() {
	if p.confirmed.Load() { // every packet after the first comes this way
		return
	}
	p.mu.Lock()
	if p.done.Load() {
		p.out, p.answered = nil, nil
		p.confirmed.Store(true)
	}
	p.mu.Unlock()
}
