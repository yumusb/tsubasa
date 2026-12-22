// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package reorder is a receive-side resequencing buffer for the tunnel's inner
// datagram stream.
//
// tsubasa carries the application's own transport (often TCP) end-to-end over an
// unreliable UDP wire. When the path reorders wire datagrams — common on long
// international routes that spread packets across several links — the inner
// TCP sees out-of-order segments, emits duplicate ACKs, and the sender triggers
// spurious fast-retransmits that collapse its congestion window. (QUIC-based
// transports tolerate reordering natively; an IP/TCP-carrying tunnel must
// resequence.)
//
// Buffer restores send order using a per-link sequence number stamped on each
// inner DATA/FRAG frame, as a processor's reorder buffer restores program
// order: every sequence number from the head on has a slot in a ring, a packet
// takes the slot of its number whenever it arrives, and packets leave from the
// head alone, in order, the moment the head's slot is filled. An arrival in
// order passes straight through. Only the head is ever waited for, so there is
// one time to keep: when the packet at the head, missing, is given up
// (Deadline) -- a hold after the first packet behind it arrived -- and the
// head then moves on to the next packet that is there. A packet too far ahead
// for the ring has the head give way until it fits.
//
// Sequence numbers are 32-bit and compared modulo 2^32, so a long-lived session
// that wraps is handled. Buffer is not goroutine-safe.
package reorder

import "time"

// seqLess reports whether a is strictly before b in modulo-2^32 order (the half
// of the space "behind" b). Mirrors TCP/QUIC sequence comparison.
func seqLess(a, b uint32) bool { return int32(a-b) < 0 }

type slot struct {
	payload []byte
	at      time.Time // when it arrived
	full    bool
}

// Buffer resequences an inner datagram stream by sequence number.
type Buffer struct {
	start uint32 // sequence the sender's stream begins at (tsubasa: 0 per link)
	head  uint32 // next sequence to deliver
	ring  []slot // the slot of sequence s is ring[s&mask]
	mask  uint32
	held  int       // slots filled
	span  uint32    // the filled slots lie in [head, head+span)
	since time.Time // when the oldest of the held arrived: the head has been waited for since
	hold  time.Duration

	late      time.Duration        // how long a skipped sequence may still be delivered (0: never)
	skipped   map[uint32]time.Time // sequences given up on, and when
	skipOrder []uint32             // the same sequences, oldest first, bounding the set
}

// New returns a Buffer expecting the sender's stream to begin at `start` (so an
// early packet that the path reordered ahead of `start` is held, not dropped). It
// waits for a missing packet at most `hold`, and holds packets up to depth
// sequence numbers ahead of the one it waits for (rounded up to a power of
// two). Floors are applied (depth>=8, hold>=1ms).
func New(start uint32, depth int, hold time.Duration) *Buffer {
	n := 8
	for n < depth {
		n *= 2
	}
	if hold < time.Millisecond {
		hold = time.Millisecond
	}
	return &Buffer{start: start, head: start, ring: make([]slot, n), mask: uint32(n - 1), hold: hold}
}

// Push offers one inner datagram (seq, payload) that arrived at now, and hands
// emit the datagrams that are now deliverable, in ascending sequence order: the
// payloads as they were passed in. A duplicate or already-passed sequence
// yields nothing.
func (b *Buffer) Push(seq uint32, payload []byte, now time.Time, emit func([]byte)) {
	d := seq - b.head
	switch {
	case d == 0:
		emit(payload)
		b.head++
		if b.span > 0 {
			b.span--
		}
		b.retire(emit)
	case int32(d) < 0:
		if at, ok := b.skipped[seq]; ok {
			delete(b.skipped, seq) // late or not, at most once
			if now.Sub(at) <= b.late {
				emit(payload) // given up on, yet here after all: deliver it late
			}
		}
		// else old or a duplicate: already delivered, or skipped too long ago
	default:
		if d >= uint32(len(b.ring)) {
			// No slot that far ahead: the head gives way until there is one,
			// and the packet is taken as it finds the buffer then.
			b.skipTo(seq-uint32(len(b.ring))+1, now, emit)
			b.Push(seq, payload, now, emit)
			return
		}
		s := &b.ring[seq&b.mask]
		if s.full {
			return // a duplicate of one held
		}
		*s = slot{payload, now, true}
		if b.held == 0 {
			b.since = now
		}
		b.held++
		b.span = max(b.span, d+1)
	}
}

// Deadline is when the packet at the head is given up, if packets are held
// behind it; the zero time when none are. Release at or after it moves the
// head on.
func (b *Buffer) Deadline() time.Time {
	if b.held == 0 {
		return time.Time{}
	}
	return b.since.Add(b.hold)
}

// Release gives up the packet at the head once its deadline has come, and
// hands emit what is deliverable then, in order; and so on for the next
// missing one, if its time has come too. It does nothing before the deadline.
func (b *Buffer) Release(now time.Time, emit func([]byte)) {
	for b.held > 0 && now.Sub(b.since) >= b.hold {
		first := b.head
		for !b.ring[first&b.mask].full {
			first++
		}
		b.skipTo(first, now, emit)
	}
}

// Pending reports how many out-of-order packets are currently held.
func (b *Buffer) Pending() int { return b.held }

// AcceptLate lets a sequence the buffer skipped as lost still be delivered, once,
// if it turns up within window of being skipped. A datagram rebuilt from a
// retransmitted repair arrives after its gap was given up on, and for the
// transport inside, late beats never. A window of 0, the default, drops every
// sequence behind the stream.
func (b *Buffer) AcceptLate(window time.Duration) {
	b.late = window
	if window <= 0 {
		b.skipped, b.skipOrder = nil, nil
	} else if b.skipped == nil {
		b.skipped = make(map[uint32]time.Time)
	}
}

// Reset returns the buffer to its start sequence and drops anything held. Call it
// when the underlying session re-handshakes, since the peer's sequence space
// restarts (otherwise the fresh low sequences look like old packets).
func (b *Buffer) Reset() {
	b.head, b.held, b.span, b.since = b.start, 0, 0, time.Time{}
	clear(b.ring)
	clear(b.skipped)
	b.skipOrder = b.skipOrder[:0]
}

// skipTo moves the head to sequence to, which is ahead of it: what is held on
// the way is delivered in order, what is missing is given up, and then
// whatever follows without a gap is delivered too.
func (b *Buffer) skipTo(to uint32, now time.Time, emit func([]byte)) {
	gap := b.head                  // the first of the run of missing sequences being passed
	walk := min(to-b.head, b.span) // only the slots of the span can be filled
	for i := uint32(0); i < walk; i++ {
		seq := b.head + i
		s := &b.ring[seq&b.mask]
		if !s.full {
			continue
		}
		b.noteSkipped(gap, seq, now)
		emit(s.payload)
		*s = slot{}
		b.held--
		gap = seq + 1
	}
	b.noteSkipped(gap, to, now)
	b.span -= walk
	b.head = to
	b.retire(emit)
}

// retire delivers the packets at the head for as long as its slot is filled,
// and has since follow what is still held.
func (b *Buffer) retire(emit func([]byte)) {
	for b.span > 0 {
		s := &b.ring[b.head&b.mask]
		if !s.full {
			break
		}
		emit(s.payload)
		*s = slot{}
		b.held--
		b.head++
		b.span--
	}
	if b.held == 0 {
		b.span, b.since = 0, time.Time{}
		return
	}
	// The oldest of what is still held: the head is waited for from when the
	// first packet behind it arrived.
	first := true
	for i := uint32(0); i < b.span; i++ {
		if s := &b.ring[(b.head+i)&b.mask]; s.full && (first || s.at.Before(b.since)) {
			b.since, first = s.at, false
		}
	}
}

// noteSkipped remembers the sequences [from, to) given up on, so they can still be
// delivered late. It keeps the most recent 4 rings of them, and forgets any
// skipped longer ago than the late window.
func (b *Buffer) noteSkipped(from, to uint32, now time.Time) {
	if b.late <= 0 || from == to {
		return
	}
	limit := 4 * len(b.ring)
	if to-from > uint32(limit) {
		from = to - uint32(limit)
	}
	for s := from; s != to; s++ {
		b.skipped[s] = now
		b.skipOrder = append(b.skipOrder, s)
	}
	drop := 0
	for drop < len(b.skipOrder) {
		at, ok := b.skipped[b.skipOrder[drop]]
		if ok && len(b.skipOrder)-drop <= limit && now.Sub(at) <= b.late {
			break
		}
		delete(b.skipped, b.skipOrder[drop])
		drop++
	}
	if drop > 0 {
		b.skipOrder = append(b.skipOrder[:0], b.skipOrder[drop:]...)
	}
}
