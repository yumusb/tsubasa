// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

const (
	pieceMost = 1<<16 - 128 // bytes that go in one piece: with all that is ahead of them a packet, which has 64 KB
	pieceMin  = 3           // records worth it: the last goes by itself (pieces)
)

// alike is how many of the first of data can go as one run that a card cuts: records of one length, for
// the other end tells by the records where each ends. A first that is none is one.
func alike(data [][]byte) int {
	n := 0
	for n < len(data) && len(data[n]) == len(data[0]) && record(data[n]) == len(data[n]) && n*len(data[0]) <= pieceMost {
		n++
	}
	return max(n, 1)
}

// sealPiece writes what goes ahead of a run: into last for its last datagram, and into whole for those before it, as one
// long segment. A card gives each segment it cuts that header, counts the sequence and the identification on, and finishes
// the checksum. The last alone is pushed (seal). It returns how long each is, 0 before the connection is established.
func (e *Endpoint) sealPiece(whole, last *[hdrMost]byte, run [][]byte) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st != stateEstab {
		return 0
	}
	s, n := e.segment(flagACK, nil), len(run)-1
	if n > 0 {
		long := n * len(run[0])
		putHeader(whole[:], s, long)
		e.sndSeq += uint32(long)
		e.ipID += uint16(n - 1)
		s.seq, s.id = e.sndSeq, e.ident(flagACK)
	}
	s.flags = flagACK | flagPSH
	long := putHeader(last[:], s, len(run[n]))
	complete(last[:long], 0, run[n])
	e.sndSeq += uint32(len(run[n]))
	return long
}
