// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"bytes"
	mrand "math/rand/v2"
	"slices"
)

// A browser lays its hello out so that who looks for the name in it has to read every packet,
// and to put their frames in order. Chrome 159 does it so (quiche's QuicPacketCreator and
// QuicChaosProtector, and 161 flights recorded):
//
//   - A hello too long for one packet is shared out evenly. The first packet has its beginning,
//     as far as the extensions and some bytes more, and its end; the next have what is between.
//   - The padding a packet would have goes into cutting its frames into more of them, into PINGs
//     and into runs of PADDING, all of it in an order drawn for the packet.
//
// Which bytes a packet has is drawn once for a hello. On a path that loses datagrams that makes
// a flight sent again worth the most: any copy of each datagram will do, whichever transmission
// it came in.

// run is some bytes of a stream, from one up to another.
type run struct{ from, to int }

// size is that of a CRYPTO frame that carries them.
func (r run) size() int { return cryptoHeader(r.from, r.to-r.from) + r.to - r.from }

func cryptoHeader(off, n int) int { return 1 + varintLen(uint64(off)) + varintLen(uint64(n)) }

// front draws how much of its beginning the first packet of a hello has.
func front(rng *mrand.Rand) int { return 55 + rng.IntN(32) }

// numberLen is how many bytes a client's Initial packet gives its number in: Chrome's second has two.
func numberLen(number uint64) int {
	if number == 2 {
		return 2
	}
	return 1
}

// share is which bytes of a hello of n each packet has, with room for so many bytes of frames in
// each whose number has one byte. front is how many the first has of the beginning; with 0 each
// has as many as it takes, in order.
func share(n, room, front int) (out [][]run) {
	at, end := 0, n
	if most := cryptoHeader(n-1, n); front > 0 && n > room-2*most {
		packets := (n + room - 1) / (room - most)
		each := (n + most + packets - 1) / packets // in the first, a second frame's header takes its part of it
		at, end = front, n-(each-most-front)
		out = append(out, []run{{0, front}, {end, n}})
	}
	for len(out) == 0 || at < end {
		to := min(end, at+room-numberLen(uint64(len(out)+1))+1-cryptoHeader(at, end-at))
		out = append(out, []run{{at, to}})
		at = to
	}
	return out
}

// scatter is a payload of room bytes with the runs of the stream in it, as a browser scatters
// them; without rng, in order, and PADDING after.
func scatter(rng *mrand.Rand, stream []byte, runs []run, room int) []byte {
	left := room
	for _, r := range runs {
		left -= r.size()
	}
	drawn := rng != nil && left > 0
	if drawn {
		runs = slices.Clone(runs)
		end := runs[len(runs)-1].to
		most := cryptoHeader(end, end-runs[0].from)
		for range 2 + rng.IntN(9) {
			i := rng.IntN(len(runs))
			r := runs[i]
			if left < most || r.to-r.from < 2 {
				continue
			}
			cut := r.from + 1 + rng.IntN(r.to-r.from-1)
			a, b := run{r.from, cut}, run{cut, r.to}
			left -= a.size() + b.size() - r.size()
			runs[i] = a
			runs = append(runs, b)
		}
	}
	var frames [][]byte
	for _, r := range runs {
		frames = append(frames, AppendCryptoFrame(nil, uint64(r.from), stream[r.from:r.to], 0, 0))
	}
	if drawn {
		pings := min(2+rng.IntN(9), left)
		for range pings {
			frames = append(frames, []byte{FramePing})
		}
		left -= pings
		for range len(frames) {
			n := rng.IntN(left + 1)
			frames = append(frames, make([]byte, n))
			left -= n
		}
	}
	frames = append(frames, make([]byte, left))
	if drawn {
		rng.Shuffle(len(frames), func(a, b int) { frames[a], frames[b] = frames[b], frames[a] })
	}
	return bytes.Join(frames, nil)
}
