// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package sizing decides how an application frame must be chopped and/or padded
// before it goes on the wire, so that no resulting UDP datagram lands inside a
// middlebox's drop window (a packet-length black hole such as the one qbreak
// locates) while never exceeding the path MTU (IP fragmentation is itself
// commonly dropped wholesale, so we must avoid it too).
//
// All arithmetic is done in "wire bytes" = the size of the UDP payload as the
// filter sees it. The caller maps that to other units:
//
//	IP total length = wire + 28   (20 IPv4 + 8 UDP)
//	UDP length      = wire + 8
//
// The forbidden window is expressed in wire bytes. For the canonical qbreak
// finding (IP total [340,560]) that is wire [312,532].
package sizing

import "fmt"

// MaxUDPPayload is the largest IPv4 UDP payload that fits in one IP packet:
// 65535 total bytes minus the 20-byte IPv4 header and 8-byte UDP header.
const MaxUDPPayload = 65507

// Policy selects how an in-window or oversized frame is reshaped.
type Policy int

const (
	// Auto pads up out of the window when there is room below the MTU, and
	// otherwise splits down. This is the right choice for a single contiguous
	// window that sits well below the MTU (the common case).
	Auto Policy = iota
	// PadUp always lifts an in-window frame above the window. Errors if the
	// window reaches the MTU (no legal slot to pad into).
	PadUp
	// Split always fragments an in-window/oversized frame into legal chunks.
	Split
)

func (p Policy) String() string {
	switch p {
	case PadUp:
		return "pad-up"
	case Split:
		return "split"
	default:
		return "auto"
	}
}

// Window is an inclusive forbidden range on the wire UDP-payload length.
// A zero Window (Lo==0 && Hi==0), or any Lo>Hi, means "no window".
type Window struct{ Lo, Hi int }

func (w Window) active() bool { return w.Hi >= w.Lo && w.Hi > 0 }

// Params is an immutable sizing configuration.
type Params struct {
	Overhead int    // crypto + outer header bytes added on top of the inner frame
	DataHdr  int    // inner header bytes for a single (unfragmented) DATA frame
	FragHdr  int    // inner header bytes for one FRAG frame
	MaxWire  int    // largest UDP payload allowed on the wire (stay under to avoid IP frag)
	Win      Window // forbidden wire-payload window
	Policy   Policy
}

// Chunk is one datagram to emit. It carries app bytes [Off:Off+Len] of the
// original application payload. Frag reports whether it must be framed as a
// FRAG (reassembled by the peer) vs a standalone DATA. PadTo is the final
// inner-frame plaintext length (header + data + padding) the framer must reach;
// the padding lives inside the AEAD so the wire shows only its length, never
// where data ends.
type Chunk struct {
	Off, Len int
	Frag     bool
	PadTo    int
}

// Wire returns the on-wire UDP-payload length for a given inner plaintext length.
func (p Params) Wire(plaintext int) int { return p.Overhead + plaintext }

func (p Params) inWin(wire int) bool {
	return p.Win.active() && wire >= p.Win.Lo && wire <= p.Win.Hi
}

// Validate checks that the parameters admit at least one legal datagram size.
func (p Params) Validate() error {
	if p.MaxWire > MaxUDPPayload {
		return fmt.Errorf("sizing: MaxWire %d exceeds max IPv4 UDP payload %d", p.MaxWire, MaxUDPPayload)
	}
	if p.MaxWire <= p.Overhead+p.FragHdr {
		return fmt.Errorf("sizing: MaxWire %d too small for overhead %d + frag header %d",
			p.MaxWire, p.Overhead, p.FragHdr)
	}
	if p.Win.active() && p.Win.Lo <= p.Overhead+p.FragHdr && p.Win.Hi >= p.MaxWire {
		return fmt.Errorf("sizing: window [%d,%d] swallows every legal size up to MaxWire %d",
			p.Win.Lo, p.Win.Hi, p.MaxWire)
	}
	return nil
}

// PlanSingle is a zero-allocation fast path for callers (such as stream frames)
// that require the payload to fit in a single unfragmented datagram.
func (p Params) PlanSingle(app int) (padTo int, ok bool) {
	if app < 0 {
		return 0, false
	}
	plain := p.DataHdr + app
	wire := p.Wire(plain)
	if wire <= p.MaxWire && !p.inWin(wire) {
		return plain, true
	}
	padTargetWire := p.Win.Hi + 1
	canPadUp := p.Win.active() && padTargetWire <= p.MaxWire
	if p.inWin(wire) && wire <= p.MaxWire && p.Policy != Split && canPadUp {
		padPlain := padTargetWire - p.Overhead
		if padPlain < plain {
			padPlain = plain
		}
		return padPlain, true
	}
	return 0, false
}

// Plan returns the datagrams needed to carry app bytes of application payload.
// Every returned chunk is guaranteed to produce a wire length that is both
// <= MaxWire and outside the forbidden window (assuming Validate passes).
func (p Params) Plan(app int) ([]Chunk, error) {
	if app < 0 {
		return nil, fmt.Errorf("sizing: negative app length %d", app)
	}
	// Candidate: a single DATA frame, no padding.
	plain := p.DataHdr + app
	wire := p.Wire(plain)
	if wire <= p.MaxWire && !p.inWin(wire) {
		return []Chunk{{Off: 0, Len: app, Frag: false, PadTo: plain}}, nil
	}

	padTargetWire := p.Win.Hi + 1
	canPadUp := p.Win.active() && padTargetWire <= p.MaxWire

	// In-window but MTU-sized: prefer padding up out of the window.
	if p.inWin(wire) && wire <= p.MaxWire {
		switch {
		case p.Policy == Split:
			return p.split(app)
		case p.Policy == PadUp && !canPadUp:
			return nil, fmt.Errorf("sizing: pad-up impossible, window [%d,%d] reaches MaxWire %d",
				p.Win.Lo, p.Win.Hi, p.MaxWire)
		case canPadUp: // Auto or PadUp
			padPlain := padTargetWire - p.Overhead
			if padPlain < plain {
				padPlain = plain
			}
			return []Chunk{{Off: 0, Len: app, Frag: false, PadTo: padPlain}}, nil
		default: // Auto, window reaches MTU -> must split down
			return p.split(app)
		}
	}

	// Otherwise the single frame is simply too big for the MTU: split.
	return p.split(app)
}

// split chops the app payload into FRAG chunks, each landing at a legal wire
// size. When the window sits below the MTU we pack chunks just under the MTU
// (above the window, few packets); when the window reaches the MTU we keep
// every chunk below the window instead.
func (p Params) split(app int) ([]Chunk, error) {
	var target int
	switch {
	case p.Win.active() && p.Win.Hi < p.MaxWire:
		target = p.MaxWire // pack big, above the window
	case p.Win.active():
		target = p.Win.Lo - 1 // window touches MTU: stay below it
	default:
		target = p.MaxWire // no window: just respect MTU
	}
	perChunk := target - p.Overhead - p.FragHdr
	if perChunk <= 0 {
		return nil, fmt.Errorf("sizing: no legal chunk size (target=%d overhead=%d fraghdr=%d)",
			target, p.Overhead, p.FragHdr)
	}

	var chunks []Chunk
	for off := 0; off < app; off += perChunk {
		n := perChunk
		if off+n > app {
			n = app - off
		}
		plain := p.FragHdr + n
		chunks = append(chunks, Chunk{Off: off, Len: n, Frag: true, PadTo: p.fragPadTo(plain)})
	}
	if len(chunks) == 0 { // app == 0: an empty datagram must still dodge the window
		chunks = append(chunks, Chunk{Off: 0, Len: 0, Frag: true, PadTo: p.fragPadTo(p.FragHdr)})
	}
	return chunks, nil
}

// fragPadTo returns the PadTo for a FRAG chunk carrying `plain` payload bytes:
// when the chunk's wire size would land in the drop-window and a legal slot exists
// above it, pad up past the window; otherwise leave it. Shared by every chunk —
// including the empty-payload (app==0) case — so none can slip into the window.
func (p Params) fragPadTo(plain int) int {
	if p.inWin(p.Wire(plain)) && p.Win.Hi+1 <= p.MaxWire {
		if up := (p.Win.Hi + 1) - p.Overhead; up > plain {
			return up
		}
	}
	return plain
}
