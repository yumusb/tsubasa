// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package frame

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/AFK-in-RL/tsubasa/sizing"
)

func TestDataRoundTrip(t *testing.T) {
	data := []byte("hello tsubasa")
	pl, err := BuildData(data, 0xABCD1234, 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(pl) != 200 {
		t.Fatalf("padded length %d, want 200", len(pl))
	}
	f, err := Parse(pl)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TypeData || !bytes.Equal(f.Data, data) {
		t.Fatalf("round trip mismatch: %q", f.Data)
	}
	if f.Seq != 0xABCD1234 {
		t.Fatalf("seq round trip: got %#x want 0xABCD1234", f.Seq)
	}
}

func TestKeepalive(t *testing.T) {
	f, err := Parse(BuildKeepalive(50))
	if err != nil || f.Type != TypeKeepalive {
		t.Fatalf("keepalive parse: %v type=%d", err, f.Type)
	}
}

func TestFragReorderAndDup(t *testing.T) {
	msg := bytes.Repeat([]byte("ABCDEFGH"), 100) // 800 bytes
	total := uint16(len(msg))
	chunk := 250
	var frames [][]byte
	for off := 0; off < len(msg); off += chunk {
		n := chunk
		if off+n > len(msg) {
			n = len(msg) - off
		}
		pl, err := BuildFrag(1, 0x10203040, uint16(off), total, msg[off:off+n], FragHdr+n)
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, pl)
	}
	// Deliver reversed, with each fragment duplicated once.
	re := NewReassembler(0)
	var got []byte
	for i := len(frames) - 1; i >= 0; i-- {
		for d := 0; d < 2; d++ {
			f, err := Parse(frames[i])
			if err != nil {
				t.Fatal(err)
			}
			if f.Seq != 0x10203040 {
				t.Fatalf("frag seq round trip: got %#x", f.Seq)
			}
			if out, done := re.Push(f); done {
				got = out
			}
		}
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("reassembled %d bytes, want %d", len(got), len(msg))
	}
}

func TestReassemblerDoesNotCountOverlappingBytesTwice(t *testing.T) {
	re := NewReassembler(0)
	if got, done := re.Push(Frame{Type: TypeFrag, MsgID: 7, Off: 0, Total: 10, Data: []byte("012345")}); done || got != nil {
		t.Fatalf("first fragment should not complete: %q done=%v", got, done)
	}
	if got, done := re.Push(Frame{Type: TypeFrag, MsgID: 7, Off: 4, Total: 10, Data: []byte("4567")}); done || got != nil {
		t.Fatalf("overlap should not be counted as full coverage: %q done=%v", got, done)
	}
	got, done := re.Push(Frame{Type: TypeFrag, MsgID: 7, Off: 8, Total: 10, Data: []byte("89")})
	if !done || string(got) != "0123456789" {
		t.Fatalf("completion after full coverage = %q done=%v", got, done)
	}
}

func TestReassemblerSameOffsetCanStillFillUncoveredBytes(t *testing.T) {
	re := NewReassembler(0)
	if got, done := re.Push(Frame{Type: TypeFrag, MsgID: 8, Off: 0, Total: 4, Data: []byte("01")}); done || got != nil {
		t.Fatalf("short first fragment should not complete: %q done=%v", got, done)
	}
	got, done := re.Push(Frame{Type: TypeFrag, MsgID: 8, Off: 0, Total: 4, Data: []byte("0123")})
	if !done || string(got) != "0123" {
		t.Fatalf("longer same-offset fragment = %q done=%v", got, done)
	}
}

func TestReassemblerSeparatesReusedMsgIDBySeq(t *testing.T) {
	re := NewReassembler(0)
	if got, done := re.Push(Frame{Type: TypeFrag, MsgID: 9, Seq: 1, Off: 0, Total: 4, Data: []byte("01")}); done || got != nil {
		t.Fatalf("first partial should not complete: %q done=%v", got, done)
	}
	got, done := re.Push(Frame{Type: TypeFrag, MsgID: 9, Seq: 2, Off: 2, Total: 4, Data: []byte("YZ")})
	if done || got != nil {
		t.Fatalf("different seq must not complete with stale bytes: %q done=%v", got, done)
	}
	got, done = re.Push(Frame{Type: TypeFrag, MsgID: 9, Seq: 2, Off: 0, Total: 4, Data: []byte("XY")})
	if !done || string(got) != "XYYZ" {
		t.Fatalf("fresh same-msgID seq completion = %q done=%v", got, done)
	}
}

func TestEmptyFragmentClearsReusedMsgID(t *testing.T) {
	re := NewReassembler(0)
	re.Push(Frame{Type: TypeFrag, MsgID: 10, Seq: 1, Total: 4, Data: []byte("01")})
	if len(re.msgs) != 1 {
		t.Fatalf("partial count = %d, want 1", len(re.msgs))
	}
	got, done := re.Push(Frame{Type: TypeFrag, MsgID: 10, Seq: 2, Total: 0})
	if !done || len(got) != 0 || len(re.msgs) != 0 {
		t.Fatalf("empty completion got=%v done=%v partials=%d", got, done, len(re.msgs))
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := Parse(nil); err == nil {
		t.Fatal("empty should error")
	}
	if _, err := Parse([]byte{byte(TypeData), 0xFF, 0xFF}); err == nil {
		t.Fatal("realLen past buffer should error")
	}
	if _, err := Parse([]byte{0x7F}); err == nil {
		t.Fatal("unknown type should error")
	}
}

// TestPipeline runs the full inner path: sizing.Plan -> Build -> (shuffle) ->
// Parse -> reassemble, and verifies both losslessness and that every emitted
// datagram is a legal wire size.
func TestPipeline(t *testing.T) {
	p := sizing.Params{
		Overhead: 28, DataHdr: DataHdr, FragHdr: FragHdr,
		MaxWire: 1452, Win: sizing.Window{Lo: 312, Hi: 532}, Policy: sizing.Auto,
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(1))
	sizes := []int{0, 1, 50, 311, 504, 505, 530, 600, 1424, 1425, 4096, 60000}
	for _, n := range sizes {
		app := make([]byte, n)
		rng.Read(app)
		chunks, err := p.Plan(n)
		if err != nil {
			t.Fatalf("Plan(%d): %v", n, err)
		}
		// Build every datagram and assert wire legality.
		built := make([][]byte, len(chunks))
		for i, c := range chunks {
			var pl []byte
			if c.Frag {
				pl, err = BuildFrag(7, 0, uint16(c.Off), uint16(n), app[c.Off:c.Off+c.Len], c.PadTo)
			} else {
				pl, err = BuildData(app[c.Off:c.Off+c.Len], 0, c.PadTo)
			}
			if err != nil {
				t.Fatalf("build n=%d chunk %d: %v", n, i, err)
			}
			if len(pl) != c.PadTo {
				t.Fatalf("n=%d chunk %d: built %d bytes, PadTo %d", n, i, len(pl), c.PadTo)
			}
			w := p.Wire(len(pl))
			if w > p.MaxWire || (w >= p.Win.Lo && w <= p.Win.Hi) {
				t.Fatalf("n=%d chunk %d: illegal wire %d", n, i, w)
			}
			built[i] = pl
		}
		// Deliver shuffled and reassemble.
		rng.Shuffle(len(built), func(a, b int) { built[a], built[b] = built[b], built[a] })
		re := NewReassembler(0)
		var got []byte
		gotData := false
		for _, pl := range built {
			f, err := Parse(pl)
			if err != nil {
				t.Fatalf("parse n=%d: %v", n, err)
			}
			switch f.Type {
			case TypeData:
				got = append([]byte(nil), f.Data...)
				gotData = true
			case TypeFrag:
				if out, done := re.Push(f); done {
					got = out
					gotData = true
				}
			}
		}
		if !gotData {
			t.Fatalf("n=%d: never reconstructed", n)
		}
		if !bytes.Equal(got, app) {
			t.Fatalf("n=%d: reconstructed %d bytes, mismatch", n, len(got))
		}
	}
}

// BuildKeepalive encodes a KEEPALIVE frame padded to padTo bytes.
func BuildKeepalive(padTo int) []byte {
	if padTo < 1 {
		padTo = 1
	}
	b := make([]byte, 1, padTo)
	b[0] = byte(TypeKeepalive)
	return zeroPad(b, padTo)
}
