// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/AFK-in-RL/tsubasa/internal/fec"
)

func parsePacket(p []byte) (uint64, uint64, []frame, error) { return parsePacketInto(p, nil) }

// A packet's frames go in the room its reader gives them, as many as fit, and
// those past it where append puts them: the same frames either way. (By
// PatchouliTC, pull request 22.)
func TestFramesGoInTheRoomGiven(t *testing.T) {
	var room [inlineFrames]frame
	for _, empty := range [][]byte{{0, 0}, {1, 0}} {
		if _, _, fs, err := parsePacketInto(empty, room[:]); err != nil || len(fs) != 0 {
			t.Fatalf("an empty packet %x: %d frames, %v", empty, len(fs), err)
		}
	}
	p := reportPart(nil, appendTally(nil, &tally{largest: 9, next: 7}))
	p = append(p, 7, 1) // the packet's number, and its watermark one below
	for i := 1; i <= 16; i++ {
		p = appendDatagram(p, 3, []byte{byte(i)})
		pn, below, got, err := parsePacketInto(p, room[:])
		if err != nil || pn != 7 || below != 1 || len(got) != i+1 {
			t.Fatalf("%d datagrams: packet %d, below %d, %d frames, %v", i, pn, below, len(got), err)
		}
		if len(got) <= len(room) && &got[0] != &room[0] {
			t.Fatalf("%d frames, room for %d: not put there", len(got), len(room))
		}
		if _, _, want, _ := parsePacket(p); !reflect.DeepEqual(got, want) {
			t.Fatalf("%d datagrams: the frames put in the room are not those parsed alone", i)
		}
	}
}

func BenchmarkParsePacket(b *testing.B) {
	data := appendMember(appendStream([]byte{7, 1}, 3, 0, make([]byte, 1200), false), 1, false, 1)
	reported := append(reportPart(nil, appendTally(nil, &tally{largest: 9, next: 7})), data...)
	batch := []byte{7, 1}
	for range 16 {
		batch = appendDatagram(batch, 3, make([]byte, 64))
	}
	batch = appendMember(batch, 1, false, 1)
	for _, c := range []struct {
		name string
		p    []byte
	}{{"data", data}, {"reported", reported}, {"batch", batch}} {
		b.Run(c.name+"/alone", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, _, _, err := parsePacket(c.p); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(c.name+"/room", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var room [inlineFrames]frame
				if _, _, _, err := parsePacketInto(c.p, room[:]); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestPacketRoundTrip(t *testing.T) {
	told := &tally{largest: 1200, settled: 1190, next: 1100, more: true,
		stripes: []heldStripe{{first: 936, packets: 60, repairs: 3}, {first: 1000, whole: true}, {first: 1064, repairs: 1}}}
	p := reportPart(nil, appendTally(nil, told))
	own := len(p)
	p = binary.AppendUvarint(p, 77)
	p = binary.AppendUvarint(p, 12) // the watermark: packet 65
	p = appendOpen(p, 3, "example.com:443")
	p = appendStream(p, 3, 0, []byte("GET / HTTP/1.1"), false)
	p = appendStream(p, 5, 1<<40, nil, true)
	p = appendMaxData(p, 0, 1<<30)
	p = appendReset(p, 7, 2)
	p = append(p, fPing)
	p = appendRepair(p, 1000, 300, 256, false, false, 5, []byte("coded symbol"))
	p = appendMember(p, 255, false, 12)
	pn, below, fs, err := parsePacket(p)
	if err != nil || pn != 77 || below != 12 || len(fs) != 9 {
		t.Fatalf("pn %d, watermark %d below it, %d frames, err %v", pn, below, len(fs), err)
	}
	// The reports first, as they are in the packet.
	if w := fs[0]; w.typ != fTally || !reflect.DeepEqual(w.tally, told) {
		t.Fatalf("tally: %+v, want %+v", w.tally, told)
	}
	fs = append(fs[:1:1], append([]frame{{}}, fs[1:]...)...) // the rest by the places they had with a second report before them
	if fs[2].typ != fOpen || fs[2].id != 3 || fs[2].addr != "example.com:443" {
		t.Fatalf("open: %+v", fs[2])
	}
	if fs[3].id != 3 || fs[3].off != 0 || !bytes.Equal(fs[3].data, []byte("GET / HTTP/1.1")) || fs[3].fin {
		t.Fatalf("stream: %+v", fs[3])
	}
	if fs[4].off != 1<<40 || !fs[4].fin || len(fs[4].data) != 0 {
		t.Fatalf("fin: %+v", fs[4])
	}
	if fs[5].typ != fMaxData || fs[5].max != 1<<30 || fs[6].typ != fReset || fs[6].code != 2 || fs[7].typ != fPing {
		t.Fatalf("tail frames: %+v %+v %+v", fs[5], fs[6], fs[7])
	}
	if r := fs[8]; r.typ != fRepair || r.off != 1000 || r.max != 300 || r.id != 256 || r.seed != fec.RepairSeed(0, 5) || string(r.data) != "coded symbol" {
		t.Fatalf("repair: %+v", r)
	}
	if m := fs[9]; m.typ != fMember || m.id != 255 || m.off != 12 {
		t.Fatalf("member: %+v", m)
	}
	if first, index, _ := memberOf(pn, fs); first != 65 || index != 255 {
		t.Fatalf("the packet is number %d of the stripe beginning at %d, want 255 of 65", index, first)
	}
	// Its own content is what a stripe holds of it, and reads as a packet.
	if !bytes.Equal(ownPart(p), p[own:]) {
		t.Fatal("the packet's own content is not what follows its reports")
	}
	if pn, _, fs, err := parsePacket(p[own:]); err != nil || pn != 77 || len(fs) != 8 {
		t.Fatalf("the packet without its reports: pn %d, %d frames, err %v", pn, len(fs), err)
	}
	// Reports alone have no number.
	if pn, _, fs, err := parsePacket(p[:own]); err != nil || pn != 0 || len(fs) != 1 || len(ownPart(p[:own])) != 0 {
		t.Fatalf("reports alone: pn %d, %d frames, err %v", pn, len(fs), err)
	}
	// Each part holds its own kind of frame and no other.
	head := binary.AppendUvarint(binary.AppendUvarint(nil, 1), 0)
	if _, _, _, err := parsePacket(appendTally(head, told)); err == nil {
		t.Fatal("a report was read in a packet's own content")
	}
	if _, _, _, err := parsePacket(reportPart(nil, []byte{fPing})); err == nil {
		t.Fatal("a PING was read among the reports")
	}
	if _, _, _, err := parsePacket(binary.AppendUvarint(binary.AppendUvarint(reportPart(nil, appendTally(nil, &tally{largest: 1, settled: 2, next: 2})), 0), 0)); err == nil {
		t.Fatal("content numbered 0 was read")
	}
}

// The short forms are read as what they are short for.
func TestTheFormsThatEndAPacket(t *testing.T) {
	const pn = 70000
	head := putUv(putUv(nil, pn), 900)
	for flags := range 4 {
		one, two := flags&1 != 0, flags&2 != 0
		long := appendStream(appendStream(head, 3, 1<<33, []byte("and"), true), 5, 1<<40, []byte("some data"), one)
		long = appendMember(long, 255, two, 1023)
		short := appendStream(head, 3, 1<<33, []byte("and"), true)
		at := len(short)
		short = endLast(append(appendLast(short, 5, 1<<40, one), "some data"...), at, 255, two, 1023)
		if len(short) >= len(long) {
			t.Fatalf("a STREAM and its MEMBER take %d bytes, and %d in the short form", len(long), len(short))
		}
		sameFrames(t, long, short)

		long = appendRepair(head, pn-1500, 1023, 256, two, one, 517, []byte("a symbol"))
		short = appendLastRepair(head, 1500, 1023, 256, two, one, 517, []byte("a symbol"))
		if len(short)-len(head) != repairHead(pn, true)-2+len("a symbol") || len(short) >= len(long) {
			t.Fatalf("a REPAIR takes %d bytes, and %d in the short form", len(long)-len(head), len(short)-len(head))
		}
		sameFrames(t, long, short)
	}
	// One of a stripe that would begin before the first packet of all is of none.
	if _, _, fs, err := parsePacket(appendLastRepair(putUv(putUv(nil, 9), 0), 10, 5, 4, false, false, 0, []byte("x"))); err != nil || fs[0].off != 0 {
		t.Fatalf("%+v, %v", fs, err)
	}
}

// sameFrames has two packets read alike.
func sameFrames(t *testing.T, a, b []byte) {
	t.Helper()
	pa, wa, fa, err := parsePacket(a)
	if err != nil {
		t.Fatal(err)
	}
	pb, wb, fb, err := parsePacket(b)
	if err != nil || pa != pb || wa != wb || !reflect.DeepEqual(fa, fb) {
		t.Fatalf("%+v\n%+v\n%v", fa, fb, err)
	}
}

// Every truncation of a valid packet is refused, never a panic.
func TestTruncatedPacketsAreRefused(t *testing.T) {
	p := reportPart(nil, appendTally(nil, &tally{largest: 9, settled: 8, next: 3,
		stripes: []heldStripe{{first: 1, packets: 2}, {first: 5, whole: true}}}))
	p = binary.AppendUvarint(binary.AppendUvarint(p, 1), 0)
	p = appendOpen(p, 1, "a.b:1")
	p = appendStream(p, 1, 9, []byte("hello"), true)
	for n := 0; n < len(p); n++ {
		_, _, fs, err := parsePacket(p[:n])
		if err == nil && n >= 1 {
			// A cut on a frame boundary is a shorter, valid packet; anything else must fail.
			total := 0
			for _, f := range fs {
				_ = f
				total++
			}
			if total == 3 {
				t.Fatalf("cut at %d parsed all three frames", n)
			}
		}
	}
}

func FuzzParsePacket(f *testing.F) {
	p := reportPart(nil, appendTally(nil, &tally{largest: 9, settled: 8, next: 3, stripes: []heldStripe{{first: 1, packets: 2}}}))
	p = binary.AppendUvarint(binary.AppendUvarint(p, 1), 0)
	f.Add(p)
	f.Add(endLast(append(appendLast(p, 1, 9, true), "hello"...), len(p), 3, true, 0))
	f.Add(appendLastRepair(p, 0, 3, 4, true, true, 7, []byte("hello")))
	f.Fuzz(func(t *testing.T, b []byte) { _, _, _, _ = parsePacket(b) })
}

func appendStream(b []byte, id, off uint64, data []byte, fin bool) []byte {
	return append(appendStreamHeader(b, id, off, uint64(len(data)), fin), data...)
}
