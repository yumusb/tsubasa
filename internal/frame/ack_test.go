// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package frame

import (
	"bytes"
	"testing"
)

func TestAReportIsReadAsItWasWritten(t *testing.T) {
	want := Ack{Path: 5, Ctr: 1<<63 | 5<<56 | 123456789, Packets: 4242, Bytes: 987654321, RecvAt: 1 << 40, Hold: 19999}
	b := AppendAck(nil, want)
	if len(b) != AckLen {
		t.Fatalf("a report is %d bytes, and AckLen %d", len(b), AckLen)
	}
	if got, ok := ParseAck(b); !ok || got != want {
		t.Fatalf("read as %+v (%v), want %+v", got, ok, want)
	}
	if _, ok := ParseAck(b[:AckLen-1]); ok {
		t.Fatal("a report cut short was read")
	}
}

// Fields are behind the frame and its padding, and the frame is as it would
// be without them: whoever does not look for fields reads the same frame.
func TestFieldsRideBehindAFrameAndItsPadding(t *testing.T) {
	data, err := BuildData([]byte("the frame"), 9, 40)
	if err != nil || len(data) != 40 {
		t.Fatal(len(data), err)
	}
	var fields []byte
	fields = AppendField(fields, FieldSeen, []byte{FieldFEC, 0, 3})
	fields = AppendField(fields, 0x7e, []byte("a tag nobody knows"))
	fields = AppendField(fields, FieldReport, AppendAck(nil, Ack{Path: 2, Packets: 7}))
	plain := Join(data, fields)
	if len(plain) != len(data)+FieldsLen(fields) || data[0] != byte(TypeData) {
		t.Fatalf("%d bytes of a frame of %d and fields of %d; the frame's first byte is now %#x", len(plain), len(data), len(fields), data[0])
	}
	plain[0] |= FlagWant
	body, got, want, err := Split(plain)
	if err != nil || !want || !bytes.Equal(body, data) || !bytes.Equal(got, fields) {
		t.Fatalf("split: %v, asking %v, a frame of %d bytes, fields of %d", err, want, len(body), len(got))
	}
	if f, err := Parse(body); err != nil || f.Type != TypeData || f.Seq != 9 || string(f.Data) != "the frame" {
		t.Fatalf("the frame: %+v, %v", f, err)
	}
	var tags []byte
	for rest := got; len(rest) > 0; {
		tag, v, more, ok := NextField(rest)
		if !ok {
			t.Fatalf("fields cut short at %x", rest)
		}
		if tag == FieldReport {
			if a, ok := ParseAck(v); !ok || a.Path != 2 || a.Packets != 7 {
				t.Fatalf("the report: %+v", a)
			}
		}
		tags, rest = append(tags, tag), more
	}
	if !bytes.Equal(tags, []byte{FieldSeen, 0x7e, FieldReport}) {
		t.Fatalf("tags %x", tags)
	}
	// With none, a frame is all there is.
	body, got, want, err = Split(append([]byte(nil), data...))
	if err != nil || want || len(got) != 0 || !bytes.Equal(body, data) {
		t.Fatalf("a frame by itself: %v, asking %v, fields %x", err, want, got)
	}
	if FieldsLen(nil) != 0 {
		t.Fatal("no fields take room")
	}
}

// What says it has fields and has not room for what it says is not taken
// apart at all; and a field said to be longer than what is left is none.
func TestFieldsCutShortAreRefused(t *testing.T) {
	for name, plain := range map[string][]byte{
		"nothing":                       {},
		"the flag and no length":        {byte(TypeKeepalive) | FlagFields},
		"a length past the datagram":    {byte(TypeKeepalive) | FlagFields, 0xff, 0xff},
		"a length that leaves no frame": {byte(TypeKeepalive) | FlagFields, 0, 2},
	} {
		if body, fields, _, err := Split(plain); err == nil {
			t.Errorf("%s: taken as a frame of %d bytes and fields of %d", name, len(body), len(fields))
		}
	}
	// The least there is: a frame of one byte, and one empty field.
	body, fields, _, err := Split([]byte{byte(TypeKeepalive) | FlagFields, FieldWantHops, 0, 0, 2})
	if err != nil || len(body) != 1 || body[0] != byte(TypeKeepalive) || !bytes.Equal(fields, []byte{FieldWantHops, 0}) {
		t.Fatalf("%v: a frame %x, fields %x", err, body, fields)
	}
	for _, b := range [][]byte{{FieldPorts}, {FieldPorts, 200, 1, 2}} {
		if tag, v, _, ok := NextField(b); ok {
			t.Errorf("%x read as tag %#x with %d bytes", b, tag, len(v))
		}
	}
}

// FieldsLen is how much longer fields make a plaintext.
func FieldsLen(fields []byte) int {
	if len(fields) == 0 {
		return 0
	}
	return len(fields) + 2
}
