// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package frame

import (
	"bytes"
	"reflect"
	"testing"
)

func TestStreamFrameRoundTrip(t *testing.T) {
	data := []byte("stream layer packet")
	b, err := BuildStream(0xA1B2C3D4, data, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 64 {
		t.Fatalf("padded to %d, want 64", len(b))
	}
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TypeStream || f.Token != 0xA1B2C3D4 || !bytes.Equal(f.Data, data) {
		t.Fatalf("got %+v", f)
	}
	for n := 0; n < StreamHdr+len(data); n++ {
		if _, err := Parse(b[:n]); err == nil {
			t.Fatalf("a frame cut to %d bytes parsed", n)
		}
	}
}

// A frame in its short form is read as what it is short for, its numbers cut to their last
// bytes and its data all that is behind them; one cut short of those is refused.
func TestShortForms(t *testing.T) {
	data := []byte("some data")
	for _, c := range []struct {
		plain []byte
		head  int
		want  Frame
	}{
		{AppendStreamShort([]byte("ahead"), 0x01020304, data)[5:], StreamShort, Frame{Type: TypeStream, Token: 4}},
		{AppendDataShort(nil, data, 0x01020304), DataShort, Frame{Type: TypeData, Seq: 0x020304}},
		{BuildFecDataShort(0x01020304, 127, data), FecDataShort, Frame{Type: TypeFecData, FecGen: 0x0304, FecIdx: 127}},
		{BuildFecRepairShort(0x01020304, 128, 9, data), FecRepairShort, Frame{Type: TypeFecRepair, FecGen: 0x0304, FecK: 128, FecE: uint16(len(data)), FecIdx: 9}},
	} {
		c.want.Short, c.want.Data = true, data
		if len(c.plain) != c.head+len(data) || TypeOf(c.plain) != c.want.Type {
			t.Fatalf("%d bytes of type %#x, want %d of %#x", len(c.plain), TypeOf(c.plain), c.head+len(data), c.want.Type)
		}
		if got, err := Parse(c.plain); err != nil || !reflect.DeepEqual(got, c.want) {
			t.Fatalf("read as %+v, %v; want %+v", got, err, c.want)
		}
		for n := 1; n < c.head; n++ {
			if _, err := Parse(c.plain[:n]); err == nil {
				t.Fatalf("%d bytes of %x were taken for a frame", n, c.plain)
			}
		}
	}
}

// BuildStream encodes one STREAM frame of plaintext length
// max(padTo, StreamHdr+len(data)).
func BuildStream(token uint32, data []byte, padTo int) ([]byte, error) {
	return AppendStream(nil, token, data, padTo)
}
