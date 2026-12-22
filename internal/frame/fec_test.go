// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package frame

import (
	"bytes"
	"testing"
)

func TestFecDataWrapsInnerFrame(t *testing.T) {
	inner, _ := BuildData([]byte("payload"), 0, 50) // a normal DATA frame
	wire := BuildFecData(0x11223344, 7, inner)
	f, err := Parse(wire)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TypeFecData || f.FecGen != 0x11223344 || f.FecIdx != 7 {
		t.Fatalf("bad fecdata parse: %+v", f)
	}
	if !bytes.Equal(f.Data, inner) {
		t.Fatal("inner frame not preserved")
	}
	// The inner frame re-parses to the original DATA.
	inF, err := Parse(f.Data)
	if err != nil || inF.Type != TypeData || string(inF.Data) != "payload" {
		t.Fatalf("inner reparse: %+v err=%v", inF, err)
	}
}

func TestFecRepairRoundTrip(t *testing.T) {
	coded := bytes.Repeat([]byte{0xAB}, 120)
	wire := BuildFecRepair(42, 8, 120, 0xCAFEBABE, coded, 600) // padded to dodge a window
	if len(wire) != 600 {
		t.Fatalf("padded len %d, want 600", len(wire))
	}
	f, err := Parse(wire)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TypeFecRepair || f.FecGen != 42 || f.FecK != 8 || f.FecE != 120 || f.FecSeed != 0xCAFEBABE {
		t.Fatalf("bad repair parse: %+v", f)
	}
	if !bytes.Equal(f.Data, coded) {
		t.Fatal("coded payload not preserved")
	}
}
