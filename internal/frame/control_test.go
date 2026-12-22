// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package frame

import "testing"

func TestProbeReqRoundTrip(t *testing.T) {
	specs := []ProbeSpec{{Size: 128, Count: 3}, {Size: 600, Count: 2}, {Size: 1400, Count: 1}}
	pl, err := BuildProbeReq(0xDEADBEEF, specs, 60)
	if err != nil {
		t.Fatal(err)
	}
	if len(pl) != 60 {
		t.Fatalf("padded len %d, want 60", len(pl))
	}
	f, err := Parse(pl)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TypeProbeReq || f.Gen != 0xDEADBEEF || len(f.Specs) != 3 {
		t.Fatalf("bad parse: %+v", f)
	}
	if f.Specs[1].Size != 600 || f.Specs[1].Count != 2 {
		t.Fatalf("spec mismatch: %+v", f.Specs)
	}
}

func TestProbeRoundTrip(t *testing.T) {
	pl := BuildProbe(42, 533, 505) // 505 plaintext -> sealed wire 533 with 28B overhead
	if len(pl) != 505 {
		t.Fatalf("padded len %d, want 505", len(pl))
	}
	f, err := Parse(pl)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TypeProbe || f.Gen != 42 || f.ProbeSize != 533 {
		t.Fatalf("bad parse: %+v", f)
	}
}
