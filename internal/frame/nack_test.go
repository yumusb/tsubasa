// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package frame

import (
	"errors"
	"testing"
)

func TestNackRoundTrip(t *testing.T) {
	entries := []NackEntry{{Gen: 0xFFFFFFFE, Have: 15, Try: 0}, {Gen: 7, Have: 0, Try: 2}, {Gen: 8, Have: 1023, Try: 255}}
	pl, err := BuildNack(entries, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(pl) != 64 {
		t.Fatalf("padded length %d, want 64", len(pl))
	}
	f, err := Parse(pl)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TypeNack || len(f.Nacks) != len(entries) {
		t.Fatalf("parsed %+v, want %d entries", f, len(entries))
	}
	for i := range entries {
		if f.Nacks[i] != entries[i] {
			t.Fatalf("entry %d = %+v, want %+v", i, f.Nacks[i], entries[i])
		}
	}
	if minimal, err := BuildNack(entries, 0); err != nil || len(minimal) != 2+7*len(entries) {
		t.Fatalf("minimal NACK is %d bytes (%v), want %d", len(minimal), err, 2+7*len(entries))
	}
}

func TestNackBounds(t *testing.T) {
	if _, err := BuildNack(make([]NackEntry, 256), 0); !errors.Is(err, ErrBounds) {
		t.Fatalf("256 entries: err = %v, want ErrBounds", err)
	}
	pl, _ := BuildNack([]NackEntry{{Gen: 1}, {Gen: 2}}, 0)
	if _, err := Parse(pl[:len(pl)-1]); !errors.Is(err, ErrBounds) {
		t.Fatalf("truncated entry: err = %v, want ErrBounds", err)
	}
	if _, err := Parse([]byte{byte(TypeNack)}); !errors.Is(err, ErrShort) {
		t.Fatalf("missing count: err = %v, want ErrShort", err)
	}
	empty, _ := BuildNack(nil, 0)
	if f, err := Parse(empty); err != nil || f.Type != TypeNack || len(f.Nacks) != 0 {
		t.Fatalf("empty NACK parsed as %+v (%v)", f, err)
	}
}
