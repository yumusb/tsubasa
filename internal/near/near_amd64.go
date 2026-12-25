// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build amd64 && !purego

// Package near has the processor fetch memory that is about to be used while it
// does something else. What another core wrote last, or what was last used a
// round trip ago, takes a hundred nanoseconds and more to come, and on a
// processor whose cores are on several dies a packet spent longer waiting for
// that than in all its arithmetic.
package near

import "unsafe"

//go:noescape
func read(p *byte, n int)

//go:noescape
func write(p *byte, n int)

// Read says that b will be read, Write that it will be written to, up to its
// capacity.
func Read(b []byte)  { read(unsafe.SliceData(b), len(b)) }
func Write(b []byte) { write(unsafe.SliceData(b), cap(b)) }
