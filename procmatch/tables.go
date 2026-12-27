// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows || linux

package procmatch

import "slices"

// What the two backends share in keeping their tables.

// Listening is what takes in TCP connections on this machine, and whose each is.
func Listening() ([]Flow, error) {
	m := New()
	if err := m.Refresh(); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(m.All(), func(f Flow) bool { return !f.Listening }), nil
}

// baseName returns the lower-cased final path element, handling both / and \
// separators so it works on any OS regardless of where the path came from.
func baseName(path string) string {
	if path == "" {
		return ""
	}
	start := 0
	for i := 0; i < len(path); i++ {
		if path[i] == '/' || path[i] == '\\' {
			start = i + 1
		}
	}
	b := []byte(path[start:])
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// key packs (proto, port) into a single comparable map key.
func key(proto Proto, port uint16) uint32 { return uint32(proto)<<16 | uint32(port) }
