// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package obfs

import "testing"

// FuzzUnwrap throws arbitrary bytes at the de-obfuscation path, which sees raw,
// attacker-controlled datagrams off the wire before any authentication. It must
// only ever return (data,nil) or (nil,err) — never panic.
func FuzzUnwrap(f *testing.F) {
	plain := New(make([]byte, 32), ModePlain)
	tlsm := New(make([]byte, 32), ModeTLS)
	f.Add(plain.Wrap([]byte("hello world")))
	f.Add(tlsm.Wrap([]byte("hello tls")))
	f.Add([]byte{})
	f.Add([]byte{0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5})
	f.Add(make([]byte, 1500))

	o := New(make([]byte, 32), ModePlain)
	f.Fuzz(func(t *testing.T, data []byte) {
		if out, err := o.Unwrap(data); err == nil && out == nil {
			t.Fatal("Unwrap returned nil,nil")
		}
		o.Short().PeekSID(data)
		if out, err := o.Short().UnwrapIn(data); err == nil && len(out) < leastShort {
			t.Fatalf("unwrapped to %d bytes, less than a header and a tag", len(out))
		}
	})
}
