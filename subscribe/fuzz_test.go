// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package subscribe

import "testing"

// FuzzParseSubscription throws arbitrary bytes at the subscription parser (a
// fetched, attacker-or-typo-controlled body). It must never panic.
func FuzzParseSubscription(f *testing.F) {
	f.Add([]byte("tsubasa://pw@h:443#A\ntsubasa://q@h2:15300#B"))
	f.Add([]byte(""))
	f.Add([]byte("not base64, no nodes"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseSubscription(data)
	})
}

// FuzzParseURI throws arbitrary strings at the share-link parser.
func FuzzParseURI(f *testing.F) {
	f.Add("tsubasa://pw@h:443?transport=tcp&obfs=tls&sni=x#A")
	f.Add("")
	f.Add("://")
	f.Add("tsubasa://")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseURI(s)
	})
}
