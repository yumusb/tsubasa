// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mesh

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// What people hand from one machine to another is text, a line each: which kind it is,
// and base64.
const (
	netLine    = "tsubasa-net:"   // which network: Network
	ownerLine  = "tsubasa-owner:" // the key it began with: Owner
	inviteLine = "tsubasa-join:"  // an invitation (invite.go)
	shareLine  = "tsubasa-share:" // one for a guest (guest.go)
	certLine   = "tsubasa-cert:"  // a certificate
)

var b64 = base64.RawURLEncoding

func line(kind string, b []byte) string { return kind + b64.EncodeToString(b) }

func readLine(kind, s string) ([]byte, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), kind)
	if !ok {
		return nil, fmt.Errorf("mesh: a line that begins with %q is wanted", kind)
	}
	b, err := b64.DecodeString(rest)
	if err != nil {
		return nil, fmt.Errorf("mesh: a line that begins with %q: %w", kind, err)
	}
	return b, nil
}

// IsShare says whether a line is of something that somebody shares, and does not have a machine
// be one of its owner's.
func IsShare(s string) bool { return strings.HasPrefix(strings.TrimSpace(s), shareLine) }

func (n Network) String() string { return line(netLine, n.Owner) }

// ParseNetwork reads a network's line.
func ParseNetwork(s string) (n Network, err error) {
	b, err := readLine(netLine, s)
	if err == nil && len(b) != ed25519.PublicKeySize {
		err = errors.New("mesh: the network's line is cut short")
	}
	return Network{b}, err
}

// String is the owner's key as it is put away. Whoever has it has the network.
func (o Owner) String() string { return line(ownerLine, o.key.Seed()) }

// ParseOwner reads what String wrote.
func ParseOwner(s string) (Owner, error) {
	b, err := readLine(ownerLine, s)
	if err == nil && len(b) != ed25519.SeedSize {
		err = errors.New("mesh: the network's key is cut short")
	}
	if err != nil {
		return Owner{}, err
	}
	return Owner{ed25519.NewKeyFromSeed(b)}, nil
}

// CertLine is a certificate as a line, and ParseCert reads one: Map.Add says
// whether it is good.
func CertLine(raw []byte) string         { return line(certLine, raw) }
func ParseCert(s string) ([]byte, error) { return readLine(certLine, s) }

func eachLine(text []byte, f func(string) error) error {
	sc := bufio.NewScanner(bytes.NewReader(text))
	for n := 1; sc.Scan(); n++ {
		if s := strings.TrimSpace(sc.Text()); s != "" && s[0] != '#' {
			if err := f(s); err != nil {
				return fmt.Errorf("line %d: %w", n, err)
			}
		}
	}
	return sc.Err()
}

var rightNames = []struct {
	r    Rights
	name string
}{{Relay, "relay"}, {Exit, "exit"}, {Open, "open"}, {Leave, "leave"}, {Manage, "manage"}, {Admit, "admit"}, {Own, "own"}, {Serves, "server"}}

func (r Rights) String() string {
	if r&Revoked != 0 {
		return "out"
	}
	var s []string
	for _, x := range rightNames[:6] {
		if r&x.r != 0 {
			s = append(s, x.name)
		}
	}
	return strings.Join(s, ",")
}

// ParseRights reads what String writes, and own and server.
func ParseRights(s string) (r Rights, err error) {
	for _, name := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		i := slices.IndexFunc(rightNames, func(x struct {
			r    Rights
			name string
		}) bool {
			return x.name == name
		})
		if i < 0 {
			return 0, fmt.Errorf("mesh: %q is no right of a machine's", name)
		}
		r |= rightNames[i].r
	}
	return r, nil
}
