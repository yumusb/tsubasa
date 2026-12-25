// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/crypto"
)

func TestPeersFile(t *testing.T) {
	derive := func(pw string) []byte { return []byte("key:" + pw) }
	d, err := conf.Parse([]byte(`
# one section per client
[alice]
password = "alice secret"
ips = ["10.9.0.2"]

[bob]
password = "bob secret"
ips = ["10.9.0.3", "10.9.1.0/24"]
`))
	if err != nil {
		t.Fatal(err)
	}
	peers, err := peersFromDoc(d, derive)
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 2 || peers[0].Name != "alice" || peers[1].Name != "bob" {
		t.Fatalf("peers = %+v", peers)
	}
	if string(peers[0].PSK) != "key:alice secret" || string(peers[1].PSK) != "key:bob secret" {
		t.Fatalf("keys were not derived from each client's own password: %q, %q", peers[0].PSK, peers[1].PSK)
	}
	if len(peers[0].AllowedIPs) != 1 || peers[0].AllowedIPs[0] != netip.MustParsePrefix("10.9.0.2/32") {
		t.Fatalf("a bare address should be that one address: %v", peers[0].AllowedIPs)
	}
	if len(peers[1].AllowedIPs) != 2 || peers[1].AllowedIPs[1] != netip.MustParsePrefix("10.9.1.0/24") {
		t.Fatalf("bob's addresses: %v", peers[1].AllowedIPs)
	}
}

func TestPeersFileRejectsWhatItCannotEnforce(t *testing.T) {
	derive := func(pw string) []byte { return []byte(pw) }
	for name, body := range map[string]string{
		"no sections":               "",
		"a key outside a section":   "password = \"x\"\n",
		"no password":               "[alice]\nips = [\"10.9.0.2\"]\n",
		"no addresses":              "[alice]\npassword = \"x\"\n",
		"an unknown key":            "[alice]\npassword = \"x\"\nips = [\"10.9.0.2\"]\nroutes = [\"0.0.0.0/0\"]\n",
		"an address with host bits": "[alice]\npassword = \"x\"\nips = [\"10.9.0.2/24\"]\n",
		"a hostname":                "[alice]\npassword = \"x\"\nips = [\"alice.example\"]\n",
		"none beside an address":    "[alice]\npassword = \"x\"\nips = [\"none\", \"10.9.0.2\"]\n",
		"no addresses as a list":    "[alice]\npassword = \"x\"\nips = []\n",
	} {
		d, err := conf.Parse([]byte(body))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if peers, err := peersFromDoc(d, derive); err == nil {
			t.Errorf("%s was accepted: %+v", name, peers)
		}
	}
}

// A client with no inner address says so, and is served streams only.
func TestPeersFileClientServedStreamsOnly(t *testing.T) {
	d, err := conf.Parse([]byte("[carol]\npassword = \"c\"\nips = \"none\"\n[dave]\npassword = \"d\"\nips = [\"none\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	peers, err := peersFromDoc(d, func(pw string) []byte { return []byte(pw) })
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range peers {
		if !p.StreamsOnly || len(p.AllowedIPs) != 0 {
			t.Errorf("%s: streams only %v, addresses %v; want streams only and none", p.Name, p.StreamsOnly, p.AllowedIPs)
		}
	}
}

// A client marked refused keeps its key, so the server can tell its attempts
// from a wrong password, and carries the reason for the log.
func TestPeersFileRefusedClient(t *testing.T) {
	d, err := conf.Parse([]byte("[gone]\npassword = \"p1\"\nips = [\"10.9.0.9\"]\nrefuse = \" lost in March \"\n[here]\npassword = \"p2\"\nips = [\"10.9.0.2\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	peers, err := peersFromDoc(d, func(pw string) []byte { return []byte(pw) })
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 2 || peers[0].Name != "gone" || peers[0].Refuse != "lost in March" || string(peers[0].PSK) != "p1" {
		t.Fatalf("refused client parsed as %+v", peers[0])
	}
	if peers[1].Refuse != "" {
		t.Fatalf("a client without the key is refused: %+v", peers[1])
	}
}

// The file read again derives the keys of the passwords that are new, and of
// no other; one with a fault in it derives none.
func TestPeersFileReadAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peers.toml")
	var asked []string
	derivePSKs = func(pws ...string) [][]byte {
		asked = append(asked, pws...)
		keys := make([][]byte, len(pws))
		for i, pw := range pws {
			keys[i] = []byte("key:" + pw)
		}
		return keys
	}
	defer func() { derivePSKs, derived.keys = crypto.DerivePSKs, nil }()
	client := func(name, pw, ip string) string {
		return fmt.Sprintf("[%s]\npassword = %q\nips = [%q]\n", name, pw, ip)
	}
	alice, bob := client("alice", "a", "10.9.0.2"), client("bob", "b", "10.9.0.3")
	for _, step := range []struct{ body, want string }{
		{alice + bob, "a b"},
		{alice + bob, ""},
		{alice + client("bob", "b2", "10.9.0.3") + client("carol", "a", "10.9.0.4"), "b2"},
		{client("dave", "d", "10.9.0.5") + "[eve]\npassword = \"e\"\n", ""}, // no ips
		{alice + bob, "b"}, // forgotten when the file no longer had it
	} {
		if err := os.WriteFile(path, []byte(step.body), 0o600); err != nil {
			t.Fatal(err)
		}
		asked = nil
		peers, err := loadPeers(path)
		if bad := strings.Contains(step.body, "eve"); bad != (err != nil) {
			t.Fatalf("%q: %v", step.body, err)
		}
		if got := strings.Join(asked, " "); got != step.want {
			t.Fatalf("%q: derived the keys of %q, want %q", step.body, got, step.want)
		}
		for _, p := range peers {
			if !strings.Contains(step.body, fmt.Sprintf("[%s]\npassword = %q\n", p.Name, strings.TrimPrefix(string(p.PSK), "key:"))) {
				t.Fatalf("%q: %s has %q", step.body, p.Name, p.PSK)
			}
		}
	}
}
