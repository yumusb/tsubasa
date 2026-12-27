// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"net/netip"
	"strings"
	"sync"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
)

// loadPeers reads the -peers file: one section per client, holding the client's
// own password and the inner addresses it may use.
//
//	[alice]
//	password = "a long random secret of her own"
//	ips = ["10.9.0.2"]
//
//	[bob]
//	password = "another"
//	ips = ["10.9.0.3", "10.9.1.0/24"]
//
//	[carol]
//	password = "a third"
//	ips = "none"
//
// An address without a prefix length is that one address. "none" says, as it
// has to be said, that the client has no inner address: it is served streams
// alone (-streams), and its inner packets are refused.
func loadPeers(path string) ([]relay.Peer, error) {
	d, err := conf.ParseFile(path)
	if err != nil {
		return nil, err
	}
	derived.Lock()
	defer derived.Unlock()
	keys := map[string][]byte{}
	var fresh []string
	peers, err := peersFromDoc(d, func(pw string) []byte {
		if _, seen := keys[pw]; !seen {
			if keys[pw] = known(pw); keys[pw] == nil {
				fresh = append(fresh, pw)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(peers) > relay.MaxClients {
		return nil, fmt.Errorf("peers: %d clients, at most %d", len(peers), relay.MaxClients)
	}
	for i, k := range derivePSKs(fresh...) {
		keys[fresh[i]] = k
	}
	derived.keys = keys
	return peersFromDoc(d, func(pw string) []byte { return keys[pw] })
}

// derived is the key of each password in the file as it was last read: read
// again, the file costs a derivation for each that is new. Sixty-four of them
// kept two processors busy for seconds, and everyone the server serves waited
// behind that. own are those of the server's other passwords (keyOf), and left all that
// the run before this one had.
var derived struct {
	sync.Mutex
	keys, own, left map[string][]byte
}

func known(password string) []byte {
	for _, m := range []map[string][]byte{derived.keys, derived.own, derived.left} {
		if k := m[password]; k != nil {
			return k
		}
	}
	return nil
}

// keyOf is the key of a password that is not of the file's.
func keyOf(password string) []byte {
	derived.Lock()
	defer derived.Unlock()
	k := known(password)
	if k == nil {
		k = derivePSKs(password)[0]
	}
	if derived.own == nil {
		derived.own = map[string][]byte{}
	}
	derived.own[password] = k
	return k
}

// allKeys is those that a run leaves the next.
func allKeys() map[string][]byte {
	derived.Lock()
	defer derived.Unlock()
	all := map[string][]byte{}
	maps.Copy(all, derived.keys)
	maps.Copy(all, derived.own)
	return all
}

var derivePSKs = crypto.DerivePSKs // tests count what it is asked for

// tellsApart is in its place where nothing is made under the keys (-check): they are
// others where the passwords are.
func tellsApart(passwords ...string) (keys [][]byte) {
	for _, p := range passwords {
		k := sha256.Sum256([]byte(p))
		keys = append(keys, k[:])
	}
	return keys
}

// peersFromDoc is the file's clients, each under the key derive gives its password.
func peersFromDoc(d *conf.Doc, derive func(string) []byte) ([]relay.Peer, error) {
	var names []string
	seen := make(map[string]bool)
	for _, key := range d.Keys() {
		name, field, ok := strings.Cut(key, ".")
		if !ok {
			return nil, fmt.Errorf("peers: %q is outside any [client] section", key)
		}
		if field != "password" && field != "ips" && field != "refuse" {
			return nil, fmt.Errorf("peers: [%s] has an unknown key %q (want password, ips, refuse)", name, field)
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("peers: no [client] sections")
	}
	peers := make([]relay.Peer, 0, len(names))
	for _, name := range names {
		pw := d.Str(name+".password", "")
		if pw == "" {
			return nil, fmt.Errorf("peers: [%s] has no password", name)
		}
		p := relay.Peer{Name: name, PSK: derive(pw), Refuse: strings.TrimSpace(d.Str(name+".refuse", ""))}
		ips := d.Strs(name + ".ips")
		if len(ips) == 1 && strings.TrimSpace(ips[0]) == "none" {
			p.StreamsOnly = true
			peers = append(peers, p)
			continue
		}
		for _, raw := range ips {
			raw = strings.TrimSpace(raw)
			if raw == "none" {
				return nil, fmt.Errorf("peers: [%s]: \"none\" stands alone, for a client served streams only, not beside addresses", name)
			}
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				addr, aerr := netip.ParseAddr(raw)
				if aerr != nil {
					return nil, fmt.Errorf("peers: [%s]: %q is neither an address nor a CIDR", name, raw)
				}
				pfx = netip.PrefixFrom(addr, addr.BitLen())
			}
			if pfx != pfx.Masked() {
				return nil, fmt.Errorf("peers: [%s]: %s has bits set beyond its prefix length (did you mean %s?)", name, raw, pfx.Masked())
			}
			p.AllowedIPs = append(p.AllowedIPs, pfx)
		}
		if len(p.AllowedIPs) == 0 {
			return nil, fmt.Errorf("peers: [%s] has no ips: a client with a key of its own is bound to its inner addresses, or has ips = \"none\" to be served streams only (-streams)", name)
		}
		peers = append(peers, p)
	}
	return peers, nil
}
