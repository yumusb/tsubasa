// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package dht

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"
)

// The table's packets are bencoded: 4:text, i42e, l…e for a list and d…e for a
// dictionary. They are taken apart as far as is asked, and what is not whole is
// nothing.

// cut parts b after the value that it begins with.
func cut(b []byte) (one, rest []byte) {
	for i, deep := 0, 0; i < len(b); {
		switch b[i] {
		case 'd', 'l':
			deep++
			i++
		case 'e':
			if deep--; deep < 0 {
				return nil, nil
			}
			i++
		case 'i':
			n := bytes.IndexByte(b[i:], 'e')
			if n < 0 {
				return nil, nil
			}
			i += n + 1
		default:
			_, n := head(b[i:])
			if n == 0 {
				return nil, nil
			}
			i += n
		}
		if deep == 0 {
			return b[:i], b[i:]
		}
	}
	return nil, nil
}

// head is the text that b begins with, and how much of b it takes; 0: there is none.
func head(b []byte) (s []byte, n int) {
	colon := bytes.IndexByte(b[:min(len(b), 6)], ':')
	if colon < 1 {
		return nil, 0
	}
	size, err := strconv.ParseUint(string(b[:colon]), 10, 16)
	if n = colon + 1 + int(size); err != nil || n > len(b) {
		return nil, 0
	}
	return b[colon+1 : n], n
}

// text is the text that b is.
func text(b []byte) (s []byte, ok bool) {
	s, n := head(b)
	return s, n > 0 && n == len(b)
}

// number is the number that b is.
func number(b []byte) (n int64, ok bool) {
	if len(b) < 3 || b[0] != 'i' {
		return 0, false
	}
	n, err := strconv.ParseInt(string(b[1:len(b)-1]), 10, 64)
	return n, err == nil
}

// dict is what is in the dictionary that b begins with, each value still as it was
// sent. nil: b begins with none.
func dict(b []byte) map[string][]byte {
	if len(b) == 0 || b[0] != 'd' {
		return nil
	}
	d := make(map[string][]byte)
	for b = b[1:]; len(b) > 0 && b[0] != 'e'; {
		name, n := head(b)
		if n == 0 {
			return nil
		}
		var v []byte
		if v, b = cut(b[n:]); v == nil {
			return nil
		}
		d[string(name)] = v
	}
	if len(b) == 0 {
		return nil
	}
	return d
}

// address is an address as the table writes them.
func address(b []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b)), binary.BigEndian.Uint16(b[4:]))
}

func plain(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

var inside = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// public reports whether a node can be at a. Strangers name them, and nothing is
// sent to anybody on this machine's own network because one did.
func public(a netip.AddrPort) bool {
	ip := a.Addr()
	return ip.Is4() && a.Port() != 0 && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!slices.ContainsFunc(inside, func(p netip.Prefix) bool { return p.Contains(ip) })
}
