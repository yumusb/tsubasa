// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package subscribe handles tsubasa node share-links and subscriptions — the
// dominant way people distribute and import proxy nodes. A node is encoded as a
// tsubasa:// URI; a subscription is a (usually base64-wrapped) list of them,
// fetched from a URL. The client imports a subscription into its exit list.
//
//	tsubasa://PASSWORD@host:port?obfs=tls#Main
package subscribe

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxSubscriptionBody  = 4 << 20
	maxSubscriptionNodes = 4096
)

// Node is one importable tsubasa exit.
type Node struct {
	Name       string `json:"name"`
	Server     string `json:"server"` // host:port
	Password   string `json:"password"`
	Transport  string `json:"transport"`   // "udp" (default), "faketcp", or "faketcp-auto"
	Obfs       bool   `json:"obfs"`        // outer obfuscation on
	ObfsPrefix string `json:"obfs_prefix"` // "tls": it is on; "none": off
	SNI        string `json:"sni"`         // the server name the look asks for
	Look       string `json:"look"`        // "", "quic" (over UDP) or "tls" (under TCP headers): the browser's handshake a session opens as, in the obfuscation's place
	// Hello is "browser" where the server takes the look's hello as a browser makes it, one later
	// than 312.25: nothing else then has to be sent to find that out.
	Hello string `json:"hello,omitempty"`
	// Also is further ways to the server, by commas: an address of its own,
	// an IPv6 one beside its IPv4 one say, or HOST:PORT of what forwards to
	// it. The session's paths are tried on them too.
	Also string `json:"also,omitempty"`
	// Via is the password of a chain of relays that carries the session: Server
	// is then its first relay, and the session under Password is with the server
	// at its end. Transport, obfuscation and look are the first hop's.
	Via string `json:"via,omitempty"`
	// IP is the address the link's holder has in the tunnel, written as a
	// configuration's tun-addr is (10.9.0.5/24), for a server that binds each
	// client to its own.
	IP string `json:"ip,omitempty"`
}

// ParseURI parses one tsubasa:// share-link. Its errors do not quote the link, which has the
// password in it: they are logged, and logs are sent to others.
func ParseURI(s string) (Node, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return Node{}, errors.New("subscribe: the link does not parse")
	}
	if u.Scheme != "tsubasa" {
		return Node{}, fmt.Errorf("subscribe: not a tsubasa:// URI (%q)", u.Scheme)
	}
	if u.Host == "" {
		return Node{}, errors.New("subscribe: the link has no host")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return Node{}, errors.New("subscribe: the link's server is not host:port")
	}
	pn, err := strconv.Atoi(port)
	if err != nil || pn <= 0 || pn > 0xFFFF {
		return Node{}, fmt.Errorf("subscribe: bad port %q", port)
	}
	q := u.Query()
	n := Node{
		Name:       u.Fragment,
		Server:     u.Host,
		Transport:  strings.ToLower(q.Get("transport")),
		ObfsPrefix: strings.ToLower(q.Get("obfs")),
		SNI:        q.Get("sni"),
		Look:       strings.ToLower(q.Get("look")),
		Hello:      strings.ToLower(q.Get("hello")),
		Via:        q.Get("via"),
		IP:         q.Get("ip"),
		Also:       q.Get("also"),
	}
	if u.User != nil {
		n.Password = u.User.Username()
		if suffix, ok := u.User.Password(); ok {
			n.Password += ":" + suffix
		}
	}
	if n.Transport == "" {
		n.Transport = "udp"
	}
	if n.Transport == "tcp" { // the TCP channel of releases before 312: the same server over UDP
		if n.Transport = "udp"; n.Look == "tls" {
			n.Look = "quic"
		}
	}
	if n.Look == "" {
		n.SNI = "" // that channel's
	}
	switch n.Transport {
	case "udp", "faketcp", "faketcp-auto":
	default:
		return Node{}, fmt.Errorf("subscribe: bad transport %q", n.Transport)
	}
	if n.Also != "" {
		if len(n.Ways()) != 1+strings.Count(n.Also, ",") {
			return Node{}, fmt.Errorf("subscribe: also=%q: want IP addresses, or IP:PORT, by commas", n.Also)
		}
		if n.Transport != "udp" && n.Transport != "faketcp-auto" || n.Via != "" {
			return Node{}, fmt.Errorf("subscribe: also is further ways over UDP to a server itself: not for transport=%s, nor beside via", n.Transport)
		}
	}
	switch n.ObfsPrefix {
	case "", "none", "tls":
	default:
		return Node{}, fmt.Errorf("subscribe: bad obfs %q", n.ObfsPrefix)
	}
	n.Obfs = n.ObfsPrefix != "" && n.ObfsPrefix != "none"
	switch n.Look {
	case "":
	case "quic", "tls":
		// The look is a browser's handshake to a site's name, QUIC over UDP and
		// TLS under TCP headers, and stands where the obfuscation would: a link that
		// says more than one of these is mistaken, and a client that guessed which was
		// meant would dial the wrong thing.
		transports := map[string][]string{"quic": {"udp", "faketcp-auto"}, "tls": {"faketcp"}}[n.Look]
		switch {
		case n.SNI == "":
			return Node{}, fmt.Errorf("subscribe: look=%s needs sni, the server name to ask for", n.Look)
		case !slices.Contains(transports, n.Transport):
			return Node{}, fmt.Errorf("subscribe: look=%s is for the transports %v, not %q", n.Look, transports, n.Transport)
		case n.Obfs:
			return Node{}, fmt.Errorf("subscribe: look=%s takes the obfuscation's place; the link has both", n.Look)
		}
	default:
		return Node{}, fmt.Errorf("subscribe: bad look %q", n.Look)
	}
	if n.Name == "" {
		n.Name = u.Host // include the port so unnamed nodes on one host stay distinct
	}
	return n, nil
}

// Ways is Also, taken apart; port 0 is the server's own ports.
func (n Node) Ways() []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range strings.Split(n.Also, ",") {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.AddrPortFrom(a.Unmap(), 0))
		} else if p, err := netip.ParseAddrPort(s); err == nil && p.Port() != 0 {
			out = append(out, netip.AddrPortFrom(p.Addr().Unmap(), p.Port()))
		}
	}
	return out
}

// URI renders the node as a tsubasa:// share-link (inverse of ParseURI).
func (n Node) URI() string {
	u := url.URL{Scheme: "tsubasa", Host: n.Server, Fragment: n.Name}
	if n.Password != "" {
		u.User = url.User(n.Password)
	}
	q := url.Values{}
	if n.Transport != "" && n.Transport != "udp" {
		q.Set("transport", n.Transport)
	}
	if n.Obfs {
		p := n.ObfsPrefix
		if p == "" {
			p = "tls"
		}
		q.Set("obfs", p)
	}
	if n.SNI != "" {
		q.Set("sni", n.SNI)
	}
	if n.Look != "" {
		q.Set("look", n.Look)
	}
	if n.Hello != "" {
		q.Set("hello", n.Hello)
	}
	if n.Via != "" {
		q.Set("via", n.Via)
	}
	if n.IP != "" {
		q.Set("ip", n.IP)
	}
	if n.Also != "" {
		q.Set("also", n.Also)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// ParseSubscription parses a subscription body: optionally base64-wrapped,
// newline-separated tsubasa:// URIs. Non-tsubasa and blank lines are skipped.
func ParseSubscription(body []byte) ([]Node, error) {
	text := strings.TrimSpace(string(body))
	if decoded, ok := tryBase64(text); ok {
		text = decoded
	}
	var nodes []Node
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "tsubasa://") {
			continue
		}
		n, err := ParseURI(line)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
		if len(nodes) > maxSubscriptionNodes {
			return nil, fmt.Errorf("subscribe: node count exceeds %d", maxSubscriptionNodes)
		}
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("subscribe: no tsubasa:// nodes found")
	}
	return nodes, nil
}

// Fetch downloads a subscription URL and parses it. Its errors do not quote the address: who has
// that has the subscription.
func Fetch(ctx context.Context, subURL string) ([]Node, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
	if err != nil {
		return nil, errors.New("subscribe: the address does not parse")
	}
	req.Header.Set("User-Agent", "yamabiko")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if quotes := (*url.Error)(nil); errors.As(err, &quotes) {
			err = quotes.Err
		}
		return nil, fmt.Errorf("subscribe: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("subscribe: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxSubscriptionBody {
		return nil, fmt.Errorf("subscribe: body exceeds %d bytes", maxSubscriptionBody)
	}
	return ParseSubscription(body)
}

// tryBase64 attempts to decode text as base64 (any common variant). It only
// reports success if the decoded bytes actually look like a node list, so a
// plaintext subscription is left untouched.
func tryBase64(text string) (string, bool) {
	compact := strings.Join(strings.Fields(text), "") // base64 may be wrapped
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if dec, err := enc.DecodeString(compact); err == nil && strings.Contains(string(dec), "tsubasa://") {
			return string(dec), true
		}
	}
	return "", false
}
