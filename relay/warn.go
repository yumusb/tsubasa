// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"
	"net/netip"
	"strings"
)

// ObfsWarning is what a client should log at start when it runs the wire to
// addr without the outer obfuscation, or "" when there is nothing to say:
// the obfuscation is on, or addr is loopback (a test, or a carrier wrapped in
// something else on this host). Without it every handshake-init begins with four
// zero bytes and every data packet with its session id and an ascending
// counter, in the clear: a classifier needs one rule to recognise the tunnel.
func ObfsWarning(obfs bool, addr string) string {
	if obfs || isLoopbackAddr(addr) {
		return ""
	}
	return "warning: the wire to " + addr + " is not obfuscated: every handshake begins with four zero bytes and every packet with its session id and counter in the clear, which a classifier on the path recognises with one rule. Turn obfuscation on (-obfs, or obfs.enabled in yamabiko; a server older than 312.25 needs -obfs as well)."
}

// FakeTCPWarning is what a client should log at start when the fake-TCP flows
// it may make to addr would open with bytes that look random, which a censor
// is known to block, or "" when they would not; with obfuscation off,
// ObfsWarning is the one that speaks.
func FakeTCPWarning(transport string, obfs bool, obfsPrefix, look, addr string) string {
	if (transport != "faketcp" && transport != "auto") || !obfs || obfsPrefix == "tls" || look != "" || isLoopbackAddr(addr) {
		return ""
	}
	return "warning: fake-TCP flows to " + addr + " would open with bytes that look random, and a censor is known to block a TCP flow whose first data does, letting through those that begin as TLS or HTTP do. Give the client a look (look = \"tls\" in yamabiko; -look quic on tsubasa-tun and tsubasa-client, which under TCP headers opens as TLS; a server older than 312.25 needs -look quic as well), or at least the TLS prefix (-obfs-prefix tls, obfs.prefix = \"tls\")."
}

// isLoopbackAddr reports whether addr (host:port, or a bare host) names only
// this machine. An empty or unspecified host listens on every interface, so it
// is not.
func isLoopbackAddr(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}
