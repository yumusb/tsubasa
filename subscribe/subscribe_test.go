// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package subscribe

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseURI(t *testing.T) {
	n, err := ParseURI("tsubasa://p%40ss@1.2.3.4:443?obfs=tls&transport=faketcp-auto#Tokyo")
	if err != nil {
		t.Fatal(err)
	}
	if n.Password != "p@ss" {
		t.Errorf("password = %q, want p@ss", n.Password)
	}
	if n.Server != "1.2.3.4:443" || n.Transport != "faketcp-auto" {
		t.Errorf("node = %+v", n)
	}
	if !n.Obfs || n.ObfsPrefix != "tls" || n.Name != "Tokyo" {
		t.Errorf("node = %+v", n)
	}
}

// A link of the TCP channel that releases before 312 had is of the same server over UDP.
func TestParseURITakesTheTCPChannelForUDP(t *testing.T) {
	for uri, want := range map[string]Node{
		"tsubasa://pw@192.0.2.1:443?transport=tcp&obfs=tls&sni=a.b.com#A":            {Name: "A", Server: "192.0.2.1:443", Password: "pw", Transport: "udp", Obfs: true, ObfsPrefix: "tls"},
		"tsubasa://pw@192.0.2.1:443?transport=tcp&look=tls&sni=www.example.org#Look": {Name: "Look", Server: "192.0.2.1:443", Password: "pw", Transport: "udp", Look: "quic", SNI: "www.example.org"},
	} {
		if got, err := ParseURI(uri); err != nil || got != want {
			t.Errorf("%s: %+v, %v; want %+v", uri, got, err, want)
		}
	}
}

func TestParseURIPreservesColonPasswordAndUniqueFallbackName(t *testing.T) {
	n, err := ParseURI("tsubasa://user:secret@example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if n.Password != "user:secret" {
		t.Fatalf("password = %q, want user:secret", n.Password)
	}
	if n.Name != "example.com:443" {
		t.Fatalf("fallback name = %q, want host:port", n.Name)
	}
}

func TestURIRoundTrip(t *testing.T) {
	for _, want := range []Node{
		{Name: "Osaka", Server: "ex.example:15300", Password: "s3cr3t", Transport: "udp"},
		{Name: "TLS-443", Server: "1.1.1.1:443", Password: "p@ss w/sym", Transport: "udp", Obfs: true, ObfsPrefix: "tls"},
		{Name: "FakeTCP", Server: "2.2.2.2:15300", Password: "pw", Transport: "faketcp"},
		{Name: "FakeTCPAuto", Server: "3.3.3.3:15300", Password: "pw", Transport: "faketcp-auto"},
		{Name: "Two ways", Server: "192.0.2.7:15300", Password: "pw", Transport: "udp", Also: "2001:db8::7,198.51.100.4:15320,[2001:db8::9]:443"},
		{Name: "Look", Server: "198.51.100.4:443", Password: "pw", Transport: "udp", Look: "quic", SNI: "www.example.org", Hello: "browser"},
		{Name: "Look-FakeTCP", Server: "198.51.100.4:443", Password: "pw", Transport: "faketcp", Look: "tls", SNI: "www.example.org"},
		{Name: "Look-FakeTCPAuto", Server: "198.51.100.4:443", Password: "pw", Transport: "faketcp-auto", Look: "quic", SNI: "www.example.org"},
	} {
		got, err := ParseURI(want.URI())
		if err != nil {
			t.Fatalf("re-parse %q: %v", want.URI(), err)
		}
		if got != want {
			t.Errorf("round-trip\n got=%+v\nwant=%+v\n(uri=%s)", got, want, want.URI())
		}
	}
}

func TestParseURIRejects(t *testing.T) {
	for _, s := range []string{
		"other://abc",                                               // wrong scheme
		"tsubasa://?x=1",                                            // no host
		"tsubasa://p@example.com#nop",                               // no port
		"tsubasa://p@example.com:70000",                             // bad port
		"tsubasa://p@h:1?transport=quic",                            // bad transport
		"tsubasa://p@h:1?obfs=bogus",                                // bad obfs mode
		"tsubasa://p@h:1?also=other.example",                        // a name, not an address
		"tsubasa://p@h:1?also=192.0.2.1,",                           // an empty one
		"tsubasa://p@h:1?also=192.0.2.1&transport=faketcp",          // ways for UDP
		"tsubasa://p@h:1?also=192.0.2.1&via=q",                      // a chain has its own
		"tsubasa://p@h:1?look=http&sni=a.example",                   // a look that is not one
		"tsubasa://p@h:1?look=quic",                                 // the look without the name to ask for
		"tsubasa://p@h:1?look=quic&sni=a.example&obfs=tls",          // the look and the obfuscation both
		"tsubasa://p@h:1?look=tls&sni=a.example",                    // the TLS look is for fake-TCP
		"tsubasa://p@h:1?look=tls&transport=faketcp",                // and needs its name too
		"tsubasa://p@h:1?look=quic&sni=a.example&transport=faketcp", // under TCP headers the look is tls
		"://////", // garbage
	} {
		if _, err := ParseURI(s); err == nil {
			t.Errorf("ParseURI(%q) should error", s)
		}
	}
}

// What is wrong with a link, or a subscription's address, is said without quoting it: the one
// has the password in it, and the other is as good as one.
func TestErrorsDoNotQuoteWhatIsSecret(t *testing.T) {
	said := func(of string, err error) {
		t.Helper()
		if err == nil || strings.Contains(err.Error(), "hunter") {
			t.Errorf("of %s is said: %v", of, err)
		}
	}
	for _, link := range []string{"tsubasa://hunter2@", "tsubasa://hunter2@h", "tsubasa://hunter2@h:70000",
		"tsubasa://hunter2@h:x", "tsubasa://hunter%zz@h:1", "tsubasa://h:hunter2"} {
		_, err := ParseURI(link)
		said(link, err)
	}
	for _, at := range []string{"http://127.0.0.1:1/hunter2?token=hunter2", "http://a b/hunter2"} {
		_, err := Fetch(context.Background(), at)
		said(at, err)
	}
}

func TestParseSubscription(t *testing.T) {
	plain := "tsubasa://a@h1:443#n1\n" +
		"# a comment line, ignored\n" +
		"tsubasa://b@h2:15300?transport=udp#n2\n"
	// Plaintext.
	nodes, err := ParseSubscription([]byte(plain))
	if err != nil || len(nodes) != 2 {
		t.Fatalf("plaintext: %d nodes err=%v", len(nodes), err)
	}
	if nodes[0].Name != "n1" || nodes[1].Name != "n2" {
		t.Errorf("names = %q,%q", nodes[0].Name, nodes[1].Name)
	}
	// Base64-wrapped (the common subscription format).
	b64 := base64.StdEncoding.EncodeToString([]byte(plain))
	nodes, err = ParseSubscription([]byte(b64))
	if err != nil || len(nodes) != 2 {
		t.Fatalf("base64: %d nodes err=%v", len(nodes), err)
	}
	// Empty / no nodes -> error.
	if _, err := ParseSubscription([]byte("nothing here")); err == nil {
		t.Error("expected error for a body with no nodes")
	}
}

func TestParseSubscriptionRejectsMalformedTsubasaLine(t *testing.T) {
	body := "tsubasa://a@h1:443#ok\n" +
		"other://ignored\n" +
		"tsubasa://bad@host:443?transport=quic#bad\n"
	if _, err := ParseSubscription([]byte(body)); err == nil {
		t.Fatal("expected malformed tsubasa node to fail the import")
	}
}

func TestParseSubscriptionRejectsTooManyNodes(t *testing.T) {
	line := "tsubasa://pw@127.0.0.1:443#node\n"
	body := strings.Repeat(line, maxSubscriptionNodes+1)
	if _, err := ParseSubscription([]byte(body)); err == nil {
		t.Fatal("expected excessive node count to fail")
	}
}

func TestFetch(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte(
		"tsubasa://a@h1:443#Tokyo\ntsubasa://b@h2:443#Osaka\n"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	nodes, err := Fetch(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 || nodes[0].Name != "Tokyo" || nodes[1].Name != "Osaka" {
		t.Errorf("fetched %+v", nodes)
	}
}

func TestFetchRejectsOversizedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", maxSubscriptionBody+1)))
	}))
	defer srv.Close()

	if _, err := Fetch(context.Background(), srv.URL); err == nil {
		t.Fatal("expected oversized subscription error")
	}
}

// A link with the look names it and the server name it asks for; the same sni
// that names a TLS server for the tcp transport names the look's site here.
func TestParseURIWithTheLook(t *testing.T) {
	n, err := ParseURI("tsubasa://pw@198.51.100.4:443?look=QUIC&sni=www.example.org#Kyoto")
	if err != nil {
		t.Fatal(err)
	}
	if n.Look != "quic" || n.SNI != "www.example.org" || n.Transport != "udp" || n.Obfs || n.Name != "Kyoto" {
		t.Fatalf("parsed %+v", n)
	}
	if uri := n.URI(); !strings.Contains(uri, "look=quic") || !strings.Contains(uri, "sni=www.example.org") {
		t.Fatalf("the link written back is %s", uri)
	}
	// obfs=none beside the look is no obfuscation, and so no contradiction.
	if _, err := ParseURI("tsubasa://pw@198.51.100.4:443?look=quic&sni=www.example.org&obfs=none"); err != nil {
		t.Fatalf("look=quic with obfs=none: %v", err)
	}
	// A link without a look has none, and says nothing of one.
	plain, err := ParseURI("tsubasa://pw@198.51.100.4:443#Plain")
	if err != nil || plain.Look != "" || strings.Contains(plain.URI(), "look") {
		t.Fatalf("a plain link: %+v, %v, written back as %s", plain, err, plain.URI())
	}
}

// A link may say that its node is reached through a chain of relays, and the
// chain's password: it comes back out of the link as it went in, and a chain,
// which carries datagrams, is not said together with the TCP transport.
func TestParseURIWithAChain(t *testing.T) {
	n, err := ParseURI("tsubasa://own@relay.example:15300?obfs=tls&via=the+chain%27s#home")
	if err != nil {
		t.Fatal(err)
	}
	if n.Password != "own" || n.Via != "the chain's" || n.Server != "relay.example:15300" || !n.Obfs {
		t.Fatalf("parsed %+v", n)
	}
	back, err := ParseURI(n.URI())
	if err != nil || back != n {
		t.Fatalf("the link of %+v came back as %+v (%v)", n, back, err)
	}
}
