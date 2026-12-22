// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package conf

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const sample = `
# tsubasa server config (sample)
password = "a long # secret with hash"   # trailing comment stripped
listen   = ":15300"
workers  = 2
mtu      = 1452

[fec]
enabled = true
min     = 3

[cc]
enabled = false
delta   = 0.5

[obfs]
enabled = true
prefix  = "tls"

[routes]
servers = ["a.example:15300", "b.example:15300"]
idle    = 2m
`

func TestParseTypesAndSections(t *testing.T) {
	d, err := Parse([]byte(sample))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// root keys
	if got := d.Str("password", ""); got != "a long # secret with hash" {
		t.Fatalf("password = %q (trailing #-comment must strip, in-quote # must survive)", got)
	}
	if got := d.Str("listen", ""); got != ":15300" {
		t.Fatalf("listen = %q", got)
	}
	if got := d.Int("workers", 0); got != 2 {
		t.Fatalf("workers = %d", got)
	}
	// sectioned keys
	if !d.Bool("fec.enabled", false) {
		t.Fatal("fec.enabled should be true")
	}
	if got := d.Int("fec.min", 0); got != 3 {
		t.Fatalf("fec.min = %d", got)
	}
	if d.Bool("cc.enabled", true) {
		t.Fatal("cc.enabled should be false")
	}
	if got := d.Str("obfs.prefix", ""); got != "tls" {
		t.Fatalf("obfs.prefix = %q", got)
	}
	// array + duration
	srv := d.Strs("routes.servers")
	if len(srv) != 2 || srv[0] != "a.example:15300" || srv[1] != "b.example:15300" {
		t.Fatalf("routes.servers = %#v", srv)
	}
	if got := d.Dur("routes.idle", 0); got != 2*time.Minute {
		t.Fatalf("routes.idle = %v", got)
	}
}

func TestDefaultsAndHas(t *testing.T) {
	d, err := Parse([]byte("foo = bar\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !d.Has("foo") || d.Has("missing") {
		t.Fatal("Has wrong")
	}
	if got := d.Str("missing", "def"); got != "def" {
		t.Fatalf("default str = %q", got)
	}
	if got := d.Int("missing", 7); got != 7 {
		t.Fatalf("default int = %d", got)
	}
	if !d.Bool("missing", true) {
		t.Fatal("default bool")
	}
	if got := d.Dur("missing", time.Second); got != time.Second {
		t.Fatalf("default dur = %v", got)
	}
}

func TestIsArrayPreservesValueType(t *testing.T) {
	d, err := Parse([]byte("scalar = \"x\"\narray = [\"x\"]\nempty = []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if d.IsArray("scalar") || !d.IsArray("array") || !d.IsArray("empty") || d.IsArray("missing") {
		t.Fatal("IsArray lost scalar/array syntax")
	}
}

func TestKeysOrderForUnknownWarnings(t *testing.T) {
	d, err := Parse([]byte("a = 1\nb = 2\n[s]\nc = 3\n"))
	if err != nil {
		t.Fatal(err)
	}
	keys := d.Keys()
	want := []string{"a", "b", "s.c"}
	if len(keys) != len(want) {
		t.Fatalf("keys = %#v", keys)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Fatalf("keys[%d] = %q, want %q", i, keys[i], want[i])
		}
	}
}

func TestEscapesAndEmptyArray(t *testing.T) {
	d, err := Parse([]byte(`msg = "line1\nline2\t\"q\""` + "\n" + `empty = []` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Str("msg", ""); got != "line1\nline2\t\"q\"" {
		t.Fatalf("escapes: %q", got)
	}
	if got := d.Strs("empty"); got == nil || len(got) != 0 {
		t.Fatalf("empty array = %#v", got)
	}
}

func TestParseErrors(t *testing.T) {
	for _, bad := range []string{
		"[unclosed\n",
		"[]\n",
		"[nested.table]\n",
		"novalue\n",
		"= noKey\n",
		"key =\n",
		"key = \"unterminated\n",
		"key = \"bad\\q\"\n",
		"key = [\"a\",,\"b\"]\n",
		"key = [\"unterminated]\n",
		"key = one\nkey = two\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestEvenBackslashesDoNotEscapeQuoteOrComment(t *testing.T) {
	d, err := Parse([]byte(`path = "C:\\" # comment` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Str("path", ""); got != `C:\` {
		t.Fatalf("path = %q, want one trailing backslash", got)
	}
}

func TestAnArrayGoesOnToItsBracket(t *testing.T) {
	d, err := Parse([]byte("[route]\r\nrules = [ # what goes where\r\n  \"suffix,a.example,direct\", # one\r\n\r\n  # \"left,out\",\r\n  \"b # ]\", \"[::1]:80\",\r\n]\r\nrefresh = \"6h\"\r\nnone = [\r\n]\r\nlast = [\"x\",\r\n \"y\"]"))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string][]string{
		"route.rules": {"suffix,a.example,direct", "b # ]", "[::1]:80"}, "route.none": {}, "route.last": {"x", "y"}, "route.refresh": {"6h"},
	} {
		if got := d.Strs(key); !slices.Equal(got, want) || d.IsArray(key) != (key != "route.refresh") {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	for bad, want := range map[string]string{
		"a = 1\nx = [\n \"p\",\n[apps]\nenabled = true\n": "line 2: array missing closing ]",
		"x = [\n \"p\",\n":           "line 1: array missing closing ]",
		"x = [\n \"p\"\n \"q\"\n]\n": "line 1: ", // no comma between
		"x = [\"p\nq\"]\n":           "line 1: ", // a string does not go on
		"x = [\n]\ny\n":              "line 3: ",
	} {
		if d, err := Parse([]byte(bad)); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%q: %v, %v; want an error that begins %q", bad, d, err, want)
		}
	}
}

func TestArrayAllowsTrailingComma(t *testing.T) {
	d, err := Parse([]byte(`values = ["a", "b",]` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := d.Strs("values")
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("values = %#v", got)
	}
}

func TestStrconvQuoteRoundTrip(t *testing.T) {
	want := "line\r\ncontrol\b\x00snowman: ☃"
	d, err := Parse([]byte("value = " + strconv.Quote(want) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Str("value", ""); got != want {
		t.Fatalf("round trip = %q, want %q", got, want)
	}
}

func TestDocFloat(t *testing.T) {
	d, err := Parse([]byte("half = 0.5\nsci = 1e-3\nquoted = \"0.25\"\nword = lots\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		key       string
		def, want float64
	}{
		{"half", -1, 0.5},
		{"sci", -1, 0.001},
		{"quoted", -1, 0.25},
		{"word", -1, -1},    // unparseable: the default
		{"missing", -1, -1}, // unset: the default
	} {
		if got := d.Float(c.key, c.def); got != c.want {
			t.Errorf("Float(%q) = %v, want %v", c.key, got, c.want)
		}
	}
}
