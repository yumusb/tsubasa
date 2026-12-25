// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

func TestNormalizeIPv4CIDRs(t *testing.T) {
	got, err := normalizeIPv4CIDRs([]string{" 192.0.2.7/24 ", "", "198.51.100.0/25", "192.0.2.1/24"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.0/24", "198.51.100.0/25"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestNormalizeIPv4CIDRsRejectsUnsafeInput(t *testing.T) {
	for _, in := range [][]string{
		{"not-a-cidr"},
		{"2001:db8::/32"},
		{"192.0.2.0/24\nroute del 0.0.0.0/0"},
	} {
		if _, err := normalizeIPv4CIDRs(in); err == nil {
			t.Fatalf("expected error for %q", in[0])
		}
	}
}

func TestValidateMTU(t *testing.T) {
	for _, mtu := range []int{1, 1380, maxMTU} {
		if err := validateMTU(mtu); err != nil {
			t.Fatalf("validateMTU(%d): %v", mtu, err)
		}
	}
	for _, mtu := range []int{0, -1, maxMTU + 1} {
		if err := validateMTU(mtu); err == nil {
			t.Fatalf("validateMTU(%d) should fail", mtu)
		}
	}
}

func TestValidateInterfaceName(t *testing.T) {
	for _, name := range []string{"tsub0", "yamabiko 1"} {
		if err := validateInterfaceName(name); err != nil {
			t.Fatalf("validateInterfaceName(%q): %v", name, err)
		}
	}
	for _, name := range []string{"", "   ", "tsub0\nroute del 0.0.0.0/0", "tsub0\x00x"} {
		if err := validateInterfaceName(name); err == nil {
			t.Fatalf("validateInterfaceName(%q) should fail", name)
		}
	}
}

// Servers become host routes, each once: IPv4 /32s, IPv6 /128s, an
// IPv4-mapped IPv6 address as its IPv4 one.
func TestServerPrefixes(t *testing.T) {
	v4, v6, err := serverPrefixes([]*net.UDPAddr{
		{IP: net.ParseIP("203.0.113.9"), Port: 15300},
		{IP: net.ParseIP("203.0.113.9"), Port: 15301},
		{IP: net.ParseIP("::ffff:203.0.113.10"), Port: 15300},
		{IP: net.ParseIP("2001:db8::1"), Port: 15300},
		{IP: net.ParseIP("2001:db8::1"), Port: 15302},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(v4, " ") != "203.0.113.9/32 203.0.113.10/32" || strings.Join(v6, " ") != "2001:db8::1/128" {
		t.Fatalf("server prefixes %v %v", v4, v6)
	}
	if _, _, err := serverPrefixes([]*net.UDPAddr{{IP: net.IPv6unspecified, Port: 1}}); err == nil {
		t.Fatal("the unspecified address was taken for a server")
	}
}

// A split tunnel pins IPv6 servers out the IPv6 gateway, beside the IPv4
// ones out the IPv4 gateway; and an IPv4 tunnel route never needs to pin an
// IPv6 server.
func TestSplitRoutesPinIPv6Servers(t *testing.T) {
	got := splitRouteSpecs([]string{"198.18.0.0/15"}, []string{"203.0.113.9/32"}, []string{"2001:db8::1/128"},
		"tun0", "eth0", "192.168.1.1", "eth0", "fe80::1")
	want := []routeSpec{
		{"203.0.113.9/32", "eth0", "192.168.1.1"},
		{"2001:db8::1/128", "eth0", "fe80::1"},
		{"198.18.0.0/15", "eth0", "192.168.1.1"},
		{"0.0.0.0/1", "tun0", ""},
		{"128.0.0.0/1", "tun0", ""},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("routes\n%v\nwant\n%v", got, want)
	}
}

// IPv6 routes read back as IPv6 prefixes: the default, and a host route
// written without its length.
func TestParseLinuxRoutesIPv6(t *testing.T) {
	r, err := parseLinuxRoutes([]byte(`[{"dst":"default","gateway":"fe80::1","dev":"eth0"},{"dst":"2001:db8::1","gateway":"fe80::1","dev":"eth0"},{"dst":"2000::/3","dev":"tun0"}]`), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []routeSpec{{"::/0", "eth0", "fe80::1"}, {"2001:db8::1/128", "eth0", "fe80::1"}, {"2000::/3", "tun0", ""}} {
		if !r[want] {
			t.Errorf("missing %v in %v", want, r)
		}
	}
	if r4, _ := parseLinuxRoutes([]byte(`[{"dst":"2000::/3","dev":"tun0"}]`), false); len(r4) != 0 {
		t.Errorf("an IPv6 route read as IPv4: %v", r4)
	}
}

func TestParseLinuxDefaultRouteKeepsFieldsOnOneLine(t *testing.T) {
	out := "default via 192.0.2.1 dev eth0 metric 100\n" +
		"default via 198.51.100.1 dev eth1 metric 200\n"
	gw, iface, err := parseLinuxDefaultRoute(out)
	if err != nil || gw != "192.0.2.1" || iface != "eth0" {
		t.Fatalf("route = (%q, %q, %v)", gw, iface, err)
	}
	if _, _, err := parseLinuxDefaultRoute("unreachable default\n"); err == nil {
		t.Fatal("expected no-default-route error")
	}
}
