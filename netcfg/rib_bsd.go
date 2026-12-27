// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build freebsd || darwin

package netcfg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// The routing table through the routing socket: read whole (NET_RT_DUMP) and
// written a message a route, which keeps the thousands of routes a split
// tunnel has to a fraction of a second, where route(8) would take one
// process each.

var ribSeq atomic.Int32

// ribRoutes reads the table of one family, or both (AF_UNSPEC), as routes
// out of an interface, by way of a gateway or not.
func ribRoutes(af int) (map[routeSpec]bool, error) {
	b, err := route.FetchRIB(af, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	ifName := func(i int) string {
		if n, ok := names[i]; ok {
			return n
		}
		n := ""
		if ifc, err := net.InterfaceByIndex(i); err == nil {
			n = ifc.Name
		}
		names[i] = n
		return n
	}
	out := map[routeSpec]bool{}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || len(rm.Addrs) <= unix.RTAX_GATEWAY || ribSkip(rm.Flags) {
			continue
		}
		r, ok := ribSpec(rm, ifName)
		if ok {
			out[r] = true
		}
	}
	return out, nil
}

func ribSpec(m *route.RouteMessage, ifName func(int) string) (routeSpec, bool) {
	var dst netip.Addr
	switch a := m.Addrs[unix.RTAX_DST].(type) {
	case *route.Inet4Addr:
		dst = netip.AddrFrom4(a.IP)
	case *route.Inet6Addr:
		dst = netip.AddrFrom16(a.IP)
	default:
		return routeSpec{}, false
	}
	bits := dst.BitLen()
	if m.Flags&unix.RTF_HOST == 0 && len(m.Addrs) > unix.RTAX_NETMASK {
		switch mk := m.Addrs[unix.RTAX_NETMASK].(type) {
		case *route.Inet4Addr:
			bits = maskOnes(mk.IP[:])
		case *route.Inet6Addr:
			bits = maskOnes(mk.IP[:])
		case nil:
			bits = 0 // no mask with a network route: the default
		}
	}
	if bits < 0 {
		return routeSpec{}, false
	}
	r := routeSpec{prefix: netip.PrefixFrom(dst, bits).Masked().String(), iface: ifName(m.Index)}
	if m.Flags&unix.RTF_GATEWAY != 0 {
		switch g := m.Addrs[unix.RTAX_GATEWAY].(type) {
		case *route.Inet4Addr:
			r.gateway = netip.AddrFrom4(g.IP).String()
		case *route.Inet6Addr:
			r.gateway = netip.AddrFrom16(g.IP).String()
		}
	}
	return r, r.iface != ""
}

// maskOnes is a contiguous netmask's length, or -1.
func maskOnes(b []byte) int {
	n, done := 0, false
	for _, c := range b {
		for i := 7; i >= 0; i-- {
			if c>>uint(i)&1 == 1 {
				if done {
					return -1
				}
				n++
			} else {
				done = true
			}
		}
	}
	return n
}

var ribSock struct {
	once sync.Once
	fd   int
	err  error
	mu   sync.Mutex
}

// ribWrite adds or deletes one route.
func ribWrite(r routeSpec, del bool) error {
	p, err := netip.ParsePrefix(r.prefix)
	if err != nil {
		return err
	}
	ifc, err := net.InterfaceByName(r.iface)
	if err != nil {
		return fmt.Errorf("netcfg: route %s: %w", r.prefix, err)
	}
	addr := func(a netip.Addr) route.Addr {
		if a.Is4() {
			return &route.Inet4Addr{IP: a.As4()}
		}
		return &route.Inet6Addr{IP: a.As16()}
	}
	addrs := make([]route.Addr, unix.RTAX_NETMASK+1)
	addrs[unix.RTAX_DST] = addr(p.Addr())
	flags := unix.RTF_UP | unix.RTF_STATIC
	if r.gateway != "" {
		gw, err := netip.ParseAddr(r.gateway)
		if err != nil {
			return err
		}
		g := addr(gw)
		if g6, ok := g.(*route.Inet6Addr); ok && gw.IsLinkLocalUnicast() {
			// A link-local gateway is of one interface, and the kernel's
			// form of that is the interface's index in the address's
			// second word. Without it the gateway is taken for lo0's.
			binary.BigEndian.PutUint16(g6.IP[2:], uint16(ifc.Index))
		}
		addrs[unix.RTAX_GATEWAY] = g
		flags |= unix.RTF_GATEWAY
	} else {
		addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: ifc.Index} // out of the interface itself
	}
	if p.Bits() == p.Addr().BitLen() {
		flags |= unix.RTF_HOST
		addrs = addrs[:unix.RTAX_NETMASK]
	} else {
		mask := netip.PrefixFrom(p.Addr(), p.Bits())
		m := make([]byte, p.Addr().BitLen()/8)
		for i := 0; i < mask.Bits(); i++ {
			m[i/8] |= 0x80 >> uint(i%8)
		}
		if p.Addr().Is4() {
			addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: [4]byte(m)}
		} else {
			addrs[unix.RTAX_NETMASK] = &route.Inet6Addr{IP: [16]byte(m)}
		}
	}
	typ := unix.RTM_ADD
	if del {
		typ = unix.RTM_DELETE
	}
	msg := route.RouteMessage{Version: unix.RTM_VERSION, Type: typ, Flags: flags, Index: ifc.Index,
		Seq: int(ribSeq.Add(1)), Addrs: addrs}
	b, err := msg.Marshal()
	if err != nil {
		return err
	}
	ribSock.once.Do(func() { ribSock.fd, ribSock.err = unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC) })
	if ribSock.err != nil {
		return fmt.Errorf("netcfg: routing socket: %w", ribSock.err)
	}
	ribSock.mu.Lock()
	defer ribSock.mu.Unlock()
	if _, err := unix.Write(ribSock.fd, b); err != nil {
		return fmt.Errorf("netcfg: %s route %s: %w", map[bool]string{false: "add", true: "delete"}[del], r.prefix, err)
	}
	return nil
}

// writeRIBRoutes adds and deletes routes, and says how the first that failed did.
func writeRIBRoutes(changes []routeChange) (first error) {
	for _, r := range changes {
		if err := ribWrite(r.routeSpec, r.del); err != nil && first == nil && !(r.del && errors.Is(err, syscall.ESRCH)) {
			first = err
		}
	}
	return first
}

// ribDefault is a family's default route: its gateway and interface.
func ribDefault(af int) (gw, iface string, err error) {
	routes, err := ribRoutes(af)
	if err != nil {
		return "", "", err
	}
	want := "0.0.0.0/0"
	if af == unix.AF_INET6 {
		want = "::/0"
	}
	for r := range routes { // of several the same one each time
		if r.prefix == want && r.gateway != "" && (iface == "" || r.iface+" "+r.gateway < iface+" "+gw) {
			gw, iface = r.gateway, r.iface
		}
	}
	if iface != "" {
		return gw, iface, nil
	}
	return "", "", fmt.Errorf("netcfg: no %s default route", map[bool]string{false: "IPv4", true: "IPv6"}[af == unix.AF_INET6])
}
