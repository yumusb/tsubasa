// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
)

// Routes are those that a tunnel has in the system's table: into it, or outside it by the default
// route's gateway, as its own packets to the server go.
//
// That gateway changes: a cable is pulled and Wi-Fi takes over, a laptop joins another network. The
// system takes the routes of an interface that goes down with it, and leaves others to lead to a
// gateway that is not there. So as soon as it says that the way out is another, what leads outside
// is made again by that; what leads into the tunnel stays, and nothing gets past it meanwhile.
type Routes struct {
	t    *routeTable
	mu   sync.Mutex
	out  [2]routeSpec              // the way out for IPv4 and for IPv6: prefix left empty, all of it while there was none
	by   atomic.Pointer[routeSpec] // IPv4's, to be asked at any time
	sets [2][]routesOut            // what goes by them
	sign [2]netip.Addr             // an address that is outside by one of ours: without it, it is inside
	host *HostRoutes               // Hosts
	stop context.CancelFunc
	done chan struct{}
}

// routesOut are routes of which some lead outside: lay has them do that by out.
type routesOut interface {
	lay(out routeSpec) (taken []routeSpec, err error)
	Close()
}

// A routeTable is the system's, as Routes needs it (tableOf, one for each system).
type routeTable struct {
	name, tun string                                      // the tunnel's interface, and what routes call it
	out       func(v6 bool) (gw, iface string, err error) // the default route's next hop
	snapshot  func() (map[routeSpec]bool, error)
	write     func([]routeChange) error // in order, going on past one that fails
	add       func(routeSpec) (existed bool, err error)
	del       func(routeSpec) error           // one that is gone is no error
	reach     func(servers []string) []string // those that a route can lead to, nil: all
	inside    func(netip.Addr) bool           // whether what is sent there goes into the tunnel, or nowhere
	several   bool                            // a network may have a route by each interface
	dir       string                          // where the journals are, "" for none
	boot      int64
}

type routeChange struct {
	routeSpec
	del bool
}

// NewRoutes has none yet, and knows the way out.
func NewRoutes(tunName string) (*Routes, error) {
	t, err := tableOf(tunName)
	if err != nil {
		return nil, err
	}
	own := addrsOf(tunName) // once: a system can take its time over that
	t.name, t.inside = tunName, func(a netip.Addr) bool { return leavesFrom(own, a) }
	t.dir, t.boot = journalDir()
	return newRoutes(t, Changes), nil
}

func newRoutes(t *routeTable, changes func(context.Context) <-chan struct{}) *Routes {
	ctx, stop := context.WithCancel(context.Background())
	r := &Routes{t: t, stop: stop, done: make(chan struct{})}
	news := changes(ctx)
	r.look()
	go func() {
		defer close(r.done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-news:
				r.look()
			}
		}
	}()
	return r
}

// look has what leads outside do that by the way out there is, if it does not.
func (r *Routes) look() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for v6, was := range r.out {
		gw, iface, err := r.t.out(v6 == 1)
		if err != nil {
			continue // there is none just now: the system says when there is
		}
		out := routeSpec{iface: iface, gateway: gw}
		if out == was && (!r.sign[v6].IsValid() || !r.t.inside(r.sign[v6])) {
			continue
		}
		if r.out[v6] = out; v6 == 0 {
			r.by.Store(&out)
		}
		if len(r.sets[v6]) == 0 {
			continue
		}
		if i, err := strconv.Atoi(iface); err == nil { // Windows
			if ifc, err := net.InterfaceByIndex(i); err == nil {
				iface = ifc.Name
			}
		}
		log.Printf("netcfg: this machine goes out by %s (%s) now, and what stays outside the tunnel with it", iface, gw)
		for _, s := range r.sets[v6] {
			if _, err := s.lay(out); err != nil {
				log.Print(err)
			}
		}
	}
}

// Out is the way out of this machine for IPv4, empty for none: the interface, on Windows its index,
// and the gateway.
func (r *Routes) Out() (iface, gateway string) {
	if by := r.by.Load(); by != nil {
		return by.iface, by.gateway
	}
	return "", ""
}

// Into sends cidrs into the tunnel, but for those of servers that they cover. 0.0.0.0/0 goes in as
// its two halves, so that the default route stays. After an error none is left.
func (r *Routes) Into(cidrs []string, servers []*net.UDPAddr) error {
	inside4, inside6, err := splitCIDRs(cidrs)
	if err != nil {
		return err
	}
	servers4, servers6, err := serverPrefixes(servers)
	if err != nil {
		return err
	}
	for v6, f := range [2][2][]string{{inside4, servers4}, {inside6, servers6}} {
		pins, err := pinsFor(f[0], f[1])
		if err == nil {
			err = r.put(v6, f[0], r.reached(pins))
		}
		if err != nil {
			r.Close()
			return err
		}
	}
	return nil
}

// Split sends all of IPv4 into the tunnel but for direct (a country's networks) and the servers;
// those at an IPv6 address stay outside too, whoever routes IPv6 into it (SinkIPv6). After an
// error none is left.
func (r *Routes) Split(direct []string, servers []*net.UDPAddr) error {
	direct, err := normalizeIPv4CIDRs(direct)
	if err != nil {
		return err
	}
	servers4, servers6, err := serverPrefixes(servers)
	if err != nil {
		return err
	}
	if err = r.put(0, []string{"0.0.0.0/0"}, append(r.reached(servers4), direct...)); err == nil {
		err = r.put(1, nil, r.reached(servers6))
	}
	if err != nil {
		r.Close()
	}
	return err
}

func (r *Routes) reached(servers []string) []string {
	if r.t.reach != nil {
		return r.t.reach(servers)
	}
	return servers
}

// put leads the networks inside, of one family, into the tunnel, and outside by the way out.
func (r *Routes) put(v6 int, inside, outside []string) error {
	if len(inside)+len(outside) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(outside) > 0 && r.out[v6].iface == "" {
		_, _, err := r.t.out(v6 == 1)
		return fmt.Errorf("the tunnel's servers have to stay outside it, and this machine has no way out for IPv%d: %v", 4+2*v6, err)
	}
	s := newRouteSet(r.t, [2]string{"routes", "routes6"}[v6], func(out routeSpec) []routeSpec {
		return tunnelRouteSpecs(inside, outside, r.t.tun, out.iface, out.gateway)
	})
	s.beside = r.t.several
	taken, err := s.lay(r.out[v6])
	if i := slices.IndexFunc(taken, func(t routeSpec) bool { return t.iface == r.t.tun }); i >= 0 && err == nil {
		err = fmt.Errorf("%s cannot be led into the tunnel: another route is there", taken[i].prefix)
	}
	if err != nil {
		s.Close()
		return err
	}
	r.sets[v6] = append(r.sets[v6], s)
	if len(outside) > 0 {
		r.sign[v6] = netip.MustParsePrefix(outside[0]).Addr()
	}
	return nil
}

// Hosts are the routes for single addresses beside these.
func (r *Routes) Hosts() *HostRoutes {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.host == nil {
		r.host = newHostRoutes(r.t, r.out[0])
		r.sets[0] = append(r.sets[0], r.host)
	}
	return r.host
}

// Ranges are routes for networks beside these, none yet.
func (r *Routes) Ranges() *RangeRoutes {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := newRangeRoutes(r.t, r.out[0])
	r.sets[0] = append(r.sets[0], s)
	return s
}

// Close takes all of them out.
func (r *Routes) Close() {
	r.stop()
	<-r.done
	r.mu.Lock()
	defer r.mu.Unlock()
	for v6, sets := range r.sets {
		for _, s := range slices.Backward(sets) {
			s.Close()
		}
		r.sets[v6] = nil
	}
	if r.host == nil {
		r.host = &HostRoutes{t: r.t} // closed: it makes none
	}
}

// leavesFrom is whether what this machine sends to a leaves from one of the addresses own, or not at
// all. Nothing is sent.
func leavesFrom(own []netip.Addr, a netip.Addr) bool {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 9)))
	if err != nil {
		return true
	}
	defer c.Close()
	return slices.Contains(own, c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().WithZone(""))
}

// addrsOf are the addresses of the interface name.
func addrsOf(name string) (list []netip.Addr) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, _ := ifc.Addrs()
	for _, on := range addrs {
		if p, err := netip.ParsePrefix(on.String()); err == nil {
			list = append(list, p.Addr().Unmap())
		}
	}
	return list
}

// HasAddr reports whether a is one of the addresses of the interface name.
func HasAddr(name string, a netip.Addr) bool {
	return slices.Contains(addrsOf(name), a.Unmap().WithZone(""))
}
