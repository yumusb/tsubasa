// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// lan6 keeps the devices that use this machine as their gateway (OnlyLANGateway) from going out beside it. It carries
// their IPv4. Where another router on their network advertises IPv6 they take that first, and ask the resolvers it names.
// So each of them, and no other device, is told that the router is gone: in its name, at lifetime zero, all it advertises
// that leads out (RFC 6104 has this for a router that should not be there). What is within the network they keep.
//
// A device is one of them that sends by way of this machine. Whether one does is listened for when it asks for this
// machine's hardware address, as a host does that has joined the network and looks for its gateway (check): to listen
// always took a seventh of what the machine can forward.
//
// It is told then, whenever the router says otherwise, and when it looks for either again; and only while it answers for
// its IPv4 address: Android stays on a network that has lost IPv6, but not on one that had not given it IPv4 yet. When it
// has answered, and it is an hour since it was seen to send by this machine, it is listened for anew.
type lan6 struct {
	own  hwAddr                       // of this machine's interface there
	self func() []netip.Prefix        // and its addresses
	lans []netip.Prefix               // the gateway's networks
	near func() map[hwAddr]netip.Addr // the hosts there that this machine knows
	send func(frame []byte)
	// check listens for a while for what a device sends to this machine, and has sends look at it. l.mu is held.
	check func(dev hwAddr, ip netip.Addr)

	mu      sync.Mutex
	routers map[netip.Addr]routerSaid
	devices map[hwAddr]*lanDevice
}

type hwAddr [6]byte

type routerSaid struct {
	by       hwAddr
	as, gone []byte // its advertisement, and what takes it back
}

type lanDevice struct {
	ip    netip.Addr
	until time.Time // it is taken for one of the gateway's
	asked time.Time // for its IPv4 address
	step  int       // of askAfter
	again *time.Timer
	told  bool
}

// A device is asked, and told, more than once: what a router says to all is held back over Wi-Fi until those that sleep
// wake, and may come after what is said to one.
var askAfter = [...]time.Duration{0, 300 * time.Millisecond, 700 * time.Millisecond, 2 * time.Second}

const (
	deviceKept   = 12 * time.Hour // after it was last seen to send by way of this machine: a phone sleeps as long
	joinedKept   = time.Minute    // after it has asked for routers: it has joined the network anew, perhaps with another gateway
	lanDevices   = 1024
	lanRouters   = 16
	arpRequest   = 1
	arpReply     = 2
	icmpSolicit  = 133
	icmpAdvert   = 134
	optRoute     = 24
	optResolvers = 25
)

var (
	allNodes   = netip.MustParseAddr("ff02::1")
	allRouters = netip.MustParseAddr("ff02::2")
	global6    = netip.MustParsePrefix(GlobalIPv6)
)

// hears takes a frame of ARP or IPv6 that came in by the interface.
func (l *lan6) hears(f []byte) {
	if len(f) < 14+28 {
		return
	}
	from, p := hwAddr(f[6:12]), f[14:]
	l.mu.Lock()
	defer l.mu.Unlock()
	d := l.devices[from]
	if binary.BigEndian.Uint16(f[12:]) == 0x0806 {
		ip, to := netip.AddrFrom4([4]byte(p[14:18])), netip.AddrFrom4([4]byte(p[24:28]))
		switch {
		case p[7] == arpReply && d != nil && d.ip == ip && time.Since(d.asked) < 3*time.Second:
			l.tells(from, d)
		case p[7] == arpRequest && len(l.routers) > 0 && l.within(ip) && slices.ContainsFunc(l.self(), func(p netip.Prefix) bool { return p.Addr() == to }):
			if d != nil {
				d.ip = ip
				l.asks(d)
			} else {
				l.checks(from, ip)
			}
		}
		return
	}
	n := 40 + int(binary.BigEndian.Uint16(p[4:]))
	if len(p) < n || n < 40+8 || p[6] != 58 || p[7] != 255 {
		return // a hop limit of 255: from this network, and no farther
	}
	switch src, icmp := netip.AddrFrom16([16]byte(p[8:24])), p[40:n]; {
	case icmp[0] == icmpSolicit && d != nil:
		if soon := time.Now().Add(joinedKept); d.until.After(soon) {
			d.until = soon
		}
		l.asks(d)
	case icmp[0] == icmpAdvert && src.IsLinkLocalUnicast():
		l.advertises(from, src, icmp)
	}
}

// checks has a host looked at that may be one of the devices: not a router, by which come the answers to all that this
// machine sends out.
func (l *lan6) checks(dev hwAddr, ip netip.Addr) {
	d := l.devices[dev]
	if !l.within(ip) || d != nil && time.Until(d.until) > deviceKept-time.Hour {
		return
	}
	for _, r := range l.routers {
		if r.by == dev {
			return
		}
	}
	l.check(dev, ip)
}

// within says whether an address is on one of the gateway's networks.
func (l *lan6) within(a netip.Addr) bool {
	return slices.ContainsFunc(l.lans, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (l *lan6) hasRouter() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.routers) > 0
}

// sends takes a frame of IPv4 that a device has sent to this machine, and says whether it is to go by way of it: to an
// address on none of its networks.
func (l *lan6) sends(f []byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(f) < 14+20 {
		return false
	}
	dev, ip, to := hwAddr(f[6:12]), netip.AddrFrom4([4]byte(f[14+12:14+16])), netip.AddrFrom4([4]byte(f[14+16:14+20]))
	if !l.within(ip) || l.within(to) {
		return false
	}
	known := l.devices[dev] != nil
	if d := l.knows(dev, ip, time.Now().Add(deviceKept)); d != nil && !known {
		l.asks(d)
	}
	return true
}

func (l *lan6) knows(dev hwAddr, ip netip.Addr, until time.Time) *lanDevice {
	d := l.devices[dev]
	if d == nil {
		if len(l.devices) >= lanDevices {
			return nil
		}
		d = &lanDevice{again: time.AfterFunc(deviceKept, func() { l.ask(dev) })}
		l.devices[dev] = d
	}
	d.ip, d.until = ip, until
	return d
}

// advertises takes what a router says of itself.
func (l *lan6) advertises(by hwAddr, router netip.Addr, ra []byte) {
	gone := withdrawal(ra)
	if gone == nil {
		delete(l.routers, router)
		return
	}
	first := len(l.routers) == 0
	if _, known := l.routers[router]; known || len(l.routers) < lanRouters {
		l.routers[router] = routerSaid{by, bytes.Clone(ra), gone}
	}
	for _, d := range l.devices {
		l.asks(d)
	}
	if first {
		for dev, ip := range l.near() {
			if l.devices[dev] == nil {
				l.checks(dev, ip)
			}
		}
	}
}

// asks begins asking a device, or begins again.
func (l *lan6) asks(d *lanDevice) {
	d.step = 0
	d.again.Reset(0)
}

func (l *lan6) ask(dev hwAddr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	d, now := l.devices[dev], time.Now()
	if d == nil {
		return
	}
	if !now.Before(d.until) {
		delete(l.devices, dev)
		return
	}
	for _, p := range l.self() {
		if len(l.routers) > 0 && p.Contains(d.ip) {
			d.asked = now
			l.send(whoHas(l.own, p.Addr(), dev, d.ip))
			break
		}
	}
	if d.step++; d.step < len(askAfter) {
		d.again.Reset(askAfter[d.step])
	}
}

func (l *lan6) tells(dev hwAddr, d *lanDevice) {
	for router, said := range l.routers {
		l.send(icmp6(l.own, dev, router, allNodes, said.gone))
		if !d.told {
			log.Printf("netcfg: %v uses this gateway: told that the IPv6 router %v beside it is gone", d.ip, router)
		}
	}
	d.told = d.told || len(l.routers) > 0
	l.checks(dev, d.ip)
}

// givesBack tells the devices what the routers said, and returns who they are, for the next run to know them (remembers):
// one may have no need to look for this machine again.
func (l *lan6) givesBack() (devices string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for dev, d := range l.devices {
		devices += fmt.Sprintf("%x %v %d\n", dev, d.ip, d.until.Unix())
		for router, said := range l.routers {
			if d.told {
				l.send(icmp6(l.own, dev, router, allNodes, said.as))
			}
		}
	}
	clear(l.devices) // none is asked again
	return devices
}

func (l *lan6) remembers(devices string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for line := range strings.Lines(devices) {
		var dev []byte
		var at string
		var until int64
		n, _ := fmt.Sscanf(line, "%x %s %d", &dev, &at, &until)
		if ip, err := netip.ParseAddr(at); n == 3 && err == nil && len(dev) == len(hwAddr{}) && l.within(ip) {
			l.knows(hwAddr(dev), ip, time.Unix(until, 0))
		}
	}
}

// withdrawal is a router advertisement that takes back what ra leads out by: the router, its routes to beyond the network
// and its resolvers. Nil where it leads nowhere: what joins small radios to the network, say, advertises the way to them.
func withdrawal(ra []byte) []byte {
	if len(ra) < 16 {
		return nil
	}
	leads := binary.BigEndian.Uint16(ra[6:]) != 0
	out := make([]byte, 16, len(ra)) // of the rest it says nothing
	out[0] = icmpAdvert
	for o := ra[16:]; len(o) > 0; {
		if len(o) < 8 || o[1] == 0 || len(o) < 8*int(o[1]) {
			return nil // a host takes nothing of it
		}
		opt := o[:8*int(o[1])]
		o = o[len(opt):]
		if opt[0] == optResolvers || opt[0] == optRoute && leadsOut(opt) {
			leads = leads || binary.BigEndian.Uint32(opt[4:]) != 0
			out = append(append(append(out, opt[:4]...), 0, 0, 0, 0), opt[8:]...)
		}
	}
	if !leads {
		return nil
	}
	return out
}

func leadsOut(route []byte) bool {
	var to [16]byte
	copy(to[:], route[8:])
	return netip.PrefixFrom(netip.AddrFrom16(to), min(int(route[2]), 128)).Overlaps(global6)
}

// whoHas is the frame that asks one device whether it has an IPv4 address.
func whoHas(own hwAddr, self netip.Addr, dev hwAddr, ip netip.Addr) []byte {
	return slices.Concat(dev[:], own[:], []byte{0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, arpRequest}, own[:], self.AsSlice(), make([]byte, 6), ip.AsSlice())
}

// ping is the frame of an echo request.
func ping(own, dev hwAddr, from, to netip.Addr) []byte {
	ip := slices.Concat([]byte{0x45, 0, 0, 20 + 8, 0, 0, 0, 0, 64, 1, 0, 0}, from.AsSlice(), to.AsSlice())
	binary.BigEndian.PutUint16(ip[10:], checksum(0, ip))
	return slices.Concat(dev[:], own[:], []byte{0x08, 0}, ip, []byte{8, 0, 0xF7, 0xFF, 0, 0, 0, 0})
}

// icmp6 is the frame of an ICMPv6 message, from src to a multicast address, for one device or for a group's (RFC 6085).
func icmp6(own, dev hwAddr, src, dst netip.Addr, msg []byte) []byte {
	head := []byte{0x86, 0xDD, 0x60, 0, 0, 0, byte(len(msg) >> 8), byte(len(msg)), 58, 255}
	f := slices.Concat(dev[:], own[:], head, src.AsSlice(), dst.AsSlice(), msg)
	icmp := f[14+40:]
	icmp[2], icmp[3] = 0, 0
	binary.BigEndian.PutUint16(icmp[2:], checksum(uint32(len(msg)+58), f[14+8:])) // with the addresses, the pseudo-header's
	return f
}

func checksum(sum uint32, b []byte) uint16 {
	for i, v := range b {
		sum += uint32(v) << (8 * (^i & 1))
	}
	sum = sum>>16 + sum&0xFFFF
	return ^uint16(sum>>16 + sum)
}
