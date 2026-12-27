// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// OnlyLANGateway has the devices of lans that use this machine as their gateway go out by it alone, not by an IPv6 router
// beside it (lan6), on each interface that is on one of lans, as they come and go. What it returns ends that, and gives
// them the router back. beyond is an address of this machine on none of lans.
func OnlyLANGateway(lans []string, beyond netip.Addr) (end func()) {
	var on []netip.Prefix
	for _, lan := range lans {
		if p, err := netip.ParsePrefix(lan); err == nil {
			on = append(on, p)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		told := Changes(ctx)
		open := make(map[lanPort]lanWatch)
		for ctx.Err() == nil {
			ports := lanPorts(on)
			for p, w := range open {
				if !slices.Contains(ports, p) || w.ctx.Err() != nil {
					w.end()
					delete(open, p)
				}
			}
			for _, p := range ports {
				if _, is := open[p]; is {
					continue
				}
				w, err := watchLAN6(p, on, beyond)
				if err != nil {
					log.Printf("netcfg: devices that use this gateway may still go out by an IPv6 router beside it: %v", err)
				}
				open[p] = w
			}
			select {
			case <-told:
			case <-ctx.Done():
			}
		}
		for _, w := range open {
			w.end()
		}
	}()
	return func() { cancel(); <-done }
}

// lanPort is an interface of this machine on a network of the gateway's, and lanWatch the lan6 there: ctx is done when it
// hears no more.
type lanPort struct {
	index int
	name  string
	own   hwAddr
}

type lanWatch struct {
	ctx context.Context
	end func()
}

func lanPorts(lans []netip.Prefix) (ports []lanPort) {
	all, _ := net.Interfaces()
	for _, i := range all {
		if i.Flags&net.FlagUp != 0 && len(i.HardwareAddr) == len(hwAddr{}) && slices.ContainsFunc(addrs4(i.Index), func(a netip.Prefix) bool {
			return slices.ContainsFunc(lans, func(p netip.Prefix) bool { return p.Contains(a.Addr()) })
		}) {
			ports = append(ports, lanPort{i.Index, i.Name, hwAddr(i.HardwareAddr)})
		}
	}
	return ports
}

// addrs4 is the IPv4 addresses of an interface, each with the network it is on.
func addrs4(index int) (list []netip.Prefix) {
	as, _ := (&net.Interface{Index: index}).Addrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			list = append(list, p)
		}
	}
	return list
}

func watchLAN6(p lanPort, lans []netip.Prefix, beyond netip.Addr) (lanWatch, error) {
	out, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0) // of no protocol: it receives nothing
	if err != nil {
		return lanWatch{context.Background(), func() {}}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var busy sync.WaitGroup
	l := &lan6{own: p.own, lans: lans, routers: make(map[netip.Addr]routerSaid), devices: make(map[hwAddr]*lanDevice)}
	l.self = func() []netip.Prefix { return addrs4(p.index) }
	l.near = func() map[hwAddr]netip.Addr { return neighbours(p.name) }
	l.send = func(f []byte) {
		_ = unix.Sendto(out, f, 0, &unix.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16(f[12:]), Ifindex: p.index})
	}
	checking := make(map[hwAddr]bool) // l.mu guards it
	l.check = func(dev hwAddr, ip netip.Addr) {
		if checking[dev] || len(checking) >= checkMost {
			return
		}
		lan := slices.IndexFunc(lans, func(p netip.Prefix) bool { return p.Contains(ip) })
		f, err := hearFrames(p.index, unix.ETH_P_IP, sentOut(dev, ip, lans[lan]), nil)
		if err != nil {
			return
		}
		checking[dev] = true
		busy.Go(func() {
			stop := context.AfterFunc(ctx, func() { _ = f.Close() })
			_ = f.SetReadDeadline(time.Now().Add(checkFor))
			for b, sends := make([]byte, 64), false; !sends; {
				n, err := f.Read(b)
				if err != nil {
					break
				}
				sends = l.sends(b[:n])
			}
			if stop() {
				_ = f.Close()
			}
			l.mu.Lock()
			delete(checking, dev)
			l.mu.Unlock()
		})
		// A device that has IPv6 may send nothing by IPv4. What it answers to this address comes here if this is its
		// gateway, and else goes elsewhere.
		l.send(ping(p.own, dev, beyond, ip))
	}
	known := filepath.Join("/run/tsubasa", "gateway-"+journalName(p.name)) // what a run leaves the next, until the system starts again
	if b, err := os.ReadFile(known); err == nil {
		l.remembers(string(b))
	}
	listen := func(proto uint16, which []bpf.Instruction, groups ...hwAddr) error {
		f, err := hearFrames(p.index, proto, which, groups)
		if err != nil {
			return err
		}
		context.AfterFunc(ctx, func() { _ = f.Close() })
		busy.Go(func() {
			defer cancel() // the interface has gone down, say
			for b := make([]byte, 2048); ; {
				n, err := f.Read(b)
				if err != nil {
					return
				}
				l.hears(b[:n])
			}
		})
		return nil
	}
	hosts, routers := hwAddr{0x33, 0x33, 0, 0, 0, 1}, hwAddr{0x33, 0x33, 0, 0, 0, 2}
	if err = listen(unix.ETH_P_ARP, []bpf.Instruction{bpf.RetConstant{Val: 14 + 28}}); err == nil {
		err = listen(unix.ETH_P_IPV6, ofRouters, hosts, routers)
	}
	if err == nil {
		busy.Go(func() { // what do you advertise? As a host asks that has just come (RFC 4861 section 6.3.7)
			for range 3 {
				l.send(icmp6(p.own, routers, netip.IPv6Unspecified(), allRouters, []byte{icmpSolicit, 7: 0}))
				select {
				case <-time.After(4 * time.Second):
				case <-ctx.Done():
				}
				if ctx.Err() != nil || l.hasRouter() {
					return
				}
			}
		})
	}
	return lanWatch{ctx, func() {
		cancel()
		busy.Wait()
		devices := l.givesBack()
		unix.Close(out)
		_ = os.MkdirAll(filepath.Dir(known), 0o700)
		_ = os.WriteFile(known, []byte(devices), 0o600)
	}}, err
}

// A device that answers no ping, as Windows does not, soon sends something by its gateway once it has found it.
var checkFor = 10 * time.Second

const checkMost = 32 // at once: each is a filter that what comes in passes

// sentOut is what a device sends from its own address to this machine's interface, for an address not on their network.
func sentOut(dev hwAddr, ip netip.Addr, lan netip.Prefix) []bpf.Instruction {
	from, net := ip.As4(), lan.Masked().Addr().As4()
	return []bpf.Instruction{
		bpf.LoadExtension{Num: bpf.ExtType},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.PACKET_HOST, SkipTrue: 10},
		bpf.LoadAbsolute{Off: 14 + 12, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: binary.BigEndian.Uint32(from[:]), SkipTrue: 8},
		bpf.LoadAbsolute{Off: 14 + 16, Size: 4},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: ^uint32(1<<(32-lan.Bits()) - 1)},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: binary.BigEndian.Uint32(net[:]), SkipTrue: 5},
		bpf.LoadAbsolute{Off: 6, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: binary.BigEndian.Uint32(dev[:]), SkipTrue: 3},
		bpf.LoadAbsolute{Off: 10, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(binary.BigEndian.Uint16(dev[4:])), SkipTrue: 1},
		bpf.RetConstant{Val: 14 + 20},
		bpf.RetConstant{},
	}
}

// ofRouters is what routers advertise and are asked for.
var ofRouters = []bpf.Instruction{
	bpf.LoadAbsolute{Off: 14 + 6, Size: 1},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_ICMPV6, SkipTrue: 4},
	bpf.LoadAbsolute{Off: 14 + 40, Size: 1},
	bpf.JumpIf{Cond: bpf.JumpEqual, Val: icmpSolicit, SkipTrue: 1},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: icmpAdvert, SkipTrue: 1},
	bpf.RetConstant{Val: 2048},
	bpf.RetConstant{},
}

// neighbours is the hosts that this machine knows by an interface, by their hardware addresses.
func neighbours(port string) map[hwAddr]netip.Addr {
	table, _ := os.ReadFile("/proc/net/arp")
	list := make(map[hwAddr]netip.Addr)
	for line := range strings.Lines(string(table)) { // address, type, flags, hardware address, mask, interface
		f := strings.Fields(line)
		if len(f) != 6 || f[5] != port {
			continue
		}
		ip, _ := netip.ParseAddr(f[0])
		if hw, _ := net.ParseMAC(f[3]); len(hw) == len(hwAddr{}) && hwAddr(hw) != (hwAddr{}) {
			list[hwAddr(hw)] = ip
		}
	}
	return list
}

// hearFrames is the frames of one protocol that come in by an interface and pass a filter, those to groups among them,
// one a read.
func hearFrames(index int, proto uint16, which []bpf.Instruction, groups []hwAddr) (*os.File, error) {
	raw, err := bpf.Assemble(which)
	if err != nil {
		return nil, err
	}
	prog := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		prog[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0) // of no protocol until the filter is there
	if err != nil {
		return nil, err
	}
	err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]})
	for _, g := range groups {
		if err == nil {
			m := unix.PacketMreq{Ifindex: int32(index), Type: unix.PACKET_MR_MULTICAST, Alen: uint16(len(g))}
			copy(m.Address[:], g[:])
			err = unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &m)
		}
	}
	if err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16([]byte{byte(proto >> 8), byte(proto)}), Ifindex: index})
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "frames"), nil
}
