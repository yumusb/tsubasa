// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// This file is the OS plumbing for the fake-TCP wire on Linux. It drives the
// portable Endpoint engine (faketcp.go / conn.go) over a raw socket:
//
//   - One SOCK_RAW/IPPROTO_TCP socket with IP_HDRINCL does both send (we hand
//     it the full IP+TCP packet) and receive (it gets every inbound TCP packet;
//     a BPF filter narrows it to our port so we don't wake on the box's other
//     TCP traffic). It is of one address family: a server has one for each.
//   - The local kernel, seeing unsolicited "TCP" to a port it has no socket on,
//     would emit a RST and kill the fake flow. So there is a socket for it: at a
//     client one that listens and is shown nothing (hold), at a server the one by
//     which the kernel had the flow (Listener). Needs CAP_NET_RAW (root).

// rawSock is the raw socket, and what keeps the system's own TCP off its ports.
type rawSock struct {
	c     *net.IPConn
	rc    syscall.RawConn
	six   bool // it is for IPv6
	out   sender
	whole *pieces // sends in one piece what a card can cut; nil if there is none
	ports portRange
	held  int // a client's socket that holds its port; -1: there is none
	once  sync.Once

	// One goroutine reads at a time.
	read func(fd uintptr) bool
	buf  []byte
	n    int
	err  error
}

// sender sends several packets at a time.
type sender interface {
	WriteBatch([]ipv4.Message, int) (int, error)
}

// openRawSock opens a client's socket, for one port that it alone has.
func openRawSock(local netip.Addr, port uint16, _ netip.AddrPort) (*rawSock, error) {
	fd, err := hold(local, port)
	if err != nil {
		return nil, err
	}
	s, err := newRawSock(onePort(port), local.Is6())
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	s.held = fd
	return s, nil
}

func newRawSock(ports portRange, six bool) (*rawSock, error) {
	network := "ip4:tcp"
	if six {
		network = "ip6:tcp"
	}
	c, err := net.ListenIP(network, nil)
	if err != nil {
		return nil, fmt.Errorf("faketcp: socket (need CAP_NET_RAW/root): %w", err)
	}
	s := &rawSock{c: c, six: six, ports: ports, held: -1, buf: make([]byte, ipv6HdrLen+recvBufLen)}
	s.out, s.read = ipv4.NewPacketConn(c), s.read4
	if six {
		s.out, s.read = ipv6.NewPacketConn(c), s.read6
	}
	if s.rc, err = c.SyscallConn(); err == nil {
		var refused error
		err = s.rc.Control(func(fd uintptr) {
			if six {
				refused = errors.Join(
					unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_HDRINCL, 1),
					unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1))
			} else {
				refused = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_HDRINCL, 1)
			}
			if refused == nil {
				refused = attachPortFilter(int(fd), ports, six)
			}
			for opt, forced := range map[int]int{unix.SO_RCVBUF: unix.SO_RCVBUFFORCE, unix.SO_SNDBUF: unix.SO_SNDBUFFORCE} {
				if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, forced, roomToWait) != nil {
					_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, opt, roomToWait) // up to the system's limit
				}
			}
		})
		err = errors.Join(err, refused)
	}
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("faketcp: raw socket: %w", err)
	}
	return s, nil
}

func (s *rawSock) read4(fd uintptr) bool {
	s.n, s.err = unix.Read(int(fd), s.buf) // whom it is from is in it
	return s.err != unix.EAGAIN
}

// read6 reads a packet over IPv6, which comes without its IP header, and puts one ahead of it that says as much of it as
// the system does.
func (s *rawSock) read6(fd uintptr) bool {
	var about [64]byte
	n, m, _, from, err := unix.Recvmsg(int(fd), s.buf[ipv6HdrLen:], about[:], 0)
	if s.n, s.err = 0, err; err != nil {
		return err != unix.EAGAIN
	}
	src, ok := from.(*unix.SockaddrInet6)
	info := (*unix.Cmsghdr)(unsafe.Pointer(&about[0]))
	if at := unix.CmsgLen(0); ok && n <= 0xFFFF && m >= at+unix.SizeofInet6Pktinfo && info.Level == unix.IPPROTO_IPV6 && info.Type == unix.IPV6_PKTINFO {
		binary.BigEndian.PutUint32(s.buf, 6<<28)
		binary.BigEndian.PutUint16(s.buf[4:], uint16(n))
		s.buf[6], s.buf[7] = unix.IPPROTO_TCP, sixTTL
		copy(s.buf[8:24], src.Addr[:])
		copy(s.buf[24:40], about[at:]) // the address it came to
		s.n = ipv6HdrLen + n
	}
	return true
}

// hold takes a port from the system's own TCP with a socket that listens there and that a
// filter shows no packet: what a listener is not shown is not answered.
func hold(ip netip.Addr, port uint16) (int, error) {
	family, at := unix.AF_INET, unix.Sockaddr(nil)
	if ip.Is4() {
		at = &unix.SockaddrInet4{Port: int(port), Addr: ip.As4()}
	} else {
		family, at = unix.AF_INET6, &unix.SockaddrInet6{Port: int(port), Addr: ip.As16()}
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("faketcp: %w", err)
	}
	none := unix.SockFilter{Code: 0x06} // BPF_RET|BPF_K: 0 bytes of it
	err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &none})
	if err == nil && family == unix.AF_INET6 {
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
	}
	if err == nil {
		err = unix.Bind(fd, at)
	}
	if err == nil {
		err = unix.Listen(fd, 1)
	}
	if err != nil {
		unix.Close(fd)
		if err == unix.EADDRINUSE {
			err = ErrPortUsed
		}
		return 0, fmt.Errorf("faketcp: port %d: %w", port, err)
	}
	return fd, nil
}

// next is the next packet to one of our ports, good until the next call.
func (s *rawSock) next() (segment, []byte, error) {
	for {
		if err := s.rc.Read(s.read); err != nil {
			return segment{}, nil, err
		}
		if s.err != nil && s.err != unix.EINTR {
			return segment{}, nil, s.err
		}
		if seg, err := parse(s.buf[:max(s.n, 0)]); err == nil && s.ports.has(seg.dstPort) {
			return seg, s.buf[:s.n], nil
		}
	}
}

// ready is what next is where one is there already, and does not wait where none is.
func (s *rawSock) ready() (segment, bool) {
	for {
		if err := s.rc.Control(func(fd uintptr) { s.read(fd) }); err != nil || s.err != nil {
			return segment{}, false
		}
		if seg, err := parse(s.buf[:max(s.n, 0)]); err == nil && s.ports.has(seg.dstPort) {
			return seg, true
		}
	}
}

// send writes a full IP+TCP packet to ip (the IP header already carries the
// real addresses; this just routes it).
func (s *rawSock) send(ip netip.Addr, pkt []byte) error {
	_, err := s.c.WriteToIP(pkt, &net.IPAddr{IP: ip.AsSlice()})
	return err
}

// outgoing is a run of segments on its way out: of each the header, and what it carries
// where that lies.
type outgoing struct {
	hdr  [maxRun][hdrMost]byte
	bufs [maxRun][2][]byte
	msgs [maxRun]ipv4.Message
	to   net.IPAddr
}

var outgoings = sync.Pool{New: func() any {
	o := new(outgoing)
	for i := range o.msgs {
		o.msgs[i] = ipv4.Message{Buffers: o.bufs[i][:], Addr: &o.to}
	}
	return o
}}

// sendRun sends datagrams on e's connection, and in one piece what a card can cut (pieces) if the other end can take it apart.
func (s *rawSock) sendRun(e *Endpoint, data [][]byte, joined bool) error {
	for i := 0; joined && s.whole != nil && i < len(data); {
		n := alike(data[i:])
		if n < pieceMin {
			i += n
			continue
		}
		if err := s.sendEach(e, data[:i], joined); err != nil {
			return err
		}
		sent, err := s.whole.send(e, data[i:i+n])
		if err != nil {
			return err
		}
		if data, i = data[i+sent:], 0; sent < n {
			break
		}
	}
	return s.sendEach(e, data, joined)
}

// sendEach sends datagrams one by one, maxRun of them in one system call.
func (s *rawSock) sendEach(e *Endpoint, data [][]byte, joined bool) error {
	o := outgoings.Get().(*outgoing)
	defer outgoings.Put(o)
	o.to.IP = e.remoteIP.AsSlice()
	for len(data) > 0 {
		run := data[:min(len(data), maxRun)]
		data = data[len(run):]
		long := e.seal(o.hdr[:], run, joined)
		if long == 0 {
			return errNotUp
		}
		for i, d := range run {
			o.bufs[i] = [2][]byte{o.hdr[i][:long], d}
		}
		for ms := o.msgs[:len(run)]; len(ms) > 0; {
			n, err := s.out.WriteBatch(ms, 0)
			if err != nil {
				return err
			}
			ms = ms[n:]
		}
	}
	return nil
}

func (s *rawSock) setReadDeadline(t time.Time) error { return s.c.SetReadDeadline(t) }

// close ends the wire, and a read of it that waits.
func (s *rawSock) close() {
	s.once.Do(func() {
		_ = s.c.Close()
		if s.whole != nil {
			s.whole.close()
		}
		if s.held >= 0 {
			_ = unix.Close(s.held)
		}
	})
}

// attachPortFilter narrows the raw socket to TCP segments whose dst port is
// one of ours, so we don't wake on the host's other TCP traffic. Classic BPF
// over what the socket is handed, an IPv4 packet or over IPv6 the segment alone:
// X = IHL*4, or 0; A = halfword at [X+2] (TCP dst port); accept iff first <= A <= last.
func attachPortFilter(fd int, port portRange, six bool) error {
	const (
		ldB    = 0x30 // BPF_LD|BPF_B|BPF_ABS
		andK   = 0x54 // BPF_ALU|BPF_AND|BPF_K
		lshK   = 0x64 // BPF_ALU|BPF_LSH|BPF_K
		tax    = 0x07 // BPF_MISC|BPF_TAX
		ldxImm = 0x01 // BPF_LDX|BPF_W|BPF_IMM
		ldhInd = 0x48 // BPF_LD|BPF_H|BPF_IND
		jgeK   = 0x35 // BPF_JMP|BPF_JGE|BPF_K
		jgtK   = 0x25 // BPF_JMP|BPF_JGT|BPF_K
		retK   = 0x06 // BPF_RET|BPF_K
	)
	prog := []unix.SockFilter{
		{Code: ldB, K: 0},     // A = IP[0]
		{Code: andK, K: 0x0f}, // A &= 0x0f
		{Code: lshK, K: 2},    // A <<= 2  (IHL*4)
		{Code: tax},           // X = A
	}
	if six {
		prog = []unix.SockFilter{{Code: ldxImm, K: 0}}
	}
	prog = append(prog, []unix.SockFilter{
		{Code: ldhInd, K: 2},                              // A = [X+2] = TCP dst port
		{Code: jgeK, Jt: 0, Jf: 2, K: uint32(port.first)}, // below first: drop
		{Code: jgtK, Jt: 1, Jf: 0, K: uint32(port.last)},  // above last: drop
		{Code: retK, K: 0xFFFFFFFF},                       // accept whole packet
		{Code: retK, K: 0},                                // drop
	}...)
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len: uint16(len(prog)), Filter: &prog[0],
	})
}
