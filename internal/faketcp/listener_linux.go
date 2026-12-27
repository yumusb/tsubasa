// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/AFK-in-RL/tsubasa/internal/due"
)

// Listener is the server side of a fake-TCP wire.
//
// The system's own TCP answers whoever comes to its ports, as at any server. What comes is read beside it, by a raw
// socket. When something has come by a connection that only a client can have sent (Mine), it is taken over: the system's
// socket keeps its place, is shown nothing more and says nothing more, and this end goes on from the numbers the system
// had. What goes to a client before that, the answer to its hello, goes by the system's socket. A connection that is
// somebody else's (Strange) is given to whom that is for, with all that came by it still to be read (OnDoubt). So nobody
// is told from another before it is proved who he is, and there is no TCP here but the system's to tell anybody by.
type Listener struct {
	s    *rawSock
	ears []*os.File // the system's sockets that listen, by port

	mu    sync.Mutex
	peers map[netip.AddrPort]*peer
	early *peer // of whom something has come before the system had finished with the connection
	doubt func(known context.Context, from netip.AddrPort, give Give)
	old   due.Timer

	// One goroutine reads at a time, and says what it makes of what it read.
	last *peer
	from netip.AddrPort
	at   int    // where in what its connection brought that begins
	more []byte // datagrams of the last packet read that are still to be given out
}

// peer is somebody's connection.
type peer struct {
	from  netip.AddrPort
	at    netip.AddrPort // the address and port of ours it came to
	state atomic.Int32
	heard atomic.Int64 // when something last came by it, or it was made, in unix nanoseconds
	ep    *Endpoint    // once it is taken over

	mu    sync.Mutex // Listener.mu goes before it
	begun bool       // the first number is known:
	first uint32     // that of the first byte the other end sends
	fd    int        // the system's socket, -1 where there is none (yet)
	waits [][]byte   // what is to go by that when it is there
	said  uint32     // the bytes that have gone by it
	mute  bool       // it closes without a word
	know  func()     // ends the doubt that was told (OnDoubt)
	came  bool       // something has come by it, and these are known:
	base  uint32     // the number of the first byte that goes to it
	top   uint32     // and the one behind the highest that has come from it
}

const (
	theSystems = iota // it may be anybody's
	aStrangers        // it is somebody else's
	gone
	owing // it is a client's, and the system waits for word of something that it sent
	ours
)

const (
	maxPeers = 4096 // connections at once
	backlog  = 4096
	mostWait = 64      // datagrams that wait for the system's socket
	maxAhead = 1 << 16 // how far into a connection what says whose it is may be
)

// How long nothing comes by a connection before it is over, before it is in doubt whose it is, and before one is over that
// was answered and has proved nothing.
var peerTTL, doubtAfter, unprovedFor = 5 * time.Minute, 100 * time.Millisecond, time.Minute

// ListenPorts opens a fake-TCP listener on the ports from first to last of the address at, of every one of its family where
// that is unspecified. A client's flow is answered from the port it came to. No other program can have one of the ports.
func ListenPorts(at netip.Addr, first, last uint16) (WirePacketConn, error) {
	l := &Listener{peers: make(map[netip.AddrPort]*peer)}
	for p := int(first); p <= int(last); p++ {
		ear, err := listen(netip.AddrPortFrom(at, uint16(p)))
		if err != nil {
			l.deafen()
			return nil, err
		}
		l.ears = append(l.ears, ear)
	}
	s, err := newRawSock(portRange{first, last}, at.Is6())
	if err != nil {
		l.deafen()
		return nil, err
	}
	s.whole, _ = openPieces(at.Is6())
	l.s = s
	for _, ear := range l.ears {
		rc, err := ear.SyscallConn()
		if err != nil {
			l.Close()
			return nil, err
		}
		go rc.Read(func(fd uintptr) bool { // until it is closed
			l.mu.Lock()
			defer l.mu.Unlock()
			l.accept(int(fd))
			return false
		})
	}
	return l, nil
}

// listen is a socket of the system's that listens.
func listen(at netip.AddrPort) (*os.File, error) {
	family := unix.AF_INET
	if at.Addr().Is6() {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("faketcp: %w", err)
	}
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_SAVE_SYN, 1) // what these say of a connection is so of those made here
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_MAXSEG, int(serverMSS(at.Addr())))
	err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	if err == nil && family == unix.AF_INET6 {
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
	}
	if err == nil {
		err = unix.Bind(fd, sockaddr(at))
	}
	if err == nil {
		err = unix.Listen(fd, backlog)
	}
	if err != nil {
		unix.Close(fd)
		if err == unix.EADDRINUSE {
			err = ErrPortUsed
		}
		return nil, fmt.Errorf("faketcp: port %d: %w", at.Port(), err)
	}
	return os.NewFile(uintptr(fd), "tcp "+at.String()), nil
}

// accept takes the connections that wait at a socket that listens (l.mu).
func (l *Listener) accept(ear int) {
	for {
		fd, from, err := unix.Accept4(ear, unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC)
		switch {
		case err == nil:
			l.has(fd, addrPort(from))
		case err != unix.EINTR && err != unix.ECONNABORTED:
			return
		}
	}
}

// has takes a connection that the system has made (l.mu).
func (l *Listener) has(fd int, from netip.AddrPort) {
	to, err := unix.Getsockname(fd)
	if err != nil {
		unix.Close(fd)
		return
	}
	at := addrPort(to)
	p := l.peers[from]
	if p == nil && l.early != nil && l.early.from == from {
		p, l.early = l.early, nil // the reader has it already
		l.keep(p)
	}
	if p == nil || p.at.Port() != at.Port() || !p.hasNone() {
		if p != nil {
			l.drop(p) // the other end uses its port anew
		}
		if len(l.peers) >= maxPeers && !l.makeRoom() {
			unix.Close(fd)
			return
		}
		p = &peer{from: from, at: at, fd: -1}
		l.keep(p)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fd = fd
	if syn, err := getsockopt(fd, unix.TCP_SAVED_SYN, 256); err == nil { // it is none where it came while too many did
		if s, err := parse(syn); err == nil {
			p.first, p.begun = s.seq+1, true
		}
	}
	_ = p.say(p.waits)
	p.waits = nil
}

// keep has a connection be one of those known (l.mu).
func (l *Listener) keep(p *peer) {
	p.heard.Store(time.Now().UnixNano())
	l.peers[p.from] = p
	l.old.In(doubtAfter, l.sweep)
}

// hasNone says that the system has yet to make it.
func (p *peer) hasNone() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.fd < 0 && p.state.Load() == theSystems
}

// makeRoom ends the connection that has been there for the longest of those that have proved nothing (l.mu).
func (l *Listener) makeRoom() bool {
	var eldest *peer
	for _, p := range l.peers {
		if p.state.Load() < gone && (eldest == nil || p.heard.Load() < eldest.heard.Load()) {
			eldest = p
		}
	}
	if eldest != nil {
		l.drop(eldest)
	}
	return eldest != nil
}

// drop ends a connection (l.mu). What a client's was the system says nothing of.
func (l *Listener) drop(p *peer) {
	delete(l.peers, p.from)
	p.mu.Lock()
	defer p.mu.Unlock()
	was := p.state.Swap(gone)
	p.known()
	if p.fd < 0 || was == aStrangers { // whoever has that closes it
		return
	}
	if was >= owing && !p.mute {
		_ = unix.SetsockoptLinger(p.fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1}) // one word, and an old one, and not one after another
	}
	p.unread()
	unix.Close(p.fd)
	p.fd = -1
}

// unread passes over what the system's socket has for its program: one that is closed with some of that there says so to
// the other end (p.mu).
func (p *peer) unread() {
	var some [4096]byte
	for {
		if n, _, err := unix.Recvfrom(p.fd, some[:], unix.MSG_TRUNC|unix.MSG_DONTWAIT); n <= 0 || err != nil {
			return
		}
	}
}

// sweep ends the connections that are over, and says which are in doubt.
func (l *Listener) sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, next := time.Now(), peerTTL
	for _, p := range l.peers {
		state, for_ := p.state.Load(), peerTTL
		if state == aStrangers {
			continue // until it is closed
		}
		p.mu.Lock()
		tell := p.anybodys() && p.know == nil && l.doubt != nil
		if tell {
			for_ = doubtAfter
		} else if state == theSystems && p.answered() {
			for_ = unprovedFor
		}
		left := for_ - now.Sub(time.Unix(0, p.heard.Load()))
		if left <= 0 && tell {
			l.tell(p)
			left += peerTTL - for_ // it stays as it is if nobody wants it
		}
		p.mu.Unlock()
		if left <= 0 {
			l.drop(p)
		} else {
			next = min(next, left)
		}
	}
	if len(l.peers) > 0 {
		l.old.In(next, l.sweep)
	}
}

// OnDoubt has f called, on a goroutine of its own, for each connection that has not shown at once whose it is, and for each
// that is somebody else's: once, and known ends when it is known. Set before the first read.
func (l *Listener) OnDoubt(f func(known context.Context, from netip.AddrPort, give Give)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.doubt = f
	l.old.In(doubtAfter, l.sweep) // for those who are there already
}

// tell says that a connection is in doubt (l.mu, p.mu).
func (l *Listener) tell(p *peer) {
	var known context.Context
	known, p.know = context.WithCancel(context.Background())
	go l.doubt(known, p.from, func() (*net.TCPConn, func(), bool) { return l.give(p) })
}

// known ends the doubt of it (p.mu).
func (p *peer) known() {
	if p.know != nil {
		p.know()
	}
}

func (p *peer) answered() bool { return p.said > 0 || len(p.waits) > 0 }

// anybodys says whether nothing has been said by it, and nothing has come by it that only a client can have sent (p.mu).
func (p *peer) anybodys() bool { return p.state.Load() == theSystems && !p.answered() }

func (l *Listener) ReadFrom(b []byte) (int, netip.AddrPort, error) {
	for len(l.more) == 0 {
		seg, _, err := l.s.next()
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		l.more = l.onPacket(seg)
	}
	d, more := cut(l.more)
	l.more = more
	return copy(b, d), l.from, nil
}

// onPacket takes a packet, and is what a client of ours may have sent in it.
func (l *Listener) onPacket(seg segment) []byte {
	from, p := netip.AddrPortFrom(seg.srcIP, seg.srcPort), l.last
	if p == nil || from != l.from || p.at.Port() != seg.dstPort || p.state.Load() == gone {
		if p = l.whose(from, seg); p == nil {
			return nil
		}
		l.last, l.from = p, from
	}
	l.at = -1
	switch p.state.Load() {
	case theSystems:
		return l.beside(p, seg)
	case aStrangers, gone:
		return nil
	default:
		p.heard.Store(time.Now().UnixNano())
		reply, data := p.ep.take(seg)
		if reply != nil {
			_ = l.s.send(seg.srcIP, reply)
		}
		if seg.flags&flagRST != 0 && p.ep.over() {
			l.mu.Lock()
			l.drop(p)
			l.mu.Unlock()
		}
		return data
	}
}

// beside is onPacket of a connection that the system has: it takes the packet too, or not.
func (l *Listener) beside(p *peer, seg segment) []byte {
	if !seg.sound() {
		return nil
	}
	if p.hasNone() { // the system may have made it since
		l.mu.Lock()
		l.hear(seg.dstPort)
		l.mu.Unlock()
	}
	ends := false
	defer func() {
		if ends {
			l.Strange(p.from)
		}
	}()
	p.mu.Lock()
	defer p.mu.Unlock()
	if ahead := seg.seq - p.first; p.begun && ahead > maxAhead {
		return nil
	}
	ends = seg.flags&flagFIN != 0 // a client's ends with a reset
	if len(seg.payload) == 0 {
		return nil
	}
	p.heard.Store(time.Now().UnixNano())
	if p.begun {
		l.at = int(seg.seq - p.first)
	}
	if end := seg.seq + uint32(len(seg.payload)); !p.came || int32(end-p.top) > 0 {
		p.top = end
	}
	if !p.came {
		p.came, p.base = true, seg.ack
	}
	return seg.payload
}

// whose is the connection that a packet with something in it is of. The system has made it before that came, but where the
// word that made it was lost and this packet is itself that word: then it is about to.
func (l *Listener) whose(from netip.AddrPort, seg segment) *peer {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.peers[from]
	if p != nil && p.at.Port() == seg.dstPort || len(seg.payload) == 0 && seg.flags&flagFIN == 0 {
		return p
	}
	l.hear(seg.dstPort)
	if p = l.peers[from]; p != nil && p.at.Port() == seg.dstPort {
		return p
	}
	if len(seg.payload) == 0 {
		return nil
	}
	l.early = &peer{from: from, at: netip.AddrPortFrom(seg.dstIP, seg.dstPort), fd: -1}
	return l.early
}

// hear takes the connections that wait at a port (l.mu).
func (l *Listener) hear(port uint16) {
	if rc, err := l.ears[port-l.s.ports.first].SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { l.accept(int(fd)) })
	}
}

// At is how much the connection had brought ahead of what was read last, -1 where that is not known and once it is taken over.
func (l *Listener) At() int { return l.at }

// Segment is as much as the system puts in a segment to who is at to, 0 where that is not known.
func (l *Listener) Segment(to netip.AddrPort) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if p := l.peers[to]; p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		if n, err := unix.GetsockoptInt(p.fd, unix.IPPROTO_TCP, unix.TCP_MAXSEG); err == nil {
			return n
		}
	}
	return 0
}

// Strange says that what was read last, which came from from, can have been sent by no client. It is nothing to a connection
// that is a client's.
func (l *Listener) Strange(from netip.AddrPort) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.last
	if p == nil || from != l.from || l.doubt == nil {
		return
	}
	if p == l.early {
		l.early = nil
		l.keep(p)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.anybodys() {
		if p.know == nil {
			l.tell(p)
		}
		p.know()
	}
}

// Mine says that what was read last, which came from from, can only have been sent by a client.
func (l *Listener) Mine(from netip.AddrPort) {
	if p := l.last; p != nil && from == l.from && p.state.Load() != ours {
		p.mu.Lock()
		defer p.mu.Unlock()
		l.takeOver(p)
	}
}

// takeOver has this end go on with a connection that the system has had so far (p.mu).
func (l *Listener) takeOver(p *peer) {
	if p.fd < 0 {
		return // the next that comes says so again
	}
	switch p.state.Load() {
	case theSystems:
		p.known()
		w, ok := p.quiet()
		if !ok { // the other end has reset it
			p.state.Store(gone)
			go func() {
				l.mu.Lock()
				defer l.mu.Unlock()
				if l.peers[p.from] == p {
					l.drop(p)
				}
			}()
			return
		}
		p.ep = p.goesOn(w)
		go loosen(p.ep) // beside the reading: the system may have a module to load for it
		p.state.Store(owing)
		fallthrough
	case owing:
		if l.settle(p) {
			p.show(unix.SockFilter{Code: 0x06}) // nothing at all
			p.state.Store(ours)
		}
	}
}

// show has a filter say what the system's socket is shown.
func (p *peer) show(f ...unix.SockFilter) {
	_ = unix.SetsockoptSockFprog(p.fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]})
}

// theWord is the window that a packet has which the system is still shown (quiet, settle).
const theWord = 0x5a5a

// where is how far a connection has come: the numbers of the next byte that is to go and of the next that is to come, and
// what the last packet had for its identification, or for its label over IPv6, if that is known.
type where struct {
	snd, rcv, label uint32
	id              uint16
	known           bool
}

// quiet has the system's socket be shown nothing any more but one word (settle), and say nothing. It is not ok where the
// connection is over already.
func (p *peer) quiet() (w where, ok bool) {
	p.show( // over the segment
		unix.SockFilter{Code: 0x28, K: 14},             // A = its window
		unix.SockFilter{Code: 0x15, Jf: 1, K: theWord}, // is it that
		unix.SockFilter{Code: 0x06, K: 0xFFFFFFFF},     // all of it
		unix.SockFilter{Code: 0x06},                    // nothing
	)
	if b, err := getsockopt(p.fd, unix.TCP_INFO, 1); err == nil && b[0] == tcpClose {
		return w, false
	}
	// What it has yet to acknowledge it does now, ahead of what goes from here: it does with nothing left to be read of it.
	p.unread()
	w.id, w.label, w.known = p.shown()
	_ = unix.SetsockoptInt(p.fd, unix.IPPROTO_TCP, unix.TCP_QUICKACK, 1)
	w.snd, w.rcv = p.base+p.said, p.top
	if p.mute = unix.SetsockoptInt(p.fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, 1) == nil; !p.mute {
		return w, true // it takes CAP_NET_ADMIN
	}
	const recvQueue, sendQueue = 1, 2
	for queue, n := range map[int]*uint32{sendQueue: &w.snd, recvQueue: &w.rcv} {
		if unix.SetsockoptInt(p.fd, unix.IPPROTO_TCP, unix.TCP_REPAIR_QUEUE, queue) == nil {
			if v, err := unix.GetsockoptInt(p.fd, unix.IPPROTO_TCP, unix.TCP_QUEUE_SEQ); err == nil {
				*n = uint32(v)
			}
		}
	}
	if int32(p.top-w.rcv) > 0 {
		w.rcv = p.top // what is acknowledged is the highest byte seen (Endpoint.take)
	}
	return w, true
}

// settle tells the system that all it sent has come: the client could not have spoken as it did without what it needs of
// that, and the system would send the rest again and again, and give the connection up in the end. It says whether that is
// done with.
func (l *Listener) settle(p *peer) bool {
	for range 8 {
		left, err := unix.IoctlGetInt(p.fd, unix.SIOCOUTQ)
		if err != nil || left == 0 {
			return true
		}
		unsent, _ := unix.IoctlGetInt(p.fd, siocOutqNSD)
		_ = l.s.send(p.at.Addr(), buildPacket(segment{srcIP: p.from.Addr(), dstIP: p.at.Addr(), srcPort: p.from.Port(), dstPort: p.at.Port(),
			seq: p.top, ack: p.base + p.said - uint32(unsent), flags: flagACK, window: theWord, ttl: listenerTTL}))
	}
	return false
}

var errNoPeer = errors.New("faketcp: no such peer")

const siocOutqNSD = 0x894B // what of that has not gone yet (linux/sockios.h)

// goesOn is the connection for this end, from where the system leaves it.
func (p *peer) goesOn(w where) *Endpoint {
	e := NewEndpoint(p.at.Addr(), p.at.Port(), p.from.Addr(), p.from.Port(), w.snd)
	e.isServer, e.st, e.rcvSeq, e.hops, e.mss = true, stateEstab, w.rcv, listenerTTL, serverMSS(p.from.Addr())
	if b, err := getsockopt(p.fd, unix.TCP_INFO, 8); err == nil && len(b) == 8 && b[5]&tcpiOptWscale != 0 {
		theirs, own := b[6]&15, b[6]>>4 // as the compiler lays bits out
		if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
			theirs, own = own, theirs
		}
		e.theirs, e.own = int8(theirs), own
	}
	if n, err := unix.GetsockoptInt(p.fd, unix.IPPROTO_TCP, unix.TCP_MAXSEG); err == nil && n > 0 {
		e.most = uint32(n)
	}
	e.win = whole(e.synWindow(), 1<<e.scale())
	if b, err := getsockopt(p.fd, unix.TCP_REPAIR_WINDOW, 20); err == nil && len(b) == 20 { // struct tcp_repair_window
		if w := binary.NativeEndian.Uint32(b[12:]); w > 0 {
			e.win = whole(w, 1<<e.scale())
		}
	}
	level, hops := unix.IPPROTO_IP, unix.IP_TTL
	if e.localIP.Is6() {
		level, hops = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	if v, err := unix.GetsockoptInt(p.fd, level, hops); err == nil && v > 0 && v < 256 {
		e.hops = uint8(v)
	}
	if w.known {
		e.ipID, e.label = w.id+2, w.label // since then it has acknowledged something, once or twice
	}
	return e
}

const (
	tcpClose      = 7 // the state of a connection that is over (linux/tcp_states.h)
	tcpiOptWscale = 4 // both ends scale their windows (linux/tcp.h)
)

// shown is the identification, or over IPv6 the label, of the last packet with something in it that the system has sent on
// a connection. It shows them to who asks when they went.
func (p *peer) shown() (id uint16, label uint32, ok bool) {
	var b [2048]byte
	var about [256]byte
	hdr := ipv4HdrLen
	if p.from.Addr().Is6() {
		hdr = ipv6HdrLen
	}
	for {
		n, _, _, _, err := unix.Recvmsg(p.fd, b[:], about[:], unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
		if err != nil {
			return id, label, ok
		}
		// What is ahead of the IP header is the interface's affair: it is found by the ports behind it.
		ports := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, p.at.Port()), p.from.Port())
		for at := 0; at+hdr+4 <= n && at <= 32; at++ {
			if s := b[at:]; bytes.Equal(s[hdr:hdr+4], ports) && s[0]>>4 == byte(4+hdr/ipv6HdrLen*2) {
				id, label, ok = binary.BigEndian.Uint16(s[4:]), binary.BigEndian.Uint32(s)&0xFFFFF, true
				break
			}
		}
	}
}

// say sends datagrams by the system's socket (p.mu).
func (p *peer) say(data [][]byte) error {
	if len(data) > 0 && p.said == 0 {
		p.known()
		_ = unix.SetsockoptInt(p.fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPING, unix.SOF_TIMESTAMPING_TX_SCHED|unix.SOF_TIMESTAMPING_SOFTWARE) // shown
	}
	for _, d := range data {
		n, err := unix.SendmsgN(p.fd, d, nil, nil, unix.MSG_EOR|unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL) // the next begins a segment
		p.said += uint32(max(n, 0))
		if err != nil && err != unix.EAGAIN {
			return fmt.Errorf("faketcp: %w", err)
		}
	}
	return nil
}

func (l *Listener) WriteTo(b []byte, to netip.AddrPort) (int, error) {
	one := [1][]byte{b}
	if err := l.WriteRun(one[:], to, false); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (l *Listener) WriteRun(data [][]byte, to netip.AddrPort, joined bool) error {
	for _, d := range data {
		if len(d) > MaxPayload {
			return fmt.Errorf("faketcp: datagram %d exceeds max payload %d", len(d), MaxPayload)
		}
	}
	p := l.who(to)
	if p == nil {
		return errNoPeer
	}
	if p.state.Load() < owing {
		if done, err := l.write(p, data); done {
			return err
		}
	}
	return l.s.sendRun(p.ep, data, joined)
}

// who is the peer at to, nil if there is none.
func (l *Listener) who(to netip.AddrPort) *peer {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.peers[to]
	if p == nil && l.early != nil && l.early.from == to {
		p, l.early = l.early, nil
		l.keep(p)
	}
	return p
}

// Say sends the answer to a hello: each of data is bytes of a stream, that go in as many segments as they take, and begins a
// segment.
func (l *Listener) Say(data [][]byte, to netip.AddrPort) error {
	p := l.who(to)
	if p == nil {
		return errNoPeer
	}
	if p.state.Load() < owing {
		if done, err := l.write(p, data); done {
			return err
		}
	}
	for _, d := range data {
		if err := l.s.sendAll(to.Addr(), p.ep.say(d)); err != nil {
			return err
		}
	}
	return nil
}

// write is WriteRun, or Say, to a connection that is not taken over. It is done unless that has happened. The first that goes to
// one goes by the system's socket. Who is told something else has not had that, as a rule, and the system would hold it back
// behind what it sends again, at times of its own: so then this end goes on.
func (l *Listener) write(p *peer, data [][]byte) (done bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.said > 0 {
		l.takeOver(p)
	}
	switch {
	case p.state.Load() >= owing:
		return false, nil
	case p.state.Load() != theSystems:
		return true, net.ErrClosed
	case p.fd < 0:
		for _, d := range data {
			if len(p.waits) < mostWait {
				p.waits = append(p.waits, bytes.Clone(d))
			}
		}
		return true, nil
	}
	return true, p.say(data)
}

// Again sends what went to a connection first once more, with the numbers that it had, as a stack sends what is lost.
func (l *Listener) Again(data [][]byte, to netip.AddrPort) error {
	p := l.who(to)
	if p == nil {
		return errNoPeer
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.said > 0 {
		l.takeOver(p)
	}
	if p.state.Load() < owing {
		return net.ErrClosed
	}
	return l.s.sendAgain(p.ep, p.base, data, againMost)
}

// End ends a connection that goes on as no client's does, with a last word. It is nothing to one that is a client's.
func (l *Listener) End(from netip.AddrPort, last []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if p := l.peers[from]; p != nil && p.state.Load() == theSystems && !p.hasNone() {
		p.mu.Lock()
		_ = p.say([][]byte{last})
		p.mu.Unlock()
		l.drop(p)
	}
}

func (l *Listener) give(p *peer) (c *net.TCPConn, done func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if p.hasNone() {
		l.hear(p.at.Port())
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fd < 0 || !p.anybodys() || !p.state.CompareAndSwap(theSystems, aStrangers) {
		return nil, nil, false
	}
	p.known()
	f := os.NewFile(uintptr(p.fd), "")
	defer f.Close()
	p.fd = -1
	any, err := net.FileConn(f)
	if err != nil {
		p.state.Store(gone)
		delete(l.peers, p.from)
		return nil, nil, false
	}
	return any.(*net.TCPConn), func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.peers[p.from] == p {
			delete(l.peers, p.from)
		}
	}, true
}

func (l *Listener) SetReadDeadline(t time.Time) error { return l.s.setReadDeadline(t) }

func (l *Listener) Close() error {
	l.deafen()
	l.old.Stop()
	if l.s != nil {
		l.s.close()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, p := range l.peers {
		l.drop(p)
	}
	return nil
}

func (l *Listener) deafen() {
	for _, ear := range l.ears {
		_ = ear.Close()
	}
}

func sockaddr(a netip.AddrPort) unix.Sockaddr {
	if a.Addr().Is4() {
		return &unix.SockaddrInet4{Port: int(a.Port()), Addr: a.Addr().As4()}
	}
	at := &unix.SockaddrInet6{Port: int(a.Port()), Addr: a.Addr().As16()}
	if zone, err := net.InterfaceByName(a.Addr().Zone()); err == nil {
		at.ZoneId = uint32(zone.Index)
	} else if n, err := strconv.Atoi(a.Addr().Zone()); err == nil {
		at.ZoneId = uint32(n)
	}
	return at
}

func addrPort(sa unix.Sockaddr) netip.AddrPort {
	switch a := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(a.Addr), uint16(a.Port)) // without its zone, as the raw socket says it
	}
	return netip.AddrPort{}
}

// getsockopt is an option of a TCP socket that is so many bytes at most.
func getsockopt(fd, opt, most int) ([]byte, error) {
	b, n := make([]byte, most), uint32(most)
	if _, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.IPPROTO_TCP, uintptr(opt), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0); e != 0 {
		return nil, syscall.Errno(e)
	}
	if n == 0 {
		return nil, syscall.ENOENT
	}
	return b[:min(int(n), most)], nil
}
