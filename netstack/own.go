// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/ferry"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/waiter"
)

// Connections to this machine's programs that outlive this one.
//
// Of a connection that DialFrom opened one end is a program's, in the system, and the
// other in this stack, which ends with this program. When another goes on in its place the
// system's end has noticed nothing: it has acknowledged so many bytes and sent so many, and
// waits for the next. Between a program and a stack on one machine nothing is on its way,
// so that is all there is to keep (Kept), with the bytes that it has not acknowledged.
//
// A new connection of the next stack takes up the other end (GoOn). Its opening goes
// nowhere: it is answered here as the system's end would, which goes on at its next number
// and with the windows it has. Its own numbers the stack draws, and they are others than
// that end has seen: what goes out has the difference added, and what comes in has it taken
// from what is acknowledged. A program that has said all it had to is had say that again.
// That this end has, the stack says again by itself, for whoever uses it finds the end of
// what is to be sent once more.

// Own is the stack's end of a connection to a program of this machine's.
type Own struct {
	net.Conn
	wq    *waiter.Queue
	ep    tcpip.Endpoint
	e     *Engine
	f     *own
	still chan struct{} // closed once nobody is to wait on it any more
	once  sync.Once
}

// own is such a connection as its packets have it, and the numbers in them the program's
// system.
type own struct {
	network  string
	from, to netip.AddrPort // the stack's end, and the program's

	mu        sync.Mutex
	acked     uint32   // up to where the program has acknowledged, which may be further than
	wrote     uint32   // up to where was written here: in one that goes on it had heard more than was known
	sent      uint32   // the lesser of the two, and
	out       [][]byte // what goes from there on
	next      uint32   // the first number of the program's that has not been read, and
	told      uint32   // the first that the stack has not acknowledged
	mss       uint16
	window    uint16 // the program's, as it last said it
	scale     int    // of its windows, and of the stack's; -1: they have none
	ownScale  int
	edge      uint32 // up to where the program may send, for all that the stack has said
	sack      bool   // both say what came beyond a gap
	shift     uint32 // what the numbers of one that goes on are more by than the stack's,
	went      uint32 // and up to where it has sent
	goesOn    bool
	over, set bool // either has broken it off; another program has it
}

type ownKey struct{ from, to netip.AddrPort }

// Kept is what the next program goes on with.
type Kept struct {
	Network    string
	From, To   netip.AddrPort
	Sent, Next uint32
	Out        []byte
	MSS, Win   uint16
	Scale, Own int
	Edge       uint32
	SACK       bool
	Ended      bool // the program has said all it had to
}

// Read, Write and SetDeadline are the connection's; a wait that the deadline ends says so as
// the system's do.
func (c *Own) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.f.mu.Lock()
	c.f.next += uint32(n)
	c.f.mu.Unlock()
	return n, late(err)
}

func (c *Own) Write(p []byte) (int, error) {
	if c.f.network == "udp" {
		n, err := c.Conn.Write(p)
		return n, late(err)
	}
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.f.mu.Lock()
		c.f.out = append(c.f.out, slices.Clone(p[:n]))
		c.f.wrote += uint32(n)
		c.f.trim()
		c.f.mu.Unlock()
	}
	return n, late(err)
}

func late(err error) error {
	var t net.Error
	if errors.As(err, &t) && t.Timeout() {
		return os.ErrDeadlineExceeded
	}
	return err
}

func (c *Own) SetDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		c.once.Do(func() { close(c.still) })
	}
	return c.Conn.SetDeadline(t)
}

func (c *Own) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

func (c *Own) Close() error {
	if !c.f.goesOn {
		c.e.forget(c.f)
		return c.Conn.Close()
	}
	// What the stack still has to say, that it is over for one, it says in its own numbers.
	defer time.AfterFunc(tcp.DefaultTCPTimeWaitTimeout, func() { c.e.forget(c.f) }) // it has let go of it itself by then
	return c.Conn.Close()
}

// Cut is ferry.Cut's.
func (c *Own) Cut() { ferry.Cut(c.Conn) }

// WaitRead is ferry.Waiter's.
func (c *Own) WaitRead() bool {
	const news = waiter.ReadableEvents | waiter.EventHUp | waiter.EventErr
	entry, told := waiter.NewChannelEntry(news)
	c.wq.EventRegister(&entry)
	defer c.wq.EventUnregister(&entry)
	if c.ep.Readiness(news) == 0 {
		select {
		case <-told:
		case <-c.still:
		}
	}
	return true
}

// Keep is what the next program goes on with, and what has come that nobody has read: all
// that the stack has acknowledged, for the program has forgotten that, and what else is
// there, or the program would send it again only after a wait. Nobody else reads or writes
// by then. ok is false of a connection that is broken off.
func (c *Own) Keep() (k Kept, unread []byte, ok bool) {
	f := c.f
	f.mu.Lock()
	f.set = true // the stack says nothing more of it, and not that it is over
	f.mu.Unlock()
	began, b := time.Now(), make([]byte, 64<<10)
	for f.network == "tcp" && !ok {
		_ = c.Conn.SetReadDeadline(time.Now().Add(2 * time.Millisecond)) // it is through the stack by then
		n, err := c.Read(b)
		unread = append(unread, b[:n]...)
		switch {
		case err == io.EOF:
			k.Ended, ok = true, true
		case errors.Is(err, os.ErrDeadlineExceeded):
			f.mu.Lock()
			ok = int32(f.told-f.next) <= 0
			f.mu.Unlock()
			if !ok && time.Since(began) < time.Second {
				continue
			}
		}
		if err != nil {
			break
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.set = f.network == "udp" || ok && !f.over // else the program is to hear that it is over
	return Kept{f.network, f.from, f.to, f.sent, f.next, slices.Concat(f.out...), f.mss, f.window, f.scale, f.ownScale, f.edge, f.sack, k.Ended}, unread, f.set
}

// GoOn takes up a connection that another program had. It is before any packet of the
// system's comes to the stack; and the first to be written to it then is k.Out.
func (e *Engine) GoOn(ctx context.Context, k Kept) (net.Conn, error) {
	f := &own{network: k.Network, from: k.From, to: k.To, sent: k.Sent, acked: k.Sent, wrote: k.Sent, went: k.Sent, next: k.Next, told: k.Next, mss: k.MSS, window: k.Win, scale: k.Scale, ownScale: k.Own, edge: k.Edge, sack: k.SACK, goesOn: k.Network == "tcp"}
	c, err := e.dialFrom(ctx, f)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	bad := f.over
	f.mu.Unlock()
	if bad {
		_ = c.Close()
		return nil, fmt.Errorf("netstack: the windows of %v are of another scale", k.To)
	}
	if k.Network == "tcp" {
		c.(*Own).ep.SocketOptions().SetReceiveBufferSize(tcp.MaxBufferSize, true) // which has room for all that the program may send
	}
	if k.Ended {
		e.inject(f.says(header.TCPFlagFin|header.TCPFlagAck, f.next, f.sent-f.shift, f.window, nil))
	}
	return c, nil
}

func (e *Engine) remember(f *own) {
	e.ownMu.Lock()
	defer e.ownMu.Unlock()
	if e.owns == nil {
		e.owns = map[ownKey]*own{}
	}
	e.owns[ownKey{f.from, f.to}] = f
	e.anyOwn.Store(true)
}

func (e *Engine) forget(f *own) {
	e.ownMu.Lock()
	defer e.ownMu.Unlock()
	if k := (ownKey{f.from, f.to}); e.owns[k] == f {
		delete(e.owns, k)
	}
	e.anyOwn.Store(len(e.owns) > 0)
}

// ownOf is the connection that a packet is of, if it is one to a program of this machine's,
// and its segment. They are over IPv4, as the addresses inside are.
func (e *Engine) ownOf(pkt []byte, goes bool) (*own, header.TCP) {
	if !e.anyOwn.Load() || len(pkt) < header.IPv4MinimumSize || pkt[0]>>4 != 4 {
		return nil, nil
	}
	ip := header.IPv4(pkt)
	n := int(ip.HeaderLength())
	if ip.Protocol() != uint8(header.TCPProtocolNumber) || ip.FragmentOffset() != 0 || len(pkt) < n+header.TCPMinimumSize {
		return nil, nil
	}
	t := header.TCP(pkt[n:])
	src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(pkt[12:16])), t.SourcePort())
	dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(pkt[16:20])), t.DestinationPort())
	k := ownKey{from: dst, to: src}
	if goes {
		k = ownKey{from: src, to: dst}
	}
	e.ownMu.RLock()
	defer e.ownMu.RUnlock()
	return e.owns[k], t
}

// comes looks at a packet of the system's before the stack has it.
func (e *Engine) comes(pkt []byte) {
	f, t := e.ownOf(pkt, false)
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch flags := t.Flags(); {
	case flags&header.TCPFlagRst != 0:
		f.over = true
	case flags&header.TCPFlagSyn != 0:
		o := header.ParseSynOptions(t.Options(), true)
		f.sent, f.next, f.mss, f.scale, f.sack = t.AckNumber(), t.SequenceNumber()+1, o.MSS, o.WS, o.SACKPermitted
		f.acked, f.wrote, f.told, f.edge = f.sent, f.sent, f.next, f.next
		return
	}
	f.window = t.WindowSize()
	if a := t.AckNumber(); int32(a-f.acked) > 0 {
		f.acked = a
		f.trim()
	}
	if f.goesOn {
		a := t.AckNumber()
		if int32(a-f.went) > 0 {
			a = f.went // the program had heard more than was known here, and the stack knows nothing of that: it is to go on to there
		}
		put32(t, header.TCPAckNumOffset, a-f.shift)
		eachSACK(t, func(at int, v uint32) { put32(t, at, v-f.shift) })
	}
}

// eachSACK calls f with each number in what a segment says of what came beyond a gap, and
// with where in the segment it is.
func eachSACK(t header.TCP, f func(at int, v uint32)) {
	for at, end := header.TCPMinimumSize, int(t.DataOffset()); at+1 < end; {
		switch n := int(t[at+1]); {
		case t[at] == header.TCPOptionEOL:
			return
		case t[at] == header.TCPOptionNOP:
			at++
		case n < 2 || at+n > end:
			return
		default:
			if t[at] == header.TCPOptionSACK {
				for b := at + 2; b+4 <= at+n; b += 4 {
					f(b, binary.BigEndian.Uint32(t[b:]))
				}
			}
			at += n
		}
	}
}

// trim lets go of what the program has acknowledged. That may be before Write has noted that
// it was written.
func (f *own) trim() {
	to := f.acked
	if int32(to-f.wrote) > 0 {
		to = f.wrote
	}
	n := int(int32(to - f.sent))
	for f.sent = to; n > 0; {
		if n < len(f.out[0]) {
			f.out[0] = f.out[0][n:]
			return
		}
		n -= len(f.out[0])
		f.out[0] = nil
		f.out = f.out[1:]
	}
}

// goes looks at a packet of the stack's before the system has it, and says whether it is to.
func (e *Engine) goes(pkt []byte) bool {
	f, t := e.ownOf(pkt, true)
	if f == nil {
		return true
	}
	f.mu.Lock()
	if f.set {
		f.mu.Unlock()
		return false
	}
	var answer []byte
	if a := t.AckNumber(); t.Flags()&header.TCPFlagAck != 0 && int32(a-f.told) > 0 {
		f.told = a
	}
	switch flags := t.Flags(); {
	case flags&header.TCPFlagRst != 0:
		f.over = true
	case flags&header.TCPFlagAck != 0:
		// What the program may send it may send: a window is not taken back, and a new stack
		// begins with less than the one before had come to.
		s := max(f.ownScale, 0)
		if edge := t.AckNumber() + uint32(t.WindowSize())<<s; int32(edge-f.edge) >= 0 {
			f.edge = edge
		} else if f.goesOn {
			put16(t, header.TCPWinSizeOffset, uint16(min((f.edge-t.AckNumber()+1<<s-1)>>s, 0xffff)))
		}
	case flags&header.TCPFlagSyn != 0:
		scale := header.ParseSynOptions(t.Options(), false).WS
		if !f.goesOn {
			f.ownScale = scale
			break
		}
		if f.shift = f.sent - (t.SequenceNumber() + 1); f.scale >= 0 && scale != f.ownScale {
			f.over = true
		}
		o := make([]byte, 12)
		n := header.EncodeMSSOption(uint32(f.mss), o)
		if f.scale >= 0 {
			n += header.EncodeNOP(o[n:])
			n += header.EncodeWSOption(f.scale, o[n:])
		}
		if f.sack {
			n += header.EncodeNOP(o[n:])
			n += header.EncodeNOP(o[n:])
			n += header.EncodeSACKPermittedOption(o[n:])
		}
		// The window it has, or as much of it as an opening can say: what is sent beyond it has
		// the program take nothing of what is acknowledged with that, and both would wait for ever.
		window := uint16(min(int(f.window)<<max(f.scale, 0), 0xffff))
		answer = f.says(header.TCPFlagSyn|header.TCPFlagAck, f.next-1, t.SequenceNumber()+1, window, o[:n])
	}
	if f.goesOn {
		number := t.SequenceNumber() + f.shift
		put32(t, header.TCPSeqNumOffset, number)
		end := number + uint32(len(t.Payload()))
		if t.Flags()&header.TCPFlagFin != 0 {
			end++
		}
		if int32(end-f.went) > 0 {
			f.went = end
		}
	}
	f.mu.Unlock()
	if answer != nil {
		e.inject(answer)
	}
	return answer == nil
}

// says is a segment of nothing but its head, as the program's system would make it: its
// number, and what it acknowledges in the stack's.
func (f *own) says(flags header.TCPFlags, number, acknowledges uint32, window uint16, options []byte) []byte {
	size := header.TCPMinimumSize + len(options)
	p := make([]byte, header.IPv4MinimumSize+size)
	src, dst := tcpip.AddrFromSlice(f.to.Addr().AsSlice()), tcpip.AddrFromSlice(f.from.Addr().AsSlice())
	ip := header.IPv4(p)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(p)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber), SrcAddr: src, DstAddr: dst})
	ip.SetChecksum(^ip.CalculateChecksum())
	t := header.TCP(p[header.IPv4MinimumSize:])
	t.Encode(&header.TCPFields{SrcPort: f.to.Port(), DstPort: f.from.Port(), SeqNum: number, AckNum: acknowledges,
		DataOffset: uint8(size), Flags: flags, WindowSize: window})
	copy(t[header.TCPMinimumSize:], options)
	t.SetChecksum(^t.CalculateChecksum(header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(size))))
	return p
}

// put32 and put16 set a number in a segment, and the checksum with it (RFC 1624). An option
// may lie at an odd byte, and then so do the halves of the sum.
func put32(t header.TCP, at int, v uint32) {
	put16(t, at, uint16(v>>16))
	put16(t, at+2, uint16(v))
}

func put16(t header.TCP, at int, v uint16) {
	was := binary.BigEndian.Uint16(t[at:])
	binary.BigEndian.PutUint16(t[at:], v)
	if at%2 == 1 {
		was, v = was<<8|was>>8, v<<8|v>>8
	}
	sum := uint32(^t.Checksum()) + uint32(^was) + uint32(v)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	t.SetChecksum(^uint16(sum))
}
