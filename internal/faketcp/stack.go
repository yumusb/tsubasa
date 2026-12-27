// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import "net/netip"

// What a segment says of the stack that sent it, beyond its ports and numbers.
//
// A segment with no options on its SYN, a window that never moves and an IP
// identification of zero comes from no system there is: every stack says with
// its SYN how large a segment it takes, whether it takes selective
// acknowledgements and by how much its window is scaled, and its window and
// its identification move with what it sends and receives. A flow that
// carries a hundred megabits a second over a long path inside a window of
// 64 kB, with no scale agreed, is one no TCP could carry.
//
// The dialer says what a desktop running Windows says, which is where the
// ClientHello it opens with was taken from. The listener goes on from what its
// system has said (Listener). Only the SYNs have options: Windows offers no
// timestamps, so a data segment's header is the twenty bytes it was. What is
// not copied is what the layer does not do: nothing is sent again, and what is
// acknowledged is the highest byte seen, holes or not.
const (
	dialerTTL    = 128
	dialerScale  = 8
	dialerWindow = 256 << 10  // what Windows offers once the handshake is over, up to whole segments
	dialerMost   = 65535 << 8 // and the most its window grows to

	listenerTTL  = 64
	listenerMost = 3 << 20 // half of Linux's largest receive buffer

	sixTTL = 64 // of both over IPv6: Linux's own, and Windows' where the router says so, as most do
)

// mssTo is how much a segment to ip carries on an Ethernet path.
func mssTo(ip netip.Addr) uint32 { return mssIn(1500, ip) }

// mssIn is how much it carries where a packet is of so many bytes at the most.
func mssIn(mtu int, ip netip.Addr) uint32 {
	if ip.Is4() {
		return uint32(mtu - ipv4HdrLen - tcpHdrLen)
	}
	return uint32(mtu - ipv6HdrLen - tcpHdrLen)
}

// serverMSS is what a server's system takes in a segment, and puts in one: as much as the longest datagram of a session is
// (1452 bytes over UDP, and 20 less over IPv6), so that a transfer goes in whole segments, as any does.
func serverMSS(ip netip.Addr) uint32 { return mssTo(ip) - 20 }

// againMost is the most in a segment of what is sent again where a longer one may be what does not pass.
const againMost = 1400

// whole is n down to a multiple of unit.
func whole(n, unit uint32) uint32 { return n / unit * unit }

// synWindow is the window on a SYN: whole segments under 64 KB.
func (e *Endpoint) synWindow() uint32 { return whole(65535, e.mss) }

// firstWindow is what the dialer offers once the handshake is over.
func (e *Endpoint) firstWindow() uint32 {
	return whole(whole(dialerWindow+e.mss-1, e.mss), 1<<dialerScale)
}

// offered is what a SYN's options say of who sent it: how much he takes in a segment, and the scale of his window, -1 for
// none.
func offered(opts []byte) (mss uint32, scale int8) {
	mss, scale = 536, -1
	for i := 0; i < len(opts) && opts[i] != 0; {
		if opts[i] == 1 {
			i++
			continue
		}
		if i+1 >= len(opts) || opts[i+1] < 2 || i+int(opts[i+1]) > len(opts) {
			break
		}
		switch {
		case opts[i] == 2 && opts[i+1] == 4:
			mss = max(uint32(opts[i+2])<<8|uint32(opts[i+3]), 1)
		case opts[i] == 3 && opts[i+1] == 3:
			scale = int8(min(opts[i+2], 14))
		}
		i += int(opts[i+1])
	}
	return mss, scale
}

// synOptions is the options of the dialer's SYN, as Windows orders them.
func (e *Endpoint) synOptions() []byte {
	return []byte{2, 4, byte(e.mss >> 8), byte(e.mss), 1, 3, 3, dialerScale, 1, 1, 4, 2}
}

// scale is how far this end's window is shifted in the field: by its own
// scale once both ends have offered one, not at all otherwise.
func (e *Endpoint) scale() uint8 {
	if e.theirs < 0 {
		return 0
	}
	return e.own
}

// windowField is the window a segment offers. It is what the receive buffer
// has free: the buffer, less what has arrived since this end last sent
// anything, which an application has not read yet; and the buffer grows, as
// a stack tunes it, each time half of it has arrived.
func (e *Endpoint) windowField(flags uint8) uint16 {
	if flags&flagSYN != 0 {
		return uint16(e.synWindow())
	}
	if e.win == 0 {
		e.win = e.firstWindow()
	}
	free := e.win - min(e.unread, e.win/4)
	e.unread = 0
	if s := e.scale(); s > 0 {
		return uint16(free >> s)
	}
	return uint16(min(free, 0xFFFF))
}

// arrived counts n bytes of the peer's into the window's account.
func (e *Endpoint) arrived(n uint32) {
	if e.win == 0 {
		e.windowField(0)
	}
	e.unread += n
	if e.tuned += n; e.tuned >= e.win/2 {
		most := uint32(dialerMost)
		if e.isServer {
			most = listenerMost
		}
		if e.scale() == 0 {
			most = 0xFFFF
		}
		e.win, e.tuned = min(2*e.win, most), 0
	}
}

// ident is the IP identification of this end's next packet: a count from a
// start of its own, as both systems keep one for a connection's packets.
func (e *Endpoint) ident() uint16 {
	e.ipID++
	return e.ipID
}
