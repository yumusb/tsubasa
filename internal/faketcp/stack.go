// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"crypto/rand"
	"hash/maphash"
	"net/netip"
	"sync"
	"time"
)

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
// ClientHello it opens with was taken from; the listener what a Linux server
// says to such a client. Only the SYNs have options: neither offers
// timestamps (Windows does not), so a data segment's header is the twenty
// bytes it was. What is not copied is what the layer does not do: nothing is
// sent again, and what is acknowledged is the highest byte seen, holes or
// not.
const (
	dialerTTL    = 128
	dialerScale  = 8
	dialerWindow = 256 << 10  // what Windows offers once the handshake is over, up to whole segments
	dialerMost   = 65535 << 8 // and the most its window grows to

	listenerTTL   = 64
	listenerScale = 7
	listenerMost  = 3 << 20 // half of Linux's largest receive buffer

	sixTTL = 64 // of both over IPv6: Linux's own, and Windows' where the router says so, as most do
)

// mssTo is how much a segment to ip carries on an Ethernet path.
func mssTo(ip netip.Addr) uint32 {
	if ip.Is4() {
		return 1500 - ipv4HdrLen - tcpHdrLen
	}
	return 1500 - ipv6HdrLen - tcpHdrLen
}

// whole is n down to a multiple of unit.
func whole(n, unit uint32) uint32 { return n / unit * unit }

// synWindow is the window on a SYN and a SYN-ACK alike: whole segments under 64 KB.
func (e *Endpoint) synWindow() uint32 { return whole(65535, mssTo(e.remoteIP)) }

// firstWindow is what each offers once the handshake is over.
func (e *Endpoint) firstWindow() uint32 {
	if e.isServer {
		return whole(e.synWindow(), 1<<listenerScale)
	}
	mss := mssTo(e.remoteIP)
	return whole(whole(dialerWindow+mss-1, mss), 1<<dialerScale)
}

// offer is what a SYN's options ask for.
type offer struct {
	scale int8 // window scale, -1 for none
	sack  bool
	ts    bool // timestamps
}

func parseOffer(opts []byte) offer {
	o := offer{scale: -1}
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= len(opts) || opts[i+1] < 2 || i+int(opts[i+1]) > len(opts) {
			break
		}
		switch n := int(opts[i+1]); {
		case kind == 3 && n == 3:
			o.scale = int8(min(opts[i+2], 14))
		case kind == 4 && n == 2:
			o.sack = true
		case kind == 8 && n == 10:
			o.ts = true
		}
		i += int(opts[i+1])
	}
	return o
}

// synOptions is the options of this end's SYN or SYN-ACK: the dialer's as
// Windows orders them; the listener's as Linux does, with what the dialer
// asked for and no more.
func (e *Endpoint) synOptions() []byte {
	mss := mssTo(e.remoteIP)
	o := []byte{2, 4, byte(mss >> 8), byte(mss)}
	if !e.isServer {
		return append(o, 1, 3, 3, dialerScale, 1, 1, 4, 2)
	}
	if e.peer.sack {
		o = append(o, 1, 1, 4, 2)
	}
	if e.peer.scale >= 0 {
		o = append(o, 1, 3, 3, listenerScale)
	}
	return o
}

// scale is how far this end's window is shifted in the field: by its own
// scale once both ends have offered one, not at all otherwise.
func (e *Endpoint) scale() uint8 {
	if e.peer.scale < 0 {
		return 0
	}
	if e.isServer {
		return listenerScale
	}
	return dialerScale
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
// start of its own, as both systems keep one for a connection's packets; a
// Linux listener's SYN-ACK has none.
func (e *Endpoint) ident(flags uint8) uint16 {
	if e.isServer && flags&flagSYN != 0 {
		return 0
	}
	e.ipID++
	return e.ipID
}

func (e *Endpoint) ttl() uint8 {
	switch {
	case !e.remoteIP.Is4():
		return sixTTL
	case e.isServer:
		return listenerTTL
	}
	return dialerTTL
}

// LinuxLook rewrites another TCP stack's packets (sitestack's) where they
// differ from a Linux server's: every packet says "don't fragment"; a SYN-ACK
// has IP identification 0 and Linux's window, 65535 rounded down to whole
// segments (64240, or 65160 with timestamps, which take 12 bytes of each);
// later packets count their identification up from a start drawn per flow. Over
// IPv6 a flow's packets have a label in its place, the same on all.
type LinuxLook struct {
	seed  maphash.Seed
	mu    sync.Mutex
	ids   map[flowKey]*flowID
	swept time.Time
}

type flowKey struct {
	peer       netip.Addr
	local, far uint16
}

type flowID struct {
	next uint16
	at   time.Time
}

// NewLinuxLook is a LinuxLook with no connection seen yet.
func NewLinuxLook() *LinuxLook {
	return &LinuxLook{seed: maphash.MakeSeed(), ids: make(map[flowKey]*flowID)}
}

// Out is pkt as a Linux server would have sent it; a packet it cannot read,
// as it came.
func (l *LinuxLook) Out(pkt []byte) []byte {
	s, err := parsePacket(pkt)
	if err != nil {
		return pkt
	}
	now := time.Now()
	key := flowKey{s.dstIP, s.srcPort, s.dstPort}
	s.label = uint32(maphash.Comparable(l.seed, key)>>44) | 1
	l.mu.Lock()
	if now.Sub(l.swept) > time.Minute {
		for k, f := range l.ids {
			if now.Sub(f.at) > 5*time.Minute {
				delete(l.ids, k)
			}
		}
		l.swept = now
	}
	if s.flags&flagSYN != 0 {
		s.id = 0
		mss := mssTo(s.dstIP)
		if parseOffer(s.options).ts {
			mss -= 12
		}
		s.window = uint16(whole(65535, mss))
		delete(l.ids, key)
	} else {
		f := l.ids[key]
		if f == nil {
			var b [2]byte
			_, _ = rand.Read(b[:])
			f = &flowID{next: uint16(b[0])<<8 | uint16(b[1])}
			l.ids[key] = f
		}
		s.id, f.at = f.next, now
		f.next++
	}
	l.mu.Unlock()
	if out := buildPacket(s); out != nil {
		return out
	}
	return pkt
}
