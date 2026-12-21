// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package relay

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// batchWriter sends several datagrams in one system call (sendmmsg): the
// stream layer's turns produce runs of packets, and a system call per packet
// was most of what a stream cost the server. Runs of full-size datagrams of
// one size to one address go further, as one message the kernel cuts up (UDP
// generic segmentation offload, Linux 4.18): one trip down the stack for
// several instead of one each.
//
// A run stays one packet to a queueing discipline -- netem, or a local fq
// under pressure -- which drops it whole, and it leaves back to back, where a
// burst of loss takes it whole. Runs of up to 64 made a path losing a fifth
// of its packets lose them in runs, and the repairs, sized for packets lost
// one by one, and the copies of data lost twice, sent right after their
// originals, were lost with them: 26 Mbit/s fell to 16. So runs are short (8,
// as quic-go keeps its own near 10), and only full-size datagrams -- data --
// go in them: repairs, acknowledgements and short packets each go alone.
type batchWriter struct {
	v4    *ipv4.PacketConn
	v6    *ipv6.PacketConn
	msgs  []ipv4.Message
	oob   []byte // segment-size control messages, one per message that needs one
	noGSO bool   // the socket refused segmentation: plain messages from now on
	// refused is why, until the caller has logged it (takeRefusal).
	refused error

	// A server on several ports (PortSet): a writer for each socket, and a
	// datagram goes by the one its flow came to.
	set *PortSet
	per []*batchWriter
}

const (
	gsoMaxSegments = 8     // the kernel takes 64 (UDP_MAX_SEGMENTS)
	gsoMaxBytes    = 65000 // a message's payload, under the 64 kB a datagram may be
	gsoMinSize     = 1000  // smaller datagrams go alone
)

// newBatchWriter returns a writer for a plain UDP socket, or nil for any
// other wire (fake-TCP), which then sends one datagram at a time.
func newBatchWriter(w packetWire) *batchWriter {
	if set, ok := w.(*PortSet); ok {
		b := &batchWriter{set: set}
		for _, c := range set.socks {
			b.per = append(b.per, newBatchWriter(c))
		}
		return b
	}
	c, ok := w.(*net.UDPConn)
	if !ok {
		return nil
	}
	la, _ := c.LocalAddr().(*net.UDPAddr)
	if la != nil && la.IP.To4() != nil {
		return &batchWriter{v4: ipv4.NewPacketConn(c)}
	}
	return &batchWriter{v6: ipv6.NewPacketConn(c)}
}

// write sends bufs[i] to addrs[i], all of them unless the socket fails;
// segmented runs only if segment says they may go.
func (b *batchWriter) write(bufs [][]byte, addrs []*net.UDPAddr, segment bool) error {
	if b.set != nil {
		for i := 0; i < len(bufs); {
			j := i + 1
			for j < len(bufs) && sameAddr(addrs[j], addrs[i]) {
				j++
			}
			w := b.per[b.set.sockFor(addrs[i])]
			if err := w.write(bufs[i:j], addrs[i:j], segment); err != nil {
				return err
			}
			if w.refused != nil {
				b.refused, w.refused = w.refused, nil
			}
			i = j
		}
		return nil
	}
	if !segment || b.noGSO {
		return b.send(bufs, addrs, false)
	}
	err := b.send(bufs, addrs, true)
	if err != nil && !b.noGSO && gsoRefused(err) {
		// Sent again whole: what went before the failure arrives twice,
		// which a receiver drops, once.
		err2 := b.send(bufs, addrs, false)
		if err2 == nil {
			b.noGSO, b.refused = true, err // the plain messages went: it was the segmentation
		}
		return err2
	}
	return err
}

// takeRefusal returns, once, why segmentation was given up.
func (b *batchWriter) takeRefusal() error {
	err := b.refused
	b.refused = nil
	return err
}

func (b *batchWriter) send(bufs [][]byte, addrs []*net.UDPAddr, gso bool) error {
	b.msgs = b.msgs[:0]
	b.oob = b.oob[:0]
	space := unix.CmsgSpace(2)
	for i := 0; i < len(bufs); {
		j := i + 1
		if gso && len(bufs[i]) >= gsoMinSize {
			// A run: one address, one size but for a shorter last.
			size, total := len(bufs[i]), len(bufs[i])
			for j < len(bufs) && j-i < gsoMaxSegments && sameAddr(addrs[j], addrs[i]) &&
				len(bufs[j]) <= size && len(bufs[j]) >= gsoMinSize && total+len(bufs[j]) <= gsoMaxBytes {
				total += len(bufs[j])
				j++
				if len(bufs[j-1]) < size {
					break // a shorter one ends a run
				}
			}
		}
		m := ipv4.Message{Buffers: bufs[i:j:j], Addr: addrs[i]}
		if j-i > 1 {
			start := len(b.oob)
			b.oob = append(b.oob, make([]byte, space)...)
			putSegmentSize(b.oob[start:], len(bufs[i]))
			m.OOB = b.oob[start : start+space : start+space]
		}
		b.msgs = append(b.msgs, m)
		i = j
	}
	ms := b.msgs
	for len(ms) > 0 {
		var n int
		var err error
		if b.v4 != nil {
			n, err = b.v4.WriteBatch(ms, 0)
		} else {
			n, err = b.v6.WriteBatch(ms, 0)
		}
		if err != nil {
			clear(b.msgs)
			return err
		}
		ms = ms[n:]
	}
	clear(b.msgs)
	return nil
}

// putSegmentSize writes a UDP_SEGMENT control message for segments of size
// bytes into c, which holds CmsgSpace(2).
func putSegmentSize(c []byte, size int) {
	h := (*unix.Cmsghdr)(unsafe.Pointer(&c[0]))
	h.Level = unix.SOL_UDP
	h.Type = unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(c[unix.CmsgLen(0):], uint16(size))
}

func sameAddr(a, b *net.UDPAddr) bool {
	return a == b || (a.Port == b.Port && a.IP.Equal(b.IP) && a.Zone == b.Zone)
}

// gsoRefused says whether a send failed for want of segmentation: a kernel
// or device without it, or a route whose path MTU the segments exceed.
func gsoRefused(err error) bool {
	return errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EMSGSIZE)
}

const batchReadSize = 32

// batchReadUDP wraps a connected Linux *net.UDPConn and drains up to 32 queued
// datagrams per recvmmsg(MSG_WAITFORONE) syscall, cutting syscall/VM-exit cost
// dramatically on virtualized routers while preserving zero-delay single-packet
// wakeups.
type batchReadUDP struct {
	uc    *net.UDPConn
	v4    *ipv4.PacketConn
	v6    *ipv6.PacketConn
	mu    sync.Mutex
	msgs  []ipv4.Message
	bufs  [batchReadSize][maxDatagram]byte
	idx   int
	count int

	lastDeadline atomic.Int64 // unix nanos of the last deadline applied to uc

	wmu   sync.Mutex
	wmsgs []ipv4.Message
}

func wrapBatchRead(c wireConn) wireConn {
	uc, ok := c.(*net.UDPConn)
	if !ok {
		return c
	}
	b := &batchReadUDP{
		uc:   uc,
		msgs: make([]ipv4.Message, batchReadSize),
	}
	for i := range b.msgs {
		b.msgs[i].Buffers = [][]byte{b.bufs[i][:]}
	}
	if la, ok := uc.LocalAddr().(*net.UDPAddr); ok && la.IP != nil && la.IP.To4() == nil {
		b.v6 = ipv6.NewPacketConn(uc)
	} else {
		b.v4 = ipv4.NewPacketConn(uc)
	}
	return b
}

func (b *batchReadUDP) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.idx < b.count {
		m := &b.msgs[b.idx]
		b.idx++
		return copy(p, m.Buffers[0][:m.N]), nil
	}
	var n int
	var err error
	if b.v6 != nil {
		n, err = b.v6.ReadBatch(b.msgs, unix.MSG_WAITFORONE)
	} else {
		n, err = b.v4.ReadBatch(b.msgs, unix.MSG_WAITFORONE)
	}
	if n > 0 {
		b.idx = 1
		b.count = n
		return copy(p, b.msgs[0].Buffers[0][:b.msgs[0].N]), nil
	}
	return 0, err
}

func (b *batchReadUDP) Write(p []byte) (int, error) { return b.uc.Write(p) }

// WriteBatch sends multiple datagrams on the connected UDP socket in one
// sendmmsg syscall.
func (b *batchReadUDP) WriteBatch(pkts [][]byte) error {
	if len(pkts) == 0 {
		return nil
	}
	if len(pkts) == 1 {
		_, err := b.uc.Write(pkts[0])
		return err
	}
	b.wmu.Lock()
	defer b.wmu.Unlock()
	if cap(b.wmsgs) < len(pkts) {
		b.wmsgs = make([]ipv4.Message, len(pkts))
	} else {
		b.wmsgs = b.wmsgs[:len(pkts)]
	}
	for i, p := range pkts {
		if len(b.wmsgs[i].Buffers) == 1 {
			b.wmsgs[i].Buffers[0] = p
		} else {
			b.wmsgs[i].Buffers = [][]byte{p}
		}
		b.wmsgs[i].Addr = nil
		b.wmsgs[i].OOB = nil
	}
	ms := b.wmsgs
	for len(ms) > 0 {
		var n int
		var err error
		if b.v6 != nil {
			n, err = b.v6.WriteBatch(ms, 0)
		} else {
			n, err = b.v4.WriteBatch(ms, 0)
		}
		if err != nil {
			for i := range b.wmsgs {
				b.wmsgs[i].Buffers[0] = nil
			}
			return err
		}
		ms = ms[n:]
	}
	for i := range b.wmsgs {
		b.wmsgs[i].Buffers[0] = nil
	}
	return nil
}

// SetReadDeadline throttles redundant rolling-deadline updates (e.g. 1s ahead
// on every packet in pumpWire) while applying interrupts or tighter deadlines
// immediately so reconnect/shutdown wakeups are never delayed.
func (b *batchReadUDP) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		b.lastDeadline.Store(0)
		return b.uc.SetReadDeadline(t)
	}
	tn := t.UnixNano()
	prev := b.lastDeadline.Load()
	if prev != 0 && tn >= prev && tn-prev < int64(250*time.Millisecond) {
		return nil
	}
	b.lastDeadline.Store(tn)
	return b.uc.SetReadDeadline(t)
}

func (b *batchReadUDP) Close() error { return b.uc.Close() }

// serverBatchReader drains up to batchReadSize datagrams per recvmmsg syscall
// on a server's *net.UDPConn.
type serverBatchReader struct {
	v4   *ipv4.PacketConn
	v6   *ipv6.PacketConn
	msgs []ipv4.Message
	bufs [batchReadSize][maxDatagram]byte
}

func newServerBatchReader(w packetWire) *serverBatchReader {
	uc, ok := w.(*net.UDPConn)
	if !ok {
		return nil
	}
	r := &serverBatchReader{
		msgs: make([]ipv4.Message, batchReadSize),
	}
	for i := range r.msgs {
		r.msgs[i].Buffers = [][]byte{r.bufs[i][:]}
	}
	if la, ok := uc.LocalAddr().(*net.UDPAddr); ok && la.IP != nil && la.IP.To4() == nil {
		r.v6 = ipv6.NewPacketConn(uc)
	} else {
		r.v4 = ipv4.NewPacketConn(uc)
	}
	return r
}

func (r *serverBatchReader) readBatch() ([]ipv4.Message, error) {
	var n int
	var err error
	if r.v6 != nil {
		n, err = r.v6.ReadBatch(r.msgs, unix.MSG_WAITFORONE)
	} else {
		n, err = r.v4.ReadBatch(r.msgs, unix.MSG_WAITFORONE)
	}
	if n > 0 {
		return r.msgs[:n], nil
	}
	return nil, err
}
