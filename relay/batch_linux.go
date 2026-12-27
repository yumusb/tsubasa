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
// several instead of one each. Short datagrams go alone.
//
// A run is one packet to a queueing discipline, and netem, which stands for a bad
// path in tests, loses it whole. On a real path what is lost is lost behind the
// card, datagram by datagram, wherever a run begins or ends.
type batchWriter struct {
	v4    *ipv4.PacketConn
	v6    *ipv6.PacketConn
	msgs  []ipv4.Message
	oob   []byte // segment-size control messages, one per message that needs one
	noGSO bool   // the socket refused segmentation: plain messages from now on
	// refused is why, until the caller has logged it (takeRefusal).
	refused  error
	long     int // takeLong
	gsoRetry gsoBackoff

	// A server on several ports (PortSet): a writer for each socket, and a
	// datagram goes by the one its flow came to.
	set *PortSet
	per []*batchWriter

	fake *faketcpServerConn // a wire under TCP headers, which has a way of its own for runs
}

const (
	gsoMaxSegments = 64    // what every kernel takes (UDP_MAX_SEGMENTS)
	gsoMaxBytes    = 65000 // a message's payload, under the 64 kB a datagram may be
	gsoMinSize     = 1000  // smaller datagrams go alone
)

// newBatchWriter returns a writer for a UDP socket or a fake-TCP wire, or nil for
// any other, which then sends one datagram at a time.
func newBatchWriter(w packetWire) *batchWriter {
	switch w := w.(type) {
	case *PortSet:
		b := &batchWriter{set: w}
		for _, c := range w.socks {
			b.per = append(b.per, newBatchWriter(c))
		}
		for _, c := range w.fakes {
			b.per = append(b.per, newBatchWriter(c))
		}
		return b
	case *faketcpServerConn:
		return &batchWriter{fake: w}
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

// write sends bufs[i] to addrs[i], all of them unless the socket fails; what is
// under TCP headers as a stack would if joined says that the peers read that
// (crypto.Cap312).
func (b *batchWriter) write(bufs [][]byte, addrs []*net.UDPAddr, joined bool) error {
	if b.set != nil && b.set.known.Load() == 0 { // every flow is answered from the first socket
		defer b.hear(b.per[0], 0)
		return b.per[0].write(bufs, addrs, joined)
	}
	if b.set != nil || b.fake != nil {
		for i := 0; i < len(bufs); {
			j := i + 1
			for j < len(bufs) && sameAddr(addrs[j], addrs[i]) {
				j++
			}
			if b.fake != nil {
				if err := b.fake.l.WriteRun(bufs[i:j], toAddrPort(addrs[i]), joined); err != nil {
					return err
				}
				i = j
				continue
			}
			w := b.per[b.set.sockFor(addrs[i])]
			if err := w.write(bufs[i:j], addrs[i:j], joined); err != nil {
				return err
			}
			b.hear(w, i)
			i = j
		}
		return nil
	}
	now := time.Now()
	if b.noGSO {
		if !b.gsoRetry.ready(now) {
			return b.send(bufs, addrs, 0)
		}
		b.noGSO = false
	}
	err := b.send(bufs, addrs, gsoMaxSegments)
	if err != nil && !b.noGSO && gsoRefused(err) {
		// Sent again whole: what went before the failure arrives twice,
		// which a receiver drops, once.
		err2 := b.send(bufs, addrs, 0)
		if err2 != nil {
			return err2
		}
		if b.long = longerThanWay(bufs, addrs); b.long == 0 {
			b.noGSO, b.refused = true, err // the plain messages went: it was the segmentation
			b.gsoRetry.failed(now)
		}
		return nil
	}
	if err == nil {
		b.gsoRetry.succeeded()
	}
	return err
}

// longerThanWay counts up to the first datagram that is longer than what passes on the way to where it goes, for all that the
// system knows: it does not segment such ones, and cuts each in two. 0 is none.
func longerThanWay(bufs [][]byte, addrs []*net.UDPAddr) int {
	for i, b := range bufs {
		if i > 0 && len(b) <= len(bufs[i-1]) && sameAddr(addrs[i], addrs[i-1]) {
			continue
		}
		room := mtuTo(addrs[i]) - udpHeaders
		if overIPv6(placeAt(addrs[i])) {
			room -= ipv6More
		}
		if room > 0 && len(b) > room {
			return i + 1
		}
	}
	return 0
}

// hear takes over what the writer of one socket says of the datagrams that it was given, from the i-th on.
func (b *batchWriter) hear(w *batchWriter, i int) {
	if w.refused != nil {
		b.refused, w.refused = w.refused, nil
	}
	if n := w.takeLong(); n > 0 {
		b.long = i + n
	}
}

// takeLong returns, once, which of the datagrams written last was too long for its way, counted from 1; 0 is none.
func (b *batchWriter) takeLong() int {
	n := b.long
	b.long = 0
	return n
}

// takeRefusal returns, once, why segmentation was given up.
func (b *batchWriter) takeRefusal() error {
	err := b.refused
	b.refused = nil
	return err
}

func (b *batchWriter) send(bufs [][]byte, addrs []*net.UDPAddr, maxSeg int) error {
	b.msgs = b.msgs[:0]
	b.oob = b.oob[:0]
	space := unix.CmsgSpace(2)
	for i := 0; i < len(bufs); {
		j := i + 1
		if maxSeg > 1 && len(bufs[i]) >= gsoMinSize {
			// A run: one address, one size but for a shorter last.
			size, total := len(bufs[i]), len(bufs[i])
			for j < len(bufs) && j-i < maxSeg && sameAddr(addrs[j], addrs[i]) &&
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
	defer clear(b.msgs)
	var long error
	for ms := b.msgs; len(ms) > 0; {
		var n int
		var err error
		if b.v4 != nil {
			n, err = b.v4.WriteBatch(ms, 0)
		} else {
			n, err = b.v6.WriteBatch(ms, 0)
		}
		if maxSeg <= 1 && errors.Is(err, errTooLong) { // for this machine's own link: those behind it may not be
			long, n = err, 1
		} else if err != nil {
			return err
		}
		ms = ms[n:]
	}
	return long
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

const (
	batchReadSize = 32
	groOOBSize    = 64
)

// enableUDPGRO turns on Linux UDP_GRO (coalescing consecutive datagrams in the
// kernel into a single sk_buff up to 64 KiB) when the kernel supports it.
func enableUDPGRO(uc *net.UDPConn) bool {
	rc, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var refused error
	if err := rc.Control(func(fd uintptr) {
		refused = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1)
	}); err != nil || refused != nil {
		return false
	}
	return true
}

// parseGROSize extracts the UDP_GRO segment size (bytes) from a received
// message's control data without allocating, or 0 if not coalesced.
func parseGROSize(oob []byte) int {
	for len(oob) >= unix.SizeofCmsghdr {
		h, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return 0
		}
		if h.Level == unix.SOL_UDP && h.Type == unix.UDP_GRO && len(data) >= 2 {
			return int(binary.NativeEndian.Uint16(data))
		}
		oob = rest
	}
	return 0
}

// batchReadUDP wraps a connected Linux *net.UDPConn and drains up to 32 queued
// datagrams per recvmmsg(MSG_WAITFORONE) syscall (plus UDP_GRO coalescing),
// and sends batches via sendmmsg + UDP_SEGMENT (GSO).
type batchReadUDP struct {
	uc      *net.UDPConn
	v4      *ipv4.PacketConn
	v6      *ipv6.PacketConn
	mu      sync.Mutex
	msgs    []ipv4.Message
	bufs    [batchReadSize][maxDatagram]byte
	oobs    [batchReadSize][groOOBSize]byte
	idx     int
	count   int
	segOff  int // byte offset within msgs[idx] when splitting a GRO coalesced buffer
	segSize int // GRO segment size of msgs[idx] (0 = uncoalesced)

	lastDeadline atomic.Int64 // unix nanos of the last deadline applied to uc

	wmu      sync.Mutex
	wmsgs    []ipv4.Message
	woob     []byte
	noGSO    bool
	gsoRetry gsoBackoff
}

func wrapBatchRead(c wireConn) wireConn {
	uc, ok := c.(*net.UDPConn)
	if !ok {
		return c
	}
	enableUDPGRO(uc)
	b := &batchReadUDP{
		uc:   uc,
		msgs: make([]ipv4.Message, batchReadSize),
	}
	for i := range b.msgs {
		b.msgs[i].Buffers = [][]byte{b.bufs[i][:]}
		b.msgs[i].OOB = b.oobs[i][:]
	}
	if la, ok := uc.LocalAddr().(*net.UDPAddr); ok && la.IP != nil && la.IP.To4() == nil {
		b.v6 = ipv6.NewPacketConn(uc)
	} else {
		b.v4 = ipv4.NewPacketConn(uc)
	}
	return b
}

func (b *batchReadUDP) nextBuffered(p []byte) (int, bool) {
	for b.idx < b.count {
		m := &b.msgs[b.idx]
		if b.segOff == 0 {
			b.segSize = parseGROSize(m.OOB[:m.NN])
		}
		if b.segSize > 0 && b.segOff < m.N {
			end := b.segOff + b.segSize
			if end > m.N {
				end = m.N
			}
			n := copy(p, m.Buffers[0][b.segOff:end])
			b.segOff = end
			if b.segOff >= m.N {
				b.idx++
				b.segOff = 0
				b.segSize = 0
			}
			return n, true
		}
		b.idx++
		b.segOff = 0
		b.segSize = 0
		return copy(p, m.Buffers[0][:m.N]), true
	}
	return 0, false
}

func (b *batchReadUDP) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n, ok := b.nextBuffered(p); ok {
		return n, nil
	}
	for i := range b.msgs {
		b.msgs[i].OOB = b.oobs[i][:]
		b.msgs[i].NN = 0
	}
	var n int
	var err error
	if b.v6 != nil {
		n, err = b.v6.ReadBatch(b.msgs, unix.MSG_WAITFORONE)
	} else {
		n, err = b.v4.ReadBatch(b.msgs, unix.MSG_WAITFORONE)
	}
	if n > 0 {
		b.idx = 0
		b.count = n
		b.segOff = 0
		b.segSize = 0
		got, _ := b.nextBuffered(p)
		return got, nil
	}
	return 0, err
}

func (b *batchReadUDP) Write(p []byte) (int, error) { return b.uc.Write(p) }

// WriteBatch sends multiple datagrams on the connected UDP socket in one
// sendmmsg syscall, using UDP_SEGMENT (GSO) when supported.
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
	now := time.Now()
	if !b.noGSO {
		err := b.sendBatchLocked(pkts, true)
		if err != nil && gsoRefused(err) {
			err2 := b.sendBatchLocked(pkts, false)
			if err2 == nil {
				b.noGSO = true
				b.gsoRetry.failed(now)
			}
			return err2
		}
		if err == nil {
			b.gsoRetry.succeeded()
		}
		return err
	}
	if b.gsoRetry.ready(now) {
		b.noGSO = false
		err := b.sendBatchLocked(pkts, true)
		if err == nil {
			b.gsoRetry.succeeded()
			return nil
		}
		if !gsoRefused(err) {
			b.noGSO = true
			return err
		}
		b.noGSO = true
		b.gsoRetry.failed(now)
	}
	return b.sendBatchLocked(pkts, false)
}

func (b *batchReadUDP) sendBatchLocked(pkts [][]byte, gso bool) error {
	b.wmsgs = b.wmsgs[:0]
	b.woob = b.woob[:0]
	space := unix.CmsgSpace(2)
	for i := 0; i < len(pkts); {
		j := i + 1
		if gso && len(pkts[i]) >= gsoMinSize {
			size, total := len(pkts[i]), len(pkts[i])
			for j < len(pkts) && j-i < 16 &&
				len(pkts[j]) <= size && len(pkts[j]) >= gsoMinSize && total+len(pkts[j]) <= gsoMaxBytes {
				total += len(pkts[j])
				j++
				if len(pkts[j-1]) < size {
					break
				}
			}
		}
		m := ipv4.Message{Buffers: pkts[i:j:j]}
		if j-i > 1 {
			start := len(b.woob)
			b.woob = append(b.woob, make([]byte, space)...)
			putSegmentSize(b.woob[start:], len(pkts[i]))
			m.OOB = b.woob[start : start+space : start+space]
		}
		b.wmsgs = append(b.wmsgs, m)
		i = j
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
			clear(b.wmsgs)
			return err
		}
		ms = ms[n:]
	}
	clear(b.wmsgs)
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
// (with UDP_GRO coalescing) on a server's *net.UDPConn.
type serverBatchReader struct {
	v4   *ipv4.PacketConn
	v6   *ipv6.PacketConn
	msgs []ipv4.Message
	bufs [batchReadSize][maxDatagram]byte
	oobs [batchReadSize][groOOBSize]byte
}

func newServerBatchReader(w packetWire) *serverBatchReader {
	uc, ok := w.(*net.UDPConn)
	if !ok {
		return nil
	}
	enableUDPGRO(uc)
	r := &serverBatchReader{
		msgs: make([]ipv4.Message, batchReadSize),
	}
	for i := range r.msgs {
		r.msgs[i].Buffers = [][]byte{r.bufs[i][:]}
		r.msgs[i].OOB = r.oobs[i][:]
	}
	if la, ok := uc.LocalAddr().(*net.UDPAddr); ok && la.IP != nil && la.IP.To4() == nil {
		r.v6 = ipv6.NewPacketConn(uc)
	} else {
		r.v4 = ipv4.NewPacketConn(uc)
	}
	return r
}

func (r *serverBatchReader) readEach(fn func(pkt []byte, addr *net.UDPAddr)) error {
	for i := range r.msgs {
		r.msgs[i].OOB = r.oobs[i][:]
		r.msgs[i].NN = 0
	}
	var n int
	var err error
	if r.v6 != nil {
		n, err = r.v6.ReadBatch(r.msgs, unix.MSG_WAITFORONE)
	} else {
		n, err = r.v4.ReadBatch(r.msgs, unix.MSG_WAITFORONE)
	}
	if n <= 0 {
		return err
	}
	for i := 0; i < n; i++ {
		m := &r.msgs[i]
		addr, ok := m.Addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		gsoSize := parseGROSize(m.OOB[:m.NN])
		if gsoSize > 0 && m.N > gsoSize {
			buf := m.Buffers[0][:m.N]
			for off := 0; off < len(buf); off += gsoSize {
				end := off + gsoSize
				if end > len(buf) {
					end = len(buf)
				}
				fn(buf[off:end], addr)
			}
			continue
		}
		fn(m.Buffers[0][:m.N], addr)
	}
	return nil
}
