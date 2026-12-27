// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package faketcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/AFK-in-RL/tsubasa/internal/deadline"
)

// On Windows the raw socket is WinDivert's (https://reqrypt.org/windivert.html):
// its driver takes our flow's inbound segments before the system's TCP sees
// them, so the system sends no RST, and puts ours on the outbound path whole.
// WinDivert.dll and WinDivert64.sys go beside the executable; the DLL installs
// the driver on first use, which takes an administrator.

// divertPath is WinDivert.dll beside the executable, by full path only, as
// wintun.dll is (tun): this process runs elevated.
var divertPath = func() string {
	exe, err := os.Executable()
	if err != nil {
		return "" // openRawSock reports it
	}
	return filepath.Join(filepath.Dir(exe), "WinDivert.dll")
}()

var (
	divert       = windows.NewLazyDLL(divertPath)
	procOpen     = divert.NewProc("WinDivertOpen")
	procRecvEx   = divert.NewProc("WinDivertRecvEx")
	procSetParam = divert.NewProc("WinDivertSetParam")
	procSend     = divert.NewProc("WinDivertSend")
	procShutdown = divert.NewProc("WinDivertShutdown")
	procClose    = divert.NewProc("WinDivertClose")
)

// divertAddress is WINDIVERT_ADDRESS (windivert.h): a timestamp, a word of bit
// fields, a reserved word, and 64 bytes of what the layer says of the packet.
type divertAddress struct {
	timestamp int64
	bits      uint32
	_         uint32
	_         [64]byte
}

const (
	divertLayerNetwork = 0
	// The bit fields, from the least significant: Layer:8, Event:8, Sniffed,
	// Outbound, Loopback, Impostor, IPv6, IPChecksum, TCPChecksum.
	divertOutbound    = 1 << 17
	divertIPv6        = 1 << 20
	divertIPChecksum  = 1 << 21 // the IPv4 checksum is right
	divertTCPChecksum = 1 << 22 // the TCP checksum is right
	divertShutdownAll = 3       // WINDIVERT_SHUTDOWN_BOTH
	divertQueueLength = 0       // WINDIVERT_PARAM_QUEUE_LENGTH, and the most it takes
	divertMostPackets = 16384
	divertQueueSize   = 2   // WINDIVERT_PARAM_QUEUE_SIZE, in bytes
	divertBatchMost   = 255 // WINDIVERT_BATCH_MAX
)

// rawSock is a WinDivert handle that diverts our flow's inbound segments to
// us, and sends ours.
type rawSock struct {
	h        uintptr
	ports    portRange
	got      chan *batch
	deadline deadline.Deadline
	closed   chan struct{}
	closeMu  sync.RWMutex // send holds RLock; the read loop holds Lock to close the handle
	once     sync.Once

	// One goroutine reads at a time.
	cur  *batch
	left []byte // of cur, not yet looked at
}

// batch is packets that the driver has handed over together, one behind another.
type batch struct {
	b [1 << 17]byte
	n uint32
}

var batches = sync.Pool{New: func() any { return new(batch) }}

// openRawSock diverts the inbound segments of the flow from peer to port: the system's own
// connections keep everything else.
func openRawSock(_ netip.Addr, port uint16, peer netip.AddrPort) (*rawSock, error) {
	if runtime.GOARCH != "amd64" {
		return nil, fmt.Errorf("faketcp: WinDivert has no driver for Windows on %s", runtime.GOARCH)
	}
	if divertPath == "" {
		return nil, errors.New("faketcp: cannot tell where this executable is, so not where WinDivert.dll should be")
	}
	if err := divert.Load(); err != nil {
		return nil, fmt.Errorf("faketcp: fake TCP on Windows needs WinDivert.dll and WinDivert64.sys beside the executable: %w", err)
	}
	ip := "ip"
	if peer.Addr().Is6() {
		ip = "ipv6"
	}
	filter := fmt.Sprintf("inbound and tcp.DstPort == %d and %s.SrcAddr == %s and tcp.SrcPort == %d", port, ip, peer.Addr(), peer.Port())
	f, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	h, _, err := procOpen.Call(uintptr(unsafe.Pointer(f)), divertLayerNetwork, 0, 0)
	if windows.Handle(h) == windows.InvalidHandle {
		switch err {
		case windows.ERROR_ACCESS_DENIED:
			return nil, errors.New("faketcp: fake TCP on Windows needs an administrator (WinDivert's driver)")
		case windows.ERROR_FILE_NOT_FOUND:
			return nil, errors.New("faketcp: WinDivert64.sys is not beside WinDivert.dll")
		}
		return nil, fmt.Errorf("faketcp: WinDivertOpen: %w", err)
	}
	// What waits in the driver is dropped past 4 MB, or 4096 packets, unless told otherwise.
	_, _, _ = procSetParam.Call(h, divertQueueLength, divertMostPackets)
	_, _, _ = procSetParam.Call(h, divertQueueSize, roomToWait)
	s := &rawSock{h: h, ports: onePort(port), got: make(chan *batch, 4), closed: make(chan struct{})}
	go s.readLoop()
	return s, nil
}

// readLoop hands on what is diverted; what is not taken from it waits in the driver. It owns
// the handle: however it ends, it ends the wire and closes the handle once no send can be
// using it.
func (s *rawSock) readLoop() {
	defer func() {
		s.close()
		s.closeMu.Lock()
		_, _, _ = procClose.Call(s.h)
		s.closeMu.Unlock()
	}()
	addrs := make([]divertAddress, divertBatchMost)
	for {
		b, room := batches.Get().(*batch), uint32(len(addrs))*uint32(unsafe.Sizeof(addrs[0]))
		ok, _, err := procRecvEx.Call(s.h, uintptr(unsafe.Pointer(&b.b[0])), uintptr(len(b.b)), uintptr(unsafe.Pointer(&b.n)), 0,
			uintptr(unsafe.Pointer(&addrs[0])), uintptr(unsafe.Pointer(&room)), 0)
		if ok == 0 && err != windows.ERROR_INSUFFICIENT_BUFFER { // one longer than any segment of ours is not of the flow
			return // closed, or broken
		}
		if ok == 0 {
			b.n = 0
		}
		select {
		case s.got <- b:
		case <-s.closed:
			return
		}
	}
}

// next is the next packet of the flow, good until the next call.
func (s *rawSock) next() (segment, []byte, error) {
	for {
		if seg, pkt := s.ofBatch(); pkt != nil {
			return seg, pkt, nil
		}
		select {
		case s.cur = <-s.got:
			s.left = s.cur.b[:s.cur.n]
		case <-s.deadline.Passed():
			return segment{}, nil, os.ErrDeadlineExceeded
		case <-s.closed:
			return segment{}, nil, errClosed
		}
	}
}

// ready is what next is where one is there already, and does not wait where none is.
func (s *rawSock) ready() (segment, bool) {
	for {
		if seg, pkt := s.ofBatch(); pkt != nil {
			return seg, true
		}
		select {
		case s.cur = <-s.got:
			s.left = s.cur.b[:s.cur.n]
		default:
			return segment{}, false
		}
	}
}

// ofBatch is the next packet of the flow in the batch that was read last, which is given back when it has no more.
func (s *rawSock) ofBatch() (segment, []byte) {
	for len(s.left) >= ipv4HdrLen {
		n := int(binary.BigEndian.Uint16(s.left[2:]))
		if s.left[0]>>4 == 6 {
			n = ipv6HdrLen + int(binary.BigEndian.Uint16(s.left[4:]))
		}
		if n < ipv4HdrLen || n > len(s.left) {
			break
		}
		pkt := s.left[:n]
		s.left = s.left[n:]
		if seg, err := parse(pkt); err == nil && s.ports.has(seg.dstPort) {
			return seg, pkt
		}
	}
	if s.cur != nil {
		batches.Put(s.cur)
		s.cur, s.left = nil, nil
	}
	return segment{}, nil
}

// send puts a whole IP+TCP packet on the outbound path; the system routes it
// by its destination.
func (s *rawSock) send(to netip.Addr, pkt []byte) error {
	s.closeMu.RLock()
	defer s.closeMu.RUnlock()
	select {
	case <-s.closed:
		return errClosed
	default:
	}
	addr := divertAddress{bits: divertOutbound | divertIPChecksum | divertTCPChecksum}
	if to.Is6() {
		addr.bits |= divertIPv6
	}
	if ok, _, err := procSend.Call(s.h, uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)), 0, uintptr(unsafe.Pointer(&addr))); ok == 0 {
		return fmt.Errorf("faketcp: WinDivertSend: %w", err)
	}
	return nil
}

var sendRoom = sync.Pool{New: func() any { return new([2048]byte) }}

// sendRun sends datagrams on e's connection.
func (s *rawSock) sendRun(e *Endpoint, data [][]byte, _ bool) error {
	room := sendRoom.Get().(*[2048]byte)
	defer sendRoom.Put(room)
	for i, d := range data {
		var hdr [1][hdrMost]byte
		long := e.seal(hdr[:], data[i:i+1], false)
		if long == 0 {
			return errNotUp
		}
		if err := s.send(e.remoteIP, append(append(room[:0], hdr[0][:long]...), d...)); err != nil {
			return err
		}
	}
	return nil
}

func (s *rawSock) setReadDeadline(t time.Time) error { s.deadline.Set(t); return nil }

// close ends the wire and wakes the read loop, which closes the handle: shut
// down, a handle fails the receive it is blocked in.
func (s *rawSock) close() {
	s.once.Do(func() {
		close(s.closed)
		_, _, _ = procShutdown.Call(s.h, divertShutdownAll)
	})
}

// loosen is for Linux, whose own connection tracking would look at our segments.
func loosen(*Endpoint) {}

// ListenPorts is unsupported on Windows: serving fake TCP is left to Linux.
func ListenPorts(at netip.Addr, first, last uint16) (WirePacketConn, error) {
	return nil, ErrUnsupported
}
