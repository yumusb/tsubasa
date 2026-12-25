// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

// Windows TUN backend using Wintun (https://www.wintun.net), WireGuard's TUN
// driver. We call wintun.dll directly through golang.org/x/sys/windows so no new
// Go module dependency is added (x/sys is already the one allowed dep). The DLL
// itself is a runtime artifact: drop wintun.dll (the amd64/arm64 build for your
// CPU) next to the executable, or in the system search path. Creating an adapter
// needs Administrator.
package tun

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Ring buffer capacity for a session (bytes, power of two between Wintun's
// documented 128 KiB and 64 MiB). 4 MiB is a good throughput/footprint balance.
const ringCapacity = 0x400000

// wintunPath is where wintun.dll is loaded from: beside the executable, by its
// full path, and nowhere else. This process runs elevated. Loaded by bare name,
// a wintun.dll missing from the application directory would be looked for in the
// current directory and along PATH, and whatever a less privileged user had left
// there under that name would run as administrator.
var wintunPath = func() string {
	exe, err := os.Executable()
	if err != nil {
		return "" // Open reports it
	}
	return filepath.Join(filepath.Dir(exe), "wintun.dll")
}()

var (
	wintun                   = windows.NewLazyDLL(wintunPath)
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procCreateAdapter        = wintun.NewProc("WintunCreateAdapter")
	procCloseAdapter         = wintun.NewProc("WintunCloseAdapter")
	procStartSession         = wintun.NewProc("WintunStartSession")
	procEndSession           = wintun.NewProc("WintunEndSession")
	procGetReadWaitEvent     = wintun.NewProc("WintunGetReadWaitEvent")
	procReceivePacket        = wintun.NewProc("WintunReceivePacket")
	procReleaseReceivePacket = wintun.NewProc("WintunReleaseReceivePacket")
	procAllocateSendPacket   = wintun.NewProc("WintunAllocateSendPacket")
	procSendPacket           = wintun.NewProc("WintunSendPacket")
	procRtlMoveMemory        = kernel32.NewProc("RtlMoveMemory")
)

// Device is an open Wintun adapter + session. Read/Write carry one IP packet.
type Device struct {
	adapter       uintptr
	session       uintptr
	readEvent     windows.Handle
	closeEvent    windows.Handle
	deadlineEvent windows.Handle
	name          string
	deadline      atomic.Int64 // read deadline as unix-nanos, 0 = none
	closed        atomic.Bool
	life          sync.RWMutex // keeps session/events alive across Read and Write
	mu            sync.Mutex   // serializes packet-ring operations
}

// Ready says what an adapter needs here and does not have.
func Ready() error {
	if wintunPath == "" {
		return fmt.Errorf("tun: cannot tell where this executable is, so not where wintun.dll should be")
	}
	if _, err := os.Stat(wintunPath); err != nil {
		return fmt.Errorf("tun: wintun.dll is not at %s (download it from https://www.wintun.net; it is loaded from beside the executable and nowhere else)", wintunPath)
	}
	return nil
}

// Open creates a Wintun adapter named name (default "tsubasa0") and starts a
// session. Requires Administrator and wintun.dll on the search path. The caller
// configures the address/routes via the netcfg package.
func Open(name string) (*Device, error) {
	if name == "" {
		name = "tsubasa0"
	}
	if err := Ready(); err != nil {
		return nil, err
	}
	if err := wintun.Load(); err != nil {
		return nil, fmt.Errorf("tun: load %s: %w", wintunPath, err)
	}
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("tun: name %q: %w", name, err)
	}
	type16, _ := windows.UTF16PtrFromString("tsubasa")
	adapter, _, e := procCreateAdapter.Call(uintptr(unsafe.Pointer(name16)), uintptr(unsafe.Pointer(type16)), 0)
	if adapter == 0 {
		return nil, fmt.Errorf("tun: create Wintun adapter %q (run as Administrator?): %w", name, e)
	}
	session, _, e := procStartSession.Call(adapter, ringCapacity)
	if session == 0 {
		procCloseAdapter.Call(adapter)
		return nil, fmt.Errorf("tun: start Wintun session: %w", e)
	}
	rev, _, eventErr := procGetReadWaitEvent.Call(session)
	if rev == 0 {
		procEndSession.Call(session)
		procCloseAdapter.Call(adapter)
		return nil, fmt.Errorf("tun: get Wintun read event returned null handle: %v", eventErr)
	}
	closeEvt, err := windows.CreateEvent(nil, 1 /*manual reset*/, 0 /*nonsignaled*/, nil)
	if err != nil {
		procEndSession.Call(session)
		procCloseAdapter.Call(adapter)
		return nil, fmt.Errorf("tun: create close event: %w", err)
	}
	deadlineEvt, err := windows.CreateEvent(nil, 0 /*auto reset*/, 0 /*nonsignaled*/, nil)
	if err != nil {
		_ = windows.CloseHandle(closeEvt)
		procEndSession.Call(session)
		procCloseAdapter.Call(adapter)
		return nil, fmt.Errorf("tun: create deadline event: %w", err)
	}
	return &Device{
		adapter: adapter, session: session,
		readEvent: windows.Handle(rev), closeEvent: closeEvt, deadlineEvent: deadlineEvt, name: name,
	}, nil
}

// Name is the adapter name.
func (d *Device) Name() string { return d.name }

// Read returns one IP packet. It blocks until a packet arrives, the read
// deadline passes (os.ErrDeadlineExceeded), or the device is closed.
func (d *Device) Read(p []byte) (int, error) {
	d.life.RLock()
	defer d.life.RUnlock()
	for {
		if d.closed.Load() {
			return 0, os.ErrClosed
		}
		d.mu.Lock()
		var size uint32
		r1, _, e := procReceivePacket.Call(d.session, uintptr(unsafe.Pointer(&size)))
		if r1 != 0 {
			if uint64(size) > uint64(len(p)) {
				procReleaseReceivePacket.Call(d.session, r1)
				d.mu.Unlock()
				return 0, io.ErrShortBuffer
			}
			n := copyFromRing(p, r1, size)
			procReleaseReceivePacket.Call(d.session, r1)
			d.mu.Unlock()
			return n, nil
		}
		d.mu.Unlock()
		if !isErrno(e, windows.ERROR_NO_MORE_ITEMS) {
			return 0, fmt.Errorf("tun: wintun receive: %w", e)
		}
		// Ring empty: wait for data, a close, or the deadline.
		s, err := windows.WaitForMultipleObjects([]windows.Handle{d.readEvent, d.closeEvent, d.deadlineEvent}, false, d.waitMS())
		if err != nil {
			return 0, fmt.Errorf("tun: wait: %w", err)
		}
		switch s {
		case 0: // readEvent: data ready, loop and receive
			continue
		case 1: // closeEvent
			return 0, os.ErrClosed
		case 2: // deadline changed; recompute the timeout
			continue
		case uint32(windows.WAIT_TIMEOUT):
			return 0, os.ErrDeadlineExceeded
		default:
			return 0, fmt.Errorf("tun: unexpected wait result %#x", s)
		}
	}
}

// Write sends one IP packet. If the driver's send ring is full the packet is
// dropped (reported as written) — the carried transport recovers, exactly like a
// full hardware tx queue.
func (d *Device) Write(p []byte) (int, error) {
	d.life.RLock()
	defer d.life.RUnlock()
	if d.closed.Load() {
		return 0, os.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > 0xffff {
		return 0, fmt.Errorf("tun: packet length %d exceeds IPv4 maximum", len(p))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	r1, _, e := procAllocateSendPacket.Call(d.session, uintptr(len(p)))
	if r1 == 0 {
		if isErrno(e, windows.ERROR_BUFFER_OVERFLOW) {
			return len(p), nil // ring full: drop
		}
		return 0, fmt.Errorf("tun: wintun allocate: %w", e)
	}
	copyToRing(r1, p)
	procSendPacket.Call(d.session, r1)
	return len(p), nil
}

func copyFromRing(dst []byte, src uintptr, n uint32) int {
	if int(n) > len(dst) {
		n = uint32(len(dst))
	}
	if n == 0 {
		return 0
	}
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&dst[0])), src, uintptr(n))
	return int(n)
}

func copyToRing(dst uintptr, src []byte) {
	if len(src) == 0 {
		return
	}
	procRtlMoveMemory.Call(dst, uintptr(unsafe.Pointer(&src[0])), uintptr(len(src)))
}

// SetReadDeadline bounds a blocked Read so callers can re-check their context.
func (d *Device) SetReadDeadline(t time.Time) error {
	d.life.RLock()
	defer d.life.RUnlock()
	if d.closed.Load() {
		return os.ErrClosed
	}
	if t.IsZero() {
		d.deadline.Store(0)
	} else {
		d.deadline.Store(t.UnixNano())
	}
	if err := windows.SetEvent(d.deadlineEvent); err != nil {
		return fmt.Errorf("tun: wake deadline wait: %w", err)
	}
	return nil
}

// Close ends the session and removes the adapter, unblocking any pending Read.
func (d *Device) Close() error {
	if d.closed.Swap(true) {
		return nil
	}
	_ = windows.SetEvent(d.closeEvent) // wake a blocked Read first
	d.life.Lock()
	defer d.life.Unlock()
	d.mu.Lock()
	procEndSession.Call(d.session)
	procCloseAdapter.Call(d.adapter)
	d.session = 0
	d.adapter = 0
	d.mu.Unlock()
	_ = windows.CloseHandle(d.closeEvent)
	_ = windows.CloseHandle(d.deadlineEvent)
	return nil
}

// waitMS converts the read deadline to a WaitForMultipleObjects timeout.
func (d *Device) waitMS() uint32 {
	dl := d.deadline.Load()
	if dl == 0 {
		return windows.INFINITE
	}
	ms := time.Until(time.Unix(0, dl)).Milliseconds()
	if ms <= 0 {
		return 0
	}
	if ms > 1<<30 {
		return windows.INFINITE
	}
	return uint32(ms)
}

func isErrno(e error, want windows.Errno) bool {
	en, ok := e.(syscall.Errno)
	return ok && en == syscall.Errno(want)
}
