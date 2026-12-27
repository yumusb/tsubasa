// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package ferry

import (
	"encoding/binary"
	"net"
	"sync"

	"golang.org/x/sys/unix"
)

// Together has the system hand over in one read the datagrams of one size that came to a UDP
// socket together (UDP generic receive offload, Linux 5.0). Nothing but Datagrams may read it then.
func Together(c net.Conn) {
	if u, ok := c.(*net.UDPConn); ok {
		if rc, err := u.SyscallConn(); err == nil {
			_ = rc.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1) })
		}
	}
}

const (
	oneRead = 1 << 16 // the most that one read brings
	runMost = 64      // datagrams at once
)

type run struct {
	b   [2 * oneRead]byte
	oob [64]byte
	ps  [][]byte
}

var runs = sync.Pool{New: func() any { return &run{ps: make([][]byte, 0, runMost)} }}

// takeRun is Datagrams of a socket. It has no memory in hand while it waits.
func takeRun(u *net.UDPConn, use func(ps [][]byte)) error {
	rc, err := u.SyscallConn()
	if err != nil {
		return err
	}
	var r *run
	var failed error
	if err := rc.Read(func(fd uintptr) bool {
		r = runs.Get().(*run)
		if failed = r.fill(int(fd)); failed == unix.EAGAIN && len(r.ps) == 0 {
			runs.Put(r)
			return false // called again when something has come
		}
		return true
	}); err != nil {
		return err
	}
	use(r.ps)
	clear(r.ps)
	runs.Put(r)
	if failed == unix.EAGAIN {
		return nil // that was all there is
	}
	return failed
}

// fill reads what there is, as long as there is room for as much as a read may bring.
func (r *run) fill(fd int) error {
	r.ps = r.ps[:0]
	for left := r.b[:]; len(left) >= oneRead && len(r.ps) < runMost; {
		n, oobn, _, _, err := unix.Recvmsg(fd, left[:oneRead], r.oob[:], unix.MSG_DONTWAIT)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		size := SegmentSize(r.oob[:oobn])
		if size == 0 {
			size = max(n, 1)
		}
		for b := left[:n]; ; b = b[size:] {
			if len(b) <= size {
				r.ps = append(r.ps, b) // one of no bytes is still one
				break
			}
			r.ps = append(r.ps, b[:size:size])
		}
		left = left[n:]
	}
	return nil
}

// SegmentSize is the size of the datagrams a read holds, as its control
// messages say it: 0 when it is one alone.
func SegmentSize(oob []byte) int {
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
