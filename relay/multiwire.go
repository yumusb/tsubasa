// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/deadline"
)

// multiWire is several wires to one server used as one: each is a path of the
// session (link.OpenPaths), on a socket and so a flow of its own. A datagram
// is written to the wire its sealed header names; reads come from all of them.
//
// It sits above the obfuscation: what it is given to write is a sealed packet,
// whose header says the path, and each wire under it obfuscates for itself.
//
// Paths come and go while the session runs (set): a client that looks for
// better flows opens one more, and exchanges the flow of one that carries
// nothing for another. With one wire it is that wire: a read is the wire's
// own, with nothing between. It fans out, a reader for each wire feeding one
// queue, when a second is set.
type multiWire struct {
	paths [crypto.MaxPaths]atomic.Pointer[pathWire] // by path; [0] is the wire the handshake was made on
	looks atomic.Pointer[[]*lookFlow]               // the same, if all of them are flows that end and come back

	fanned atomic.Bool // more than one wire: reads come from in
	direct sync.Mutex  // held across a read of the one wire, while there is one

	in     chan []byte   // datagrams read, each in a buffer from multiReadPool
	failed chan error    // the first wire's read error: without it there is no session
	closed chan struct{} // closed by Close
	once   sync.Once

	deadline deadline.Deadline // of a read of in

	mu    sync.Mutex
	all   []*pathWire // every wire not yet closed, those exchanged away and still read among them
	asked []askedFlow // what the handshake went out on beside the first, for further paths (openFurther)
}

// pathWire is one wire of a multiWire.
type pathWire struct {
	w    wireConn
	to   *net.UDPAddr // where it goes, of one that the handshake went out on
	gone atomic.Bool  // closed on purpose: its reader ends without a word
}

var multiReadPool = sync.Pool{New: func() any { b := make([]byte, maxDatagram); return &b }}

// retiredFor is how long a wire exchanged for another is still read: what the
// server sent to the old flow before it heard the new one is on its way.
const retiredFor = 2 * time.Second

// newMultiWire takes over the wires. first has made the handshake; the others
// have carried nothing yet.
func newMultiWire(first wireConn, more []wireConn) *multiWire {
	m := &multiWire{
		in:     make(chan []byte, 256),
		failed: make(chan error, 1),
		closed: make(chan struct{}),
	}
	pw := &pathWire{w: first}
	m.paths[0].Store(pw)
	m.all = append(m.all, pw)
	m.noteLooks()
	for i, w := range more {
		m.set(uint8(i+1), w, nil)
	}
	return m
}

// takes is the flows in asked, which are the caller's from here on.
func (m *multiWire) takes() []askedFlow {
	m.mu.Lock()
	defer m.mu.Unlock()
	asked := m.asked
	m.asked = nil
	return asked
}

// asks is where the path goes, if the handshake went out on it beside the first; else nil.
func (m *multiWire) asks(path uint8) *net.UDPAddr {
	if pw := m.paths[path].Load(); pw != nil {
		return pw.to
	}
	return nil
}

// set makes w the wire of a path: of one more path, or in place of the wire
// the path had, which is read for retiredFor more and then closed. It reports
// false, and closes w, when the multiWire is closed. asked: see pathWire.to.
func (m *multiWire) set(path uint8, w wireConn, asked *net.UDPAddr) bool {
	pw := &pathWire{w: w, to: asked}
	m.mu.Lock()
	select {
	case <-m.closed:
		m.mu.Unlock()
		_ = w.Close()
		return false
	default:
	}
	m.all = append(m.all, pw)
	m.mu.Unlock()
	old := m.paths[path].Swap(pw)
	m.noteLooks()
	m.fan()
	go m.read(path, pw)
	if old != nil {
		time.AfterFunc(retiredFor, func() { m.drop(old) })
	}
	return true
}

func (m *multiWire) noteLooks() {
	var all []*lookFlow
	for i := range m.paths {
		if pw := m.paths[i].Load(); pw != nil {
			f, ok := pw.w.(*lookFlow)
			if !ok {
				all = nil
				break
			}
			all = append(all, f)
		}
	}
	m.looks.Store(&all)
}

// over reports whether the flow of a path has ended (lookFlow).
func (m *multiWire) over(path uint8) bool {
	pw := m.paths[path].Load()
	if pw == nil {
		return false
	}
	f, ok := pw.w.(*lookFlow)
	return ok && f.over()
}

// drop closes one wire and forgets it.
func (m *multiWire) drop(pw *pathWire) {
	pw.gone.Store(true)
	_ = pw.w.Close()
	m.mu.Lock()
	for i, x := range m.all {
		if x == pw {
			m.all = append(m.all[:i], m.all[i+1:]...)
			break
		}
	}
	m.mu.Unlock()
}

// fan turns reads over from the one wire to the queue, once. A read of the
// wire that is under way is ended (its caller sees a deadline pass, and reads
// again), so that the wire has one reader at a time.
func (m *multiWire) fan() {
	if m.fanned.Swap(true) {
		return
	}
	first := m.paths[0].Load()
	_ = first.w.SetReadDeadline(time.Now())
	m.direct.Lock()
	_ = first.w.SetReadDeadline(time.Time{})
	m.direct.Unlock()
	go m.read(0, first)
}

func (m *multiWire) read(path uint8, pw *pathWire) {
	for {
		bp := multiReadPool.Get().(*[]byte)
		n, err := pw.w.Read(*bp)
		if err != nil {
			multiReadPool.Put(bp)
			select {
			case <-m.closed:
				return
			default:
			}
			if pw.gone.Load() {
				return
			}
			if isTimeout(err) {
				// A deadline left on the wire from when it was read as itself:
				// the queue has its own.
				_ = pw.w.SetReadDeadline(time.Time{})
				continue
			}
			if path == 0 {
				// The session's first path is where it was made, and where a client
				// learns that its server has gone: its error is the wire's.
				select {
				case m.failed <- err:
				default:
				}
				return
			}
			// Another path's socket refusing is that path failing, which the link
			// sees for itself as reports stop. Not a busy loop on a dead socket.
			select {
			case <-m.closed:
				return
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		select {
		case m.in <- (*bp)[:n]:
		case <-m.closed:
			multiReadPool.Put(bp)
			return
		}
	}
}

func (m *multiWire) Read(p []byte) (int, error) {
	if !m.fanned.Load() {
		m.direct.Lock()
		if !m.fanned.Load() {
			defer m.direct.Unlock()
			return m.paths[0].Load().w.Read(p)
		}
		m.direct.Unlock()
	}
	select {
	case b := <-m.in: // one that is waiting is taken though the deadline has passed
		return m.take(p, b), nil
	default:
	}
	select {
	case b := <-m.in:
		return m.take(p, b), nil
	case err := <-m.failed:
		return 0, err
	case <-m.deadline.Passed():
		return 0, os.ErrDeadlineExceeded
	case <-m.closed:
		return 0, net.ErrClosed
	}
}

func (m *multiWire) take(p, b []byte) int {
	n := copy(p, b)
	b = b[:cap(b)]
	multiReadPool.Put(&b)
	return n
}

func (m *multiWire) pathWireFor(p []byte) *pathWire {
	pw := m.paths[0].Load()
	if len(p) >= 12 && p[0]|p[1]|p[2]|p[3] != 0 {
		if q := int(p[4] & 0x7f); q < len(m.paths) {
			if x := m.paths[q].Load(); x != nil {
				pw = x
			}
		}
	}
	return pw
}

// Write sends a sealed packet on the wire of the path in its header. Anything
// that is not one -- a handshake -- goes on the first, as does a packet for a
// path that has no wire.
func (m *multiWire) Write(p []byte) (int, error) {
	return m.pathWireFor(p).w.Write(p)
}

func (m *multiWire) SetReadDeadline(t time.Time) error {
	m.deadline.Set(t)
	if !m.fanned.Load() {
		// One wire, read as itself: the deadline is its own. (If it has just
		// fanned out, fan clears what this sets a moment later or has done.)
		return m.paths[0].Load().w.SetReadDeadline(t)
	}
	return nil
}

func (m *multiWire) Close() error {
	var err error
	m.once.Do(func() {
		m.mu.Lock()
		close(m.closed)
		all := m.all
		for _, f := range m.asked {
			_ = f.Close()
		}
		m.all, m.asked = nil, nil
		m.mu.Unlock()
		for _, pw := range all {
			pw.gone.Store(true)
			if cerr := pw.w.Close(); cerr != nil && err == nil {
				err = cerr
			}
		}
	})
	return err
}
