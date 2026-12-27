// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"time"
	"weak"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
)

// Stream is one reliable, ordered byte stream of a Conn, both ways. It
// satisfies net.Conn (only read deadlines are honoured) and has CloseWrite for
// half-close.
type Stream struct {
	c     *Conn
	id    uint64
	local bool // this end opened it

	mu      sync.Mutex
	cond    *sync.Cond
	waiters int // goroutines currently blocked in cond.Wait()

	addr     string // where the opener asked to go
	accepted bool

	// Sending: sendQ holds the bytes written and not yet sent, from offset
	// sendNext on. What has gone is not kept here: no byte is sent twice, and
	// the packets it went in are kept by their stripes until the far end has
	// them. unacked counts the bytes gone and not yet known to be there.
	sendQ       byteQueue
	sendNext    uint64
	lately      uint64 // bytes sent, halved for each round trip since: the sending loop's own (Conn.ready)
	answer      uint64 // bytes sent since the far end last said something on it, less what a sixteenth of the path takes meanwhile (Conn.waited)
	unacked     uint64
	writeClosed bool
	finSent     bool
	finAcked    bool
	fed         bool // the turn under way took bytes from it (Conn.fed)
	peerMax     uint64
	peerTold    bool   // the peer has said how far this stream may go (fMaxData), not only where streams begin
	heardAt     uint64 // sendNext when the peer last said it (sendLimit)
	openSent    bool
	openAcked   bool

	// Receiving: readQ holds bytes in order not yet read; segs, bytes that
	// arrived ahead of a gap.
	readQ      byteQueue
	readClosed bool
	consumed   uint64
	recvNext   uint64
	recvHigh   uint64
	receiveCap uint64 // under mu, copied from the connection loop
	recvMax    uint64
	// What the reader had read when this end last said how far the peer may
	// send, and how far it reads before it says so again (queueWindowUpdates).
	said, step uint64
	// What the reader takes: the most it has read in one round trip, halved
	// for each round trip since, and what it had read, and when, as the
	// round trip now being counted began (readerPace).
	pace       uint64
	took       uint64
	tookAt     time.Time
	segs       []segment // by offset
	finRecv    bool
	recvFinOff uint64

	resetSent, resetRecv, resetAcked bool
	wantReset                        bool
	cut                              bool // and it goes behind what was written (Cut)
	stopped                          bool // closed here, and the far end still sends: it is reset, behind what was written and the end of it
	resetCode                        byte
	err                              error
	readDeadline                     time.Time
	deadlineTimer                    *time.Timer

	dgIn   [][]byte // datagrams arrived and unread (datagram.go)
	dgHeld int      // their bytes
	dgRead bool     // somebody has asked for one
}

// newStream is called with the connection's mu held.
func newStream(c *Conn, id uint64, addr string, local bool) *Stream {
	s := &Stream{c: c, id: id, addr: addr, local: local,
		peerMax: c.peerWindow, recvMax: c.cfg.StreamWindow, receiveCap: c.credit.limit,
		step: max(c.cfg.ConnWindow/creditStep, 1)}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *Stream) wakeLocked() {
	if s.waiters > 0 {
		s.cond.Broadcast()
	}
}

// Addr is where the stream's opener asked to go.
func (s *Stream) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// ID is the stream's number within its connection, which Conn is.
func (s *Stream) ID() uint64  { return s.id }
func (s *Stream) Conn() *Conn { return s.c }

// Fresh says that nothing has been read of the stream here, nor written to it.
func (s *Stream) Fresh() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.local && s.err == nil && s.consumed == 0 && s.finOff() == 0 && !s.writeClosed && !s.readClosed
}

// Over says that whoever used the stream here is done with it: what is left of it goes by
// itself.
func (s *Stream) Over() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err == nil && s.writeClosed && s.readClosed
}

// Write queues p, blocking while the stream already holds as much unsent as
// the send buffer allows.
func (s *Stream) Write(p []byte) (int, error) {
	n := 0
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(p) > 0 {
		halted := s.c.halted.Load()
		for s.err == nil && !s.writeClosed && s.sendQ.len() >= s.c.cfg.SendBuffer && !halted {
			s.waiters++
			s.cond.Wait()
			s.waiters--
			halted = s.c.halted.Load()
		}
		if s.err != nil {
			return n, s.err
		}
		if s.writeClosed {
			return n, net.ErrClosed
		}
		take := s.c.cfg.SendBuffer - s.sendQ.len()
		if take > len(p) || halted { // all of it: whoever writes is to stop
			take = len(p)
		}
		had := s.sendQ.len()
		s.sendQ.push(p[:take])
		s.c.cfg.Carried.Add(uint64(take))
		p = p[take:]
		n += take
		if had == 0 {
			// The loop may be asleep for want of anything to send. With bytes
			// waiting already it knows it has them, and its timer or what
			// arrives brings it back.
			s.c.signal()
		}
	}
	return n, nil
}

// Read reads what has arrived in order; io.EOF once the peer's FIN is reached.
func (s *Stream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.waitRead(); err != nil {
		return 0, err
	}
	n := s.readQ.read(p)
	if !s.resetRecv && !s.resetSent { // a reset stream's was counted when it was reset
		s.consumed += uint64(n)
	}
	if s.tellDue() {
		s.c.signal() // time to let the peer send more
	}
	return n, nil
}

// WaitRead returns, true, once a Read would not wait (ferry.Waiter).
func (s *Stream) WaitRead() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.waitRead()
	return true
}

// waitRead waits until there is something to read, or returns why there will be nothing.
func (s *Stream) waitRead() error {
	if s.c.halted.Load() {
		return ErrHalted
	}
	for s.readQ.len() == 0 {
		switch {
		case s.c.halted.Load():
			return ErrHalted
		case s.finRecv && s.recvNext >= s.recvFinOff:
			return io.EOF
		case s.err != nil:
			return s.err
		case s.readClosed:
			return net.ErrClosed
		case !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline):
			return os.ErrDeadlineExceeded
		}
		s.waiters++
		s.cond.Wait()
		s.waiters--
	}
	return nil
}

// CloseWrite sends FIN after what has been written.
func (s *Stream) CloseWrite() error {
	s.mu.Lock()
	s.writeClosed = true
	s.wakeLocked()
	s.mu.Unlock()
	s.c.signal()
	return nil
}

// Close ends both directions: FIN after what has been written, and whatever
// still arrives is acknowledged and dropped.
func (s *Stream) Close() error {
	s.mu.Lock()
	s.writeClosed = true
	s.readClosed = true
	if !s.resetRecv && !s.resetSent {
		s.consumed += uint64(s.readQ.len())
	}
	s.readQ.reset()
	s.wakeLocked()
	s.mu.Unlock()
	s.c.signal()
	return nil
}

// Reset aborts the stream both ways; the peer's end fails with ErrReset.
func (s *Stream) Reset(code byte) {
	s.mu.Lock()
	if !s.resetSent && !s.resetRecv {
		s.wantReset, s.resetCode = true, code
	}
	if s.err == nil {
		s.err = ErrReset
	}
	s.wakeLocked()
	s.mu.Unlock()
	s.c.signal()
}

// Cut ends the stream as a connection ends that fails (ferry.Cut): the far end has what was
// written before, and then the reset. Only what it has no room for is not waited for.
func (s *Stream) Cut() {
	s.mu.Lock()
	if !s.resetSent && !s.resetRecv && !s.wantReset {
		s.cut, s.resetCode = true, resetEnded
	}
	if s.err == nil {
		s.err = ErrReset
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	s.c.signal()
}

func (s *Stream) fail(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.wakeLocked()
	s.mu.Unlock()
}

// SetReadDeadline makes Read give up at t (zero: never).
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readDeadline = t
	if s.deadlineTimer != nil {
		s.deadlineTimer.Stop()
		s.deadlineTimer = nil
	}
	if !t.IsZero() {
		// Held by it, a stream nobody waits on any more, and all its connection, stayed
		// until the timer went off, and stopped as well: the runtime keeps those for a while.
		w := weak.Make(s)
		s.deadlineTimer = time.AfterFunc(time.Until(t), func() {
			if s := w.Value(); s != nil {
				s.mu.Lock()
				s.wakeLocked()
				s.mu.Unlock()
			}
		})
	}
	return nil
}

// SetDeadline sets the read deadline (writes are not bounded in time).
func (s *Stream) SetDeadline(t time.Time) error { return s.SetReadDeadline(t) }

// SetWriteDeadline is accepted and ignored.
func (s *Stream) SetWriteDeadline(time.Time) error { return nil }

type streamAddr string

func (a streamAddr) Network() string { return "tsubasa-stream" }
func (a streamAddr) String() string  { return string(a) }

func (s *Stream) LocalAddr() net.Addr  { return streamAddr("local") }
func (s *Stream) RemoteAddr() net.Addr { return streamAddr(s.Addr()) }

// The helpers below are for the connection's goroutine; the caller holds s.mu.

func (s *Stream) finQueued() bool { return s.writeClosed && !s.cut }

func (s *Stream) finOff() uint64 { return s.sendNext + uint64(s.sendQ.len()) }

// hasSendable: left is what the connection's credit has unspent.
func (s *Stream) hasSendable(left uint64) bool {
	if s.resetSent || s.resetRecv || s.wantReset {
		return false
	}
	if s.local && !s.openSent {
		return true
	}
	if s.sendNext < s.finOff() && s.sendNext < s.sendLimit(left) {
		return true
	}
	return s.finQueued() && !s.finSent && s.sendNext == s.finOff()
}

// sendLimit is how far the stream may be sent, left being what the
// connection's credit has unspent: as far as the peer lets it, and since
// the peer last said so, no more than a quarter of what the other streams
// leave. A peer speaks of a stream as its reader reads, and of one nobody
// reads says nothing; what was let through for it stands, as the peer
// cannot take it back. Each such stream, opened and never read or read
// and then paused, takes a quarter of what is left at the most, and
// however many there are the rest are still sent to.
func (s *Stream) sendLimit(left uint64) uint64 {
	return min(s.peerMax, s.sendNext+left, s.heardAt+(left+s.sendNext-s.heardAt)/4)
}

// takeBytes appends the next n bytes to send to b and lets go of them: they
// are the packet's now. A writer waiting for room is woken when the turn
// ends (Conn.wakeWriters).
func (s *Stream) takeBytes(b []byte, n uint64) []byte {
	b = s.sendQ.appendAt(b, 0, int(n))
	s.sendQ.discard(int(n))
	s.sendQ.ahead(int(n)) // the next packet takes as much
	s.sendNext += n
	s.unacked += n
	if !s.fed {
		s.fed = true
		s.c.fed = append(s.c.fed, s)
	}
	return b
}

func (s *Stream) consumedTotal() uint64 { return s.consumed }

// writeOffLocked takes all that has arrived of a stream that is reset as read,
// for the connection's window, and drops what waited behind a gap.
func (s *Stream) writeOffLocked() {
	s.consumed = max(s.consumed, s.recvHigh)
	s.segs = nil
}

// recvLimit is how far the peer may send: the stream's window beyond what
// the application has read, and beyond that what has arrived ahead of a
// hole.
//
// The window is there for the application's pace: one that reads slowly
// holds the sender back. Bytes that arrived behind a hole are not the
// application's to read yet -- the path lost what goes before them -- and
// charged to the window they closed it on a reader that kept up: on a path
// of 100 Mbit/s and 160 ms losing a tenth, some 2 MB wait so at any moment
// and 6 at times, of a window of 8 that is renewed by halves; the sender
// stood idle a third of the time. They are bounded by the connection's
// window, which counts everything.
func (s *Stream) recvLimit() uint64 { return s.kept() + s.window() }

// kept is how far the reader has kept up: what it has read, and what has
// arrived ahead of a hole, which it cannot read yet. A reader the path keeps
// waiting has not stopped, neither for its pace nor for what the peer is
// told. (By what was read alone, a sender with 14 MB of the connection's
// credit left stood idle for the round trip in which a hole was filled.) One that has
// a step unread ahead of the hole is not kept waiting by it. (Streams nobody read were
// spoken of again with each packet lost, and took all of the connection's window.)
func (s *Stream) kept() uint64 {
	if s.recvNext-s.consumed >= max(s.step, 1) {
		return s.consumed
	}
	return s.consumed + (s.recvHigh - s.recvNext)
}

// tellDue says whether the peer is to be told again how far it may send.
func (s *Stream) tellDue() bool {
	return s.recvLimit() >= s.recvMax+s.window()/windowStep || s.kept() >= s.said+s.step
}

// window is how far ahead of its reader the stream lets the peer send: four times what the reader
// takes in a round trip, and a step more, for the news goes a step at a time. A sender lets twice
// the path's worth be on its way and as much again while the news of what was read travels back,
// and a reader takes what arrives in bursts. So a reader that takes all that arrives has the
// window grow as fast as a sender can speed up, and one that stops is owed no more than that. (A
// constant window let four streams that nobody read hold all of the connection's.)
//
// It is never less than a first flight, so that a reader that begins again is sent to again, and
// never more than half the connection's (streamTop). A stream is begun with a quarter, and what
// was let through before the pace was known stands.
func (s *Stream) window() uint64 {
	if s.tookAt.IsZero() {
		return s.c.cfg.StreamWindow // no round trip of reading counted yet
	}
	w := 4 * s.pace
	w += w / (windowStep - 1)
	top := s.c.cfg.streamTop
	if s.receiveCap != 0 {
		top = min(top, s.receiveCap)
	}
	return min(max(w, uint64(cc.FirstWindow*s.c.cfg.MaxPacket())), top)
}

// readerPace counts what the reader took in the round trip just over, if
// one is over.
func (s *Stream) readerPace(now time.Time, rtt time.Duration) {
	if rtt <= 0 {
		return // no round trip known: the window stays as it is set
	}
	if s.tookAt.IsZero() {
		// The pace that the window it was begun with is right for.
		s.pace, s.took, s.tookAt = s.c.cfg.StreamWindow*(windowStep-1)/(4*windowStep), s.kept(), now
		return
	}
	trips := uint64(now.Sub(s.tookAt) / rtt)
	if trips == 0 {
		return
	}
	took := max(s.kept(), s.took) // less for a moment, when a hole has been filled and is not read yet
	s.pace = max((took-s.took)/trips, s.pace>>min(trips, 63))
	s.took, s.tookAt = took, now
}

// segment is bytes that arrived ahead of a gap, kept until the gap fills.
type segment struct {
	off uint64
	b   []byte
}

// keepSegment keeps a copy of data at off, in order of offset: the longest
// copy of what starts at an offset.
func (s *Stream) keepSegment(off uint64, data []byte, spare *buffers) {
	i := sort.Search(len(s.segs), func(i int) bool { return s.segs[i].off >= off })
	if i < len(s.segs) && s.segs[i].off == off {
		if len(s.segs[i].b) < len(data) {
			s.segs[i].b = append(segmentRoom(len(data), spare), data...)
		}
		return
	}
	s.segs = append(s.segs, segment{})
	copy(s.segs[i+1:], s.segs[i:])
	s.segs[i] = segment{off, append(segmentRoom(len(data), spare), data...)}
}

// wholeBuffer is how long a segment is to be given a packet's buffer: many
// shorter ones would hold many times their length.
const wholeBuffer = 1024

func segmentRoom(n int, spare *buffers) []byte {
	if n < wholeBuffer {
		return nil
	}
	return spare.get(n)
}

// deliverLocked appends bytes that continue the stream in order.
func (s *Stream) deliverLocked(b []byte) {
	if s.readClosed {
		s.consumed += uint64(len(b))
	} else {
		s.readQ.push(b)
	}
	s.recvNext += uint64(len(b))
	s.c.cfg.Carried.Add(uint64(len(b)))
}

// finished: nothing more will go either way.
func (s *Stream) finished() bool {
	if s.resetRecv || (s.resetSent && s.resetAcked) {
		return true
	}
	sendDone := s.writeClosed && s.finAcked && s.sendQ.len() == 0 && s.unacked == 0
	recvDone := s.finRecv && s.recvNext >= s.recvFinOff && (s.readClosed || s.readQ.len() == 0)
	return sendDone && recvDone
}
