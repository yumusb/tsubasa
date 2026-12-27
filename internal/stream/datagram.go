// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"errors"
	"io"
	"net"
	"os"
	"time"
)

// Datagrams go on a stream as RFC 9221's do on a QUIC connection, and as
// RFC 9298 carries UDP: the stream is opened to "udp:host:port" -- its far end
// keeps a UDP socket to there -- and what goes between them is datagrams on
// it. A datagram goes in one packet, which the connection's rate control
// counts as any other: the datagrams and the streams share the path rather
// than fight over it. One that is lost is rebuilt from repairs, or asked for
// while it is of use (brief.go); to a peer that does not read stripes of
// datagrams it goes once, in a stripe with whatever else goes, and is
// rebuilt from that stripe's repairs or not at all. (All of that where the
// tunnel does not carry it as a packet of its own, which is better:
// Config.Datagrams.) Datagrams wait to go a
// short while only: past datagramMaxAge, or with the queue full, the oldest
// are dropped, which tells a sender with congestion control of its own (QUIC)
// to slow down, as a short queue in a router would.

// ErrDatagramTooLarge is SendDatagram's for a datagram no packet can hold.
var ErrDatagramTooLarge = errors.New("stream: datagram too large for a packet")

const (
	maxDatagramsOut  = 64                    // queued to go, all streams together
	maxDatagramsIn   = 4 << 20               // bytes arrived and unread, each stream: as much as a socket has room for
	maxDatagramsYet  = 128 << 10             // and before anybody has asked for one
	datagramMaxAge   = 50 * time.Millisecond // queued longer than this, a datagram is dropped
	datagramOverhead = 64                    // packet number, frame header and a short report beside it, at most
)

type outDatagram struct {
	s  *Stream
	b  []byte
	at time.Time
}

// MaxDatagram is the most a datagram may hold: as much whether or not the tunnel has a report
// to go behind a packet, for who sends them has found out how long they may be.
func (c *Conn) MaxDatagram() int { return c.cfg.MaxPacket() - datagramOverhead }

// MaxDatagram is Conn.MaxDatagram of the stream's.
func (s *Stream) MaxDatagram() int { return s.c.MaxDatagram() }

// SendDatagram queues p to go to the peer on the stream once, in one packet.
// It returns at once; a datagram that cannot go soon enough is dropped.
func (s *Stream) SendDatagram(p []byte) error { return s.SendDatagrams([][]byte{p}) }

// SendDatagrams is SendDatagram of several. Of those too long for a packet it says so, and
// sends the rest.
func (s *Stream) SendDatagrams(ps [][]byte) error {
	c := s.c
	s.mu.Lock()
	err := s.err
	gone := s.resetSent || s.resetRecv || s.writeClosed
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if gone {
		return net.ErrClosed
	}
	if c.cfg.Datagrams != nil && c.cfg.Datagrams(s.id, ps) {
		c.mu.Lock()
		c.dgSent += uint64(len(ps))
		c.mu.Unlock()
		return nil
	}
	most := c.MaxDatagram()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	for _, p := range ps {
		if len(p) > most {
			err = ErrDatagramTooLarge
			continue
		}
		if len(c.dgOut) >= maxDatagramsOut {
			c.dgOut[0] = outDatagram{}
			c.dgOut = c.dgOut[1:]
			c.dgDropped++
		}
		c.dgOut = append(c.dgOut, outDatagram{s, append([]byte(nil), p...), time.Now()})
		c.dgWait.Store(true)
	}
	c.mu.Unlock()
	c.signal()
	return err
}

// Datagram takes a datagram of the stream so numbered, that came by itself (Config.Datagrams) or in
// a packet of the connection's. It may be there before the stream is opened. p is the connection's
// from here on.
func (c *Conn) Datagram(stream uint64, p []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, _ := c.peerStreamLocked(stream); s != nil {
		if c.dgRecv++; s.pushDatagram(p) {
			c.dgOverrun++
		}
	}
}

// ReadDatagram returns the next datagram the peer sent on the stream, waiting
// for one; io.EOF once the peer has closed the stream and none is left.
func (s *Stream) ReadDatagram() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dgRead = true
	if err := s.waitDatagram(); err != nil {
		return nil, err
	}
	return s.nextDatagram(), nil
}

// WaitDatagram returns once a ReadDatagram would not wait.
func (s *Stream) WaitDatagram() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.waitDatagram()
}

// waitDatagram waits until there is one, or an error in the place of any more (mu).
func (s *Stream) waitDatagram() error {
	if s.c.halted.Load() {
		return ErrHalted
	}
	for len(s.dgIn) == 0 {
		switch {
		case s.c.halted.Load():
			return ErrHalted
		case s.finRecv:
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

// nextDatagram takes the oldest unread one. The caller holds s.mu.
func (s *Stream) nextDatagram() (p []byte) {
	p, s.dgIn[0] = s.dgIn[0], nil
	s.dgIn = s.dgIn[1:]
	s.dgHeld -= len(p)
	return p
}

// pushDatagram keeps a datagram that arrived, dropping the oldest unread ones
// when the stream holds as many as it may.
func (s *Stream) pushDatagram(p []byte) (overrun bool) {
	s.mu.Lock()
	if !s.resetRecv && !s.resetSent && !s.readClosed {
		most := maxDatagramsYet
		if s.dgRead {
			most = maxDatagramsIn
		}
		s.dgIn = append(s.dgIn, p)
		for s.dgHeld += len(p); s.dgHeld > most; overrun = true {
			s.nextDatagram()
		}
		s.wakeLocked()
	}
	s.mu.Unlock()
	return overrun
}

// datagramHead is the room the oldest queued datagram takes in a packet, 0
// with none queued. The caller does not hold c.mu.
func (c *Conn) datagramHead() int {
	if !c.dgWait.Load() {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.dgOut) == 0 {
		return 0
	}
	d := c.dgOut[0]
	return 1 + uvLen(d.s.id) + uvLen(uint64(len(d.b))) + len(d.b)
}

// uvLen is how many bytes putUv writes for v.
func uvLen(v uint64) int {
	n := 1
	for ; v >= 0x80; v >>= 7 {
		n++
	}
	return n
}

// fillDatagrams puts queued datagrams in the packet being built, oldest first,
// dropping those too old to be of use and any no packet can hold. The caller
// does not hold c.mu.
func (c *Conn) fillDatagrams(b []byte, maxPacket int, frames []sentFrame) ([]byte, []sentFrame) {
	if !c.dgWait.Load() {
		return b, frames // every packet built comes by here
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for len(c.dgOut) > 0 {
		d := c.dgOut[0]
		if now.Sub(d.at) > datagramMaxAge {
			c.crowded = now
			c.dgOut[0] = outDatagram{}
			c.dgOut = c.dgOut[1:]
			c.dgDropped++
			continue
		}
		nb := appendDatagram(b, d.s.id, d.b)
		if len(nb) > maxPacket {
			if c.headLen+len(nb)-len(b) > maxPacket+c.left {
				// A packet with nothing else in it, nor behind it, cannot hold it either.
				c.dgOut[0] = outDatagram{}
				c.dgOut = c.dgOut[1:]
				c.dgDropped++
				continue
			}
			break // the next packet
		}
		b = nb
		if now.Sub(d.at) > briefSpan {
			c.crowded = now
		}
		frames = append(frames, sentFrame{typ: fDatagram, id: d.s.id})
		c.dgOut[0] = outDatagram{}
		c.dgOut = c.dgOut[1:]
		c.dgSent++
		c.newData = true
	}
	c.dgWait.Store(len(c.dgOut) > 0)
	return b, frames
}
