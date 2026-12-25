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
// rebuilt from that stripe's repairs or not at all. Datagrams wait to go a
// short while only: past datagramMaxAge, or with the queue full, the oldest
// are dropped, which tells a sender with congestion control of its own (QUIC)
// to slow down, as a short queue in a router would.

// ErrDatagramTooLarge is SendDatagram's for a datagram no packet can hold.
var ErrDatagramTooLarge = errors.New("stream: datagram too large for a packet")

const (
	maxDatagramsOut  = 64                    // queued to go, all streams together
	maxDatagramsIn   = 64                    // arrived and unread, each stream
	datagramMaxAge   = 50 * time.Millisecond // queued longer than this, a datagram is dropped
	datagramOverhead = 64                    // packet number, frame header and a short report beside it, at most
)

type outDatagram struct {
	s  *Stream
	b  []byte
	at time.Time
}

// MaxDatagram is the most a datagram may hold now.
func (c *Conn) MaxDatagram() int { return c.cfg.MaxPacket() - datagramOverhead }

// SendDatagram queues p to go to the peer on the stream once, in one packet.
// It returns at once; a datagram that cannot go soon enough is dropped.
func (s *Stream) SendDatagram(p []byte) error {
	c := s.c
	if len(p) > c.MaxDatagram() {
		return ErrDatagramTooLarge
	}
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
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	if len(c.dgOut) >= maxDatagramsOut {
		c.dgOut[0] = outDatagram{}
		c.dgOut = c.dgOut[1:]
		c.dgDropped++
	}
	c.dgOut = append(c.dgOut, outDatagram{s, append([]byte(nil), p...), time.Now()})
	c.dgWait.Store(true)
	c.mu.Unlock()
	c.signal()
	return nil
}

// ReadDatagram returns the next datagram the peer sent on the stream, waiting
// for one; io.EOF once the peer has closed the stream and none is left.
func (s *Stream) ReadDatagram() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if len(s.dgIn) > 0 {
			p := s.dgIn[0]
			s.dgIn[0] = nil
			s.dgIn = s.dgIn[1:]
			return p, nil
		}
		if s.finRecv {
			return nil, io.EOF
		}
		if s.err != nil {
			return nil, s.err
		}
		if s.readClosed {
			return nil, net.ErrClosed
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			return nil, os.ErrDeadlineExceeded
		}
		s.waiters++
		s.cond.Wait()
		s.waiters--
	}
}

// pushDatagram keeps a datagram that arrived, dropping the oldest unread one
// when the stream holds maxDatagramsIn.
func (s *Stream) pushDatagram(p []byte) (overrun bool) {
	s.mu.Lock()
	if !s.resetRecv && !s.resetSent && !s.readClosed {
		if len(s.dgIn) >= maxDatagramsIn {
			s.dgIn[0] = nil
			s.dgIn = s.dgIn[1:]
			overrun = true
		}
		s.dgIn = append(s.dgIn, append([]byte(nil), p...))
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
			if c.headLen+len(nb)-len(b) > maxPacket {
				// A packet with nothing else in it cannot hold it either.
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
