// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux || windows

package faketcp

import (
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net/netip"
	"os"
	"sync"
	"time"
)

// The client side of the fake-TCP wire, over the raw socket of raw_linux.go or
// raw_windows.go.

const (
	recvBufLen = 65535
	maxRun     = 64      // segments that go out in one system call
	roomToWait = 8 << 20 // bytes that wait to be read, as on a UDP wire
)

var (
	errClosed = errors.New("faketcp: socket closed")
	errNotUp  = errors.New("faketcp: not established")
)

// Conn is a client-side fake-TCP wire: it completes a fake handshake to the server
// on Dial, then Read/Write carry tsubasa datagrams as TCP segments.
type Conn struct {
	s         *rawSock
	ep        *Endpoint
	server    netip.AddrPort
	reading   sync.Mutex
	more      []byte // datagrams of the last packet read that are still to be given out
	first     uint32 // the number of the first byte that comes
	ahead     bool   // Ahead
	mtu       func() int
	again     int // how often Again was called
	rtt       time.Duration
	closeOnce sync.Once
}

// Dial brings up a fake-TCP connection from localIP:localPort to server; port 0 is one
// that is free. mtu says how long a packet may be on the way there as it is asked, and 0 where
// that is not known; nil is never. It retransmits the SYN until the handshake completes or timeout elapses.
func Dial(localIP netip.Addr, localPort uint16, server netip.AddrPort, mtu func() int, isn uint32, timeout time.Duration) (WireConn, error) {
	if localIP.Is4() != server.Addr().Is4() {
		return nil, fmt.Errorf("faketcp: from %v to %v", localIP, server.Addr())
	}
	s, port, err := (*rawSock)(nil), localPort, ErrPortUsed
	for tries := 0; errors.Is(err, ErrPortUsed) && tries < 16; tries++ {
		if localPort == 0 {
			port = 49152 + mrand.N[uint16](16384) // where Windows takes a connection's from
		}
		s, err = openRawSock(localIP, port, server)
	}
	if err != nil {
		return nil, err
	}
	c := &Conn{s: s, server: server, mtu: mtu, ep: NewEndpoint(localIP, port, server.Addr(), server.Port(), isn)}
	c.ep.mss = c.takes()
	c.ep.most = c.ep.mss
	for end := time.Now().Add(timeout); time.Now().Before(end); {
		sent := time.Now()
		if syn := c.ep.Open(); syn != nil {
			_ = s.send(server.Addr(), syn)
		}
		_ = s.setReadDeadline(time.Now().Add(300 * time.Millisecond)) // then it was lost, or its answer
		for !c.ep.Established() && err == nil {
			_, err = c.next()
		}
		switch {
		case err == nil:
			_ = s.setReadDeadline(time.Time{})
			c.first, c.rtt = c.ep.rcvSeq, time.Since(sent)
			loosen(c.ep)
			return c, nil
		case !errors.Is(err, os.ErrDeadlineExceeded):
			s.close()
			return nil, err
		}
		err = nil
	}
	s.close()
	if c.ep.refused() {
		return nil, errors.New("faketcp: nobody listens there for TCP")
	}
	return nil, errors.New("faketcp: handshake timed out (path may block TCP too)")
}

// next reads one packet, and is what it carried.
func (c *Conn) next() ([]byte, error) {
	seg, _, err := c.s.next()
	if err != nil {
		return nil, err
	}
	return c.take(seg), nil
}

func (c *Conn) take(seg segment) []byte {
	if netip.AddrPortFrom(seg.srcIP, seg.srcPort) != c.server { // only our server
		return nil
	}
	reply, data := c.ep.take(seg)
	if reply != nil {
		_ = c.s.send(seg.srcIP, reply)
	}
	if len(data) > 0 {
		c.ahead = seg.seq != c.first
	}
	return data
}

// takes is as much as a segment may carry on the way there, by what the system knows of it now.
func (c *Conn) takes() uint32 {
	n := 1500
	if c.mtu != nil {
		if mtu := c.mtu(); mtu >= 576 { // or it is none
			n = min(n, mtu)
		}
	}
	return mssIn(n, c.server.Addr())
}

// Ahead says that what was read last is not what the other end said first, which is lost, or on its way still.
func (c *Conn) Ahead() bool { return c.ahead }

// MTU is how long a packet may be on the way there by what the two ends have said, and a router between them that makes them
// say less.
func (c *Conn) MTU() int { return 1500 - int(mssTo(c.server.Addr())) + int(c.ep.most) }

// RTT is how long the answer to the SYN took.
func (c *Conn) RTT() time.Duration { return c.rtt }

func (c *Conn) Write(b []byte) (int, error) {
	if len(b) > MaxPayload {
		return 0, fmt.Errorf("faketcp: datagram %d exceeds max payload %d", len(b), MaxPayload)
	}
	one := [1][]byte{b}
	if err := c.s.sendRun(c.ep, one[:], false); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Say sends the bytes of a stream as a system's TCP does (Endpoint.stream): each of data is no datagram, but begins a
// segment. The other end has to read them so.
func (c *Conn) Say(data [][]byte) error {
	for _, d := range data {
		if err := c.s.sendAll(c.server.Addr(), c.ep.say(d)); err != nil {
			return err
		}
	}
	return nil
}

// Again sends what was said first once more, with the numbers that it had, as a stack sends what is lost: in the same
// segments, which go with those that have come, unless a router has said that they are too long. After the first time it goes
// in shorter ones as well.
func (c *Conn) Again(data [][]byte) error {
	c.ep.most = min(c.ep.most, c.takes())
	err := c.s.sendAgain(c.ep, c.ep.synSeq+1, data, c.ep.most)
	if c.again++; c.again > 1 && err == nil {
		err = c.s.sendAgain(c.ep, c.ep.synSeq+1, data, againMost)
	}
	return err
}

func (s *rawSock) sendAgain(e *Endpoint, seq uint32, data [][]byte, most uint32) error {
	for _, d := range data {
		if err := s.sendAll(e.remoteIP, e.again(seq, d, most)); err != nil {
			return err
		}
		seq += uint32(len(d))
	}
	return nil
}

func (s *rawSock) sendAll(to netip.Addr, pkts [][]byte) error {
	if pkts == nil {
		return errNotUp
	}
	for _, p := range pkts {
		if err := s.send(to, p); err != nil {
			return err
		}
	}
	return nil
}

// Arrived takes in what has come of an answer behind the segment that was read, of which nothing is needed, and acknowledges
// all of it before anything else goes, as a system does. It waits for nothing.
func (c *Conn) Arrived() {
	c.reading.Lock()
	defer c.reading.Unlock()
	for {
		seg, ok := c.s.ready()
		if !ok {
			break
		}
		c.take(seg)
	}
	if ack := c.ep.acks(c.first); ack != nil {
		_ = c.s.send(c.server.Addr(), ack)
	}
}

func (c *Conn) Read(b []byte) (n int, err error) {
	c.reading.Lock()
	defer c.reading.Unlock()
	for len(c.more) == 0 {
		if c.more, err = c.next(); err != nil {
			return 0, err
		}
	}
	d, more := cut(c.more)
	c.more = more
	return copy(b, d), nil
}

func (c *Conn) SetReadDeadline(t time.Time) error { return c.s.setReadDeadline(t) }

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		if rst := c.ep.Reset(); rst != nil {
			_ = c.s.send(c.server.Addr(), rst)
		}
		c.s.close()
	})
	return nil
}
