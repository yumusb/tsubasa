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
	errClosed   = errors.New("faketcp: socket closed")
	errNotUp    = errors.New("faketcp: not established")
	errPortUsed = errors.New("faketcp: the port is used")
)

// Conn is a client-side fake-TCP wire: it completes a fake handshake to the server
// on Dial, then Read/Write carry tsubasa datagrams as TCP segments.
type Conn struct {
	s         *rawSock
	ep        *Endpoint
	server    netip.AddrPort
	reading   sync.Mutex
	more      []byte // datagrams of the last packet read that are still to be given out
	closeOnce sync.Once
}

// Dial brings up a fake-TCP connection from localIP:localPort to server; port 0 is one
// that is free. It retransmits the SYN until the handshake completes or timeout elapses.
func Dial(localIP netip.Addr, localPort uint16, server netip.AddrPort, isn uint32, timeout time.Duration) (WireConn, error) {
	if localIP.Is4() != server.Addr().Is4() {
		return nil, fmt.Errorf("faketcp: from %v to %v", localIP, server.Addr())
	}
	s, port, err := (*rawSock)(nil), localPort, errPortUsed
	for tries := 0; errors.Is(err, errPortUsed) && tries < 16; tries++ {
		if localPort == 0 {
			port = 49152 + mrand.N[uint16](16384) // where Windows takes a connection's from
		}
		s, err = openRawSock(localIP, port, server)
	}
	if err != nil {
		return nil, err
	}
	c := &Conn{s: s, server: server, ep: NewEndpoint(localIP, port, server.Addr(), server.Port(), isn, false)}
	for end := time.Now().Add(timeout); time.Now().Before(end); {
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
			loosen(c.ep)
			return c, nil
		case !errors.Is(err, os.ErrDeadlineExceeded):
			s.close()
			return nil, err
		}
		err = nil
	}
	s.close()
	return nil, errors.New("faketcp: handshake timed out (path may block TCP too)")
}

// next reads one packet, and is what it carried.
func (c *Conn) next() ([]byte, error) {
	seg, _, err := c.s.next()
	if err != nil || netip.AddrPortFrom(seg.srcIP, seg.srcPort) != c.server { // only our server
		return nil, err
	}
	reply, data := c.ep.take(seg)
	if reply != nil {
		_ = c.s.send(seg.srcIP, reply)
	}
	return data, nil
}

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
