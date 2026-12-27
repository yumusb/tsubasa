// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"errors"
	mrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/link"
)

// A lookFlow is the flow of one path of a client's session under the QUIC look (rest.go). Once
// nothing has crossed it for flowOver it is over, and what is to go out next opens another.
type lookFlow struct {
	cfg  Config
	to   *net.UDPAddr
	link *link.Link
	path uint8

	cur     atomic.Pointer[lookConn]
	last    atomic.Int64 // when something last crossed it, unix nanoseconds; 0: it is over
	born    atomic.Int64 // when it was opened
	waiting atomic.Bool  // it has said its hello, and has no answer yet

	mu       sync.Mutex
	deadline time.Time // for reads
	closed   bool
}

// lookConn is one connection of a lookFlow.
type lookConn struct {
	shapedWire
	hello *mimic.ClientHandshake // while it has no answer
	tries int                    // how often it was sent again
	held  [][]byte               // too long to go behind a hello
}

// hello is the look's handshake for a new session, or for a further path of one, and its flight.
func (c Config) hello(path *crypto.PathJoin, returns bool) (*mimic.ClientHandshake, [][]byte, error) {
	if c.LookName == "" {
		return nil, nil, errors.New("relay: the QUIC look needs a server name to ask for (LookName)")
	}
	tmpl, err := mimic.ChromeQUIC()
	if err != nil {
		return nil, nil, err
	}
	caps := c.announced(crypto.Capabilities)
	if !c.Rests {
		caps &^= crypto.CapBack
	}
	rng := mrand.New(mrand.NewPCG(mrand.Uint64(), mrand.Uint64()))
	return tmpl.Open(mimic.Opening{PSK: c.PSK, ServerName: c.LookName, QUICParams: mimic.ChromeTransportParams(rng), Shape: mimic.DefaultShape,
		Rand: rng, Caps: caps, Path: path, Returns: returns, OneKey: c.oneKey})
}

// lookFlow is the flow of path of l's session to a server that knows one come back
// (crypto.CapBack): wc, on which the session was made, or with wc nil one that opens now.
func (c Config) lookFlow(wc wireConn, to *net.UDPAddr, l *link.Link, path uint8) (*lookFlow, error) {
	c.oneKey = !l.PeerAnnounced(crypto.CapTwoKeys)
	f := &lookFlow{cfg: c, to: to, link: l, path: path}
	if wc == nil {
		return f, f.begin()
	}
	f.cur.Store(&lookConn{shapedWire: shapedWire{whole(wc), c.shaper(nil, l.Has(crypto.Cap312))}})
	f.last.Store(time.Now().UnixNano())
	f.born.Store(f.last.Load())
	return f, nil
}

func grouped(wc wireConn) wireConn {
	if udp, ok := wc.(sock); ok {
		return coalesced(udp)
	}
	return wc
}

// whole is wc for a session that is made, or that opens with nothing long.
func whole(wc wireConn) wireConn {
	if udp, ok := wc.(sock); ok {
		uncut(udp.UDPConn, true) // over IPv4 it is so already (dialWire)
	}
	return grouped(wc)
}

func writeAll(wc wireConn, ds [][]byte) error {
	for _, d := range ds {
		if _, err := wc.Write(d); err != nil {
			return err
		}
	}
	return nil
}

// left is how long the flow has if nothing crosses it. The clock is the wall's, which runs on while
// the machine sleeps; put back, it ends the flow.
func (f *lookFlow) left() time.Duration {
	last := f.last.Load() // before the clock: another may note a crossing just now
	silent := time.Duration(time.Now().UnixNano() - last)
	if silent < -time.Second {
		return 0
	}
	return flowOver - silent
}

// over reports whether nothing goes on the flow any more.
func (f *lookFlow) over() bool { return f.left() <= 0 }

// crossed notes that something has just crossed the flow, and reports whether it was not over.
func (f *lookFlow) crossed() bool {
	if f.over() {
		return false
	}
	f.last.Store(time.Now().UnixNano())
	return true
}

// end has the next that goes out open another flow.
func (f *lookFlow) end() { f.last.Store(0) }

// begin opens a flow, in the place of the one there was. Caller holds f.mu, or nobody else has f.
func (f *lookFlow) begin() error {
	wc, err := f.cfg.dialWire(f.to)
	if err != nil {
		return err
	}
	c := &lookConn{shapedWire: shapedWire{c: grouped(wc)}}
	hello, flight, err := f.cfg.hello(&crypto.PathJoin{SID: f.link.ID(), Path: f.path, Back: true}, true)
	if err == nil {
		c.hello, c.s = hello, hello.Shaper()
		if f.link.Has(crypto.Cap312) {
			c.s = shorter(c.s)
		}
		_ = wc.SetReadDeadline(f.deadline)
		err = writeAll(wc, flight)
	}
	if err != nil {
		_ = wc.Close()
		return err
	}
	if was := f.cur.Swap(c); was != nil {
		_ = was.Close()
	}
	f.waiting.Store(true)
	f.born.Store(time.Now().UnixNano())
	f.last.Store(time.Now().UnixNano())
	f.sendAgain(c)
	if f.cfg.back != nil {
		f.cfg.back()
	}
	return nil
}

// sendAgain sends c's flight again when it has had no answer in time, a few times; without one
// c carries the path all the same.
func (f *lookFlow) sendAgain(c *lookConn) {
	time.AfterFunc(lookResend<<c.tries, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.closed || f.cur.Load() != c || c.hello == nil {
			return
		}
		if c.tries++; c.tries > 3 {
			f.answered(c)
			return
		}
		if flight, err := c.hello.Resend(); err == nil {
			_ = writeAll(c.c, flight)
		}
		f.sendAgain(c)
	})
}

// answered has what goes out on c from here on go as on a connection made. Caller holds f.mu.
func (f *lookFlow) answered(c *lookConn) {
	c.hello = nil
	f.waiting.Store(false)
	for _, p := range c.held {
		_, _ = c.Write(p)
	}
	c.held = nil
}

// hear takes a datagram of the server's handshake.
func (f *lookFlow) hear(c *lookConn, d []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c.hello == nil {
		return
	}
	sess, err := c.hello.Receive(d)
	if sess == nil && err == nil {
		return
	}
	if second, err := c.hello.SecondFlight(); err == nil {
		_ = writeAll(c.c, second)
	}
	gone := err != nil || c.hello.Gone()
	f.answered(c)
	if gone && f.cfg.gone != nil {
		go f.cfg.gone(f.link)
	}
}

// comeBack opens another flow, and says on it first how things stand, as a browser says how it is
// set. Caller holds f.mu.
func (f *lookFlow) comeBack() error {
	if err := f.begin(); err != nil {
		return err
	}
	f.link.PathBack(f.path)
	return f.put(f.link.KeepaliveOn(f.path))
}

// wake is comeBack if the flow is over.
func (f *lookFlow) wake() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed && f.over() {
		_ = f.comeBack()
	}
}

func (f *lookFlow) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, net.ErrClosed
	}
	if !f.crossed() {
		if err := f.comeBack(); err != nil {
			return 0, err
		}
	}
	if err := f.put(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// maxHeld is how many datagrams wait for the answer to a hello.
const maxHeld = 64

func (f *lookFlow) put(p []byte) (err error) {
	switch c := f.cur.Load(); {
	case c.hello == nil:
		_, err = c.Write(p)
	case len(p)+mimic.DataOverheadClient+mimic.EarlyOverhead <= mimic.DefaultShape.Datagram:
		_, err = c.c.Write(c.hello.Early(c.s.(*mimic.DataShaper), p))
	case len(c.held) < maxHeld:
		c.held = append(c.held, bytes.Clone(p))
	}
	return err
}

func (f *lookFlow) Read(p []byte) (int, error) {
	for {
		c := f.cur.Load()
		n, err := c.c.Read(p)
		if err != nil {
			f.mu.Lock()
			next := !f.closed && f.cur.Load() != c
			f.mu.Unlock()
			if next {
				continue
			}
			return 0, err
		}
		f.crossed()
		if n > 0 && p[0]&0x80 != 0 {
			f.hear(c, p[:n])
			continue
		}
		if inner, err := c.s.UnwrapIn(p[:n]); err == nil {
			return copy(p, inner), nil
		}
	}
}

func (f *lookFlow) SetReadDeadline(t time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deadline = t
	return f.cur.Load().SetReadDeadline(t)
}

func (f *lookFlow) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return f.cur.Load().Close()
}
