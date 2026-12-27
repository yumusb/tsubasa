// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"errors"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
)

// A handshake from several ports.
//
// Where two networks meet, a flow is put on one of the links between them by its
// addresses and ports, and stays on it. Those links are not alike. Of 64 ports of one
// client, at one moment, half had a round trip of 57 to 96 ms to a server, 26 one of 108
// to 182, and six one of 870, and each had the same half a minute later. Which is which
// nobody can tell before something has been sent. So a handshake goes out from several
// ports to each of the server's addresses, and the one that is answered first has the
// session. Of one of those ports the round trip is 184 ms in the mean, and 891 in one
// case in a hundred; of the best of four 78 and 147, and of eight 69 and 94.
//
// To one address it is the same handshake from each port, and of its pieces (crypto,
// pieces.go) each has as many as the server needs, others than the rest: the server makes one
// session of it, and answers at each port that it comes from. One that does not know of
// pieces answers the first alone. To another address it is another, for the server sees
// another client there; the session that nobody comes to ends by itself.
//
// The session goes on by the port that most answers came by, and as many of the others to the
// same address as it is to have paths are its further ones (openFurther).
//
// Not so under a look, where it is one flow that a browser opens, nor under TCP headers.
const (
	asksFrom = 4                    // to an address
	asksMost = 8                    // in all
	askGap   = 4 * time.Millisecond // they do not go at one moment; what comes back meanwhile spares the rest
)

// outlet is what a handshake goes out by (handshakeOver).
type outlet interface {
	ask(*crypto.Initiator) error
	more(*crypto.Initiator) error // of one that is answered in part
}

// say sends n more datagrams of a handshake.
func say(w wireConn, init *crypto.Initiator, n int) error {
	for range n {
		hello, err := init.Hello()
		if err != nil {
			return err
		}
		if _, err = w.Write(hello); err != nil { // it may be what came of the one before
			_, err = w.Write(hello)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// oneWire has all of a handshake to itself, and so each piece twice.
type oneWire struct{ wireConn }

func (w oneWire) ask(init *crypto.Initiator) error {
	n := init.Pieces()
	if n > 1 {
		n = 2*n + mrand.IntN(5)
	}
	return say(w, init, n)
}

func (w oneWire) more(init *crypto.Initiator) error { return say(w, init, init.Pieces()) }

// several is the flows that a handshake goes out on, as one wire.
type several struct {
	to    []*net.UDPAddr
	on    []wireConn
	hosts []outlet // each of the addresses in to, by all the flows there are to it
	won   *oneHost // the one that has made the session
	heard chan heard
	quiet chan struct{} // closed when nobody listens to them any more
	ears  sync.WaitGroup

	said bool
	by   []int // how much was heard on each
	deaf int   // so many of them are of no use
	err  error // because of this

	until atomic.Pointer[time.Time] // when Read gives up, and
	moved chan struct{}             // that it is another time
}

type heard struct {
	by  int
	b   []byte
	err error
}

func (c Config) dialSeveral(to []*net.UDPAddr, obf *obfs.Obfuscator) (*several, error) {
	f := &several{heard: make(chan heard, 2*len(to)), quiet: make(chan struct{}), moved: make(chan struct{}, 1)}
	for _, a := range to {
		wc, err := c.dialWire(a)
		if err != nil {
			f.err = err
			continue
		}
		f.to, f.on = append(f.to, a), append(f.on, wrapWire(wc, c, obf, false))
	}
	if len(f.on) == 0 {
		return nil, f.err
	}
	f.by = make([]int, len(f.on))
	by := map[netip.Addr]*oneHost{}
	for i, a := range f.to {
		at := placeAt(a).Addr()
		if by[at] == nil {
			by[at] = &oneHost{of: f}
			f.hosts = append(f.hosts, by[at])
		}
		by[at].flows = append(by[at].flows, i)
		f.ears.Go(func() { f.listen(i) })
	}
	return f, nil
}

func (f *several) listen(i int) {
	buf := make([]byte, 2048)
	for {
		n, err := f.on[i].Read(buf)
		select {
		case f.heard <- heard{i, bytes.Clone(buf[:n]), err}:
		case <-f.quiet:
			return
		}
		if err != nil {
			return
		}
	}
}

// Write is a wire's; what goes out goes by one of the hosts.
func (f *several) Write([]byte) (int, error) { return 0, errors.ErrUnsupported }

type oneHost struct {
	of    *several
	flows []int
}

// best is the flows, the one that most was heard on first, and of equals the one asked first.
func (h *oneHost) best() []int {
	return slices.SortedStableFunc(slices.Values(h.flows), func(a, b int) int { return h.of.by[b] - h.of.by[a] })
}

func (h *oneHost) ask(init *crypto.Initiator) error {
	for _, i := range h.flows {
		if h.of.said {
			time.Sleep(mrand.N(askGap))
		}
		if h.of.said = true; len(h.of.heard) > 0 {
			break
		}
		if err := say(h.of.on[i], init, init.Pieces()); err != nil {
			h.of.err = err
			_ = h.of.on[i].SetReadDeadline(time.Unix(1, 0)) // it is of no use: its listener says so
		}
	}
	return nil
}

func (h *oneHost) more(init *crypto.Initiator) error {
	return say(h.of.on[h.best()[0]], init, init.Pieces())
}

func (f *several) Read(b []byte) (int, error) {
	t := time.NewTimer(time.Until(*f.until.Load()))
	defer t.Stop()
	for {
		select {
		case <-f.moved:
			t.Reset(time.Until(*f.until.Load()))
		case h := <-f.heard:
			if h.err == nil {
				f.by[h.by]++
				return copy(b, h.b), nil
			}
			if f.err == nil {
				f.err = h.err
			}
			f.by[h.by] = -1
			if f.deaf++; f.deaf == len(f.on) {
				return 0, f.err
			}
		case <-t.C:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (f *several) SetReadDeadline(t time.Time) error {
	f.until.Store(&t)
	select {
	case f.moved <- struct{}{}:
	default:
	}
	return nil
}

func (f *several) Close() error {
	close(f.quiet)
	for _, c := range f.on {
		_ = c.Close()
	}
	return nil
}

// askedFlow is one that a handshake went out on.
type askedFlow struct {
	wireConn
	to *net.UDPAddr
}

// keep closes all but the best n of those to the host that has made the session, and gives
// them, the best first.
func (f *several) keep(n int) (kept []askedFlow) {
	close(f.quiet)
	best := f.won.best()
	best = best[:min(max(n, 1), len(best))]
	for i, c := range f.on {
		if slices.Contains(best, i) {
			_ = c.SetReadDeadline(time.Unix(1, 0))
		} else {
			_ = c.Close()
		}
	}
	f.ears.Wait()
	for _, i := range best {
		_ = f.on[i].SetReadDeadline(time.Time{})
		kept = append(kept, askedFlow{f.on[i], f.to[i]})
	}
	return kept
}

// asksAt is where a handshake with server goes, from a port each: to at, and on through the
// places it has, spread over its addresses.
func (c *Client) asksAt(server, at *net.UDPAddr) []*net.UDPAddr {
	c.mu.Lock()
	defer c.mu.Unlock()
	places := []netip.AddrPort{placeAt(at)}
	if p := c.planOfLocked(server); p != nil {
		places = p.places
	}
	hosts := map[netip.Addr]bool{}
	for _, p := range places {
		hosts[p.Addr()] = true
	}
	to := make([]*net.UDPAddr, min(asksFrom*len(hosts), asksMost))
	i, step := max(slices.Index(places, placeAt(at)), 0), max(len(places)/len(to), 1)
	for k := range to {
		if to[k] = at; k > 0 {
			to[k] = net.UDPAddrFromAddrPort(places[(i+k*step)%len(places)])
		}
	}
	return to
}
