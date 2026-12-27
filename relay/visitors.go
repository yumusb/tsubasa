// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/AFK-in-RL/tsubasa/ferry"
	"github.com/AFK-in-RL/tsubasa/internal/faketcp"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
)

// Who comes to a server's ports by TCP and is no client is carried to the site as a stranger is over UDP (look.go). The
// system's own TCP has the connection (faketcp.Listener), and the site is at the other end of it from the moment that it is
// in doubt whose it is, not from when that is known. So one that says nothing is closed when the site has had enough of it.

// tapped is a fake-TCP listener that has the system's TCP beside it (faketcp.Listener), and is told whose the connection is
// by which came what was read last.
type tapped interface {
	At() int
	Segment(to netip.AddrPort) int
	Mine(from netip.AddrPort)
	Strange(from netip.AddrPort)
	Say(data [][]byte, to netip.AddrPort) error
	Again(data [][]byte, to netip.AddrPort) error
	End(from netip.AddrPort, last []byte)
	OnDoubt(f func(known context.Context, from netip.AddrPort, give faketcp.Give))
}

// maxVisits is how many connections the site is at the other end of at once. More find nobody.
const maxVisits = 512

// visit has the site at the other end of a connection until known, when it is known whose it is, and if that is no client's
// for as long as it lasts.
func (lk *serverLook) visit(known context.Context, from netip.AddrPort, give faketcp.Give) {
	select {
	case lk.visits <- struct{}{}:
		defer func() { <-lk.visits }()
	default:
		return
	}
	r := lk.siteFor("", from.Addr())
	if r == nil {
		return // no site that anybody could know of
	}
	site, err := r.dial(lk.ctx)
	if err != nil {
		<-known.Done()
	} else {
		over := context.AfterFunc(lk.ctx, func() { _ = site.Close() })
		defer over()
		seen := context.AfterFunc(known, func() { _ = site.SetReadDeadline(time.Now()) })
		ferry.Wait(site) // until it ends the connection, or that is known
		seen()
	}
	shown := known.Err() != nil // or the site has had enough of him
	c, done, ok := give()
	if !ok { // a client's, or over
		if err == nil {
			_ = site.Close()
		}
		return
	}
	defer done()
	defer context.AfterFunc(lk.ctx, func() { _ = c.Close() })()
	if err == nil && shown && lk.several() {
		said, name := opening(c)
		if other := lk.siteFor(name, from.Addr()); other != nil && other != r {
			_ = site.Close()
			if site, err = other.dial(lk.ctx); err == nil {
				defer context.AfterFunc(lk.ctx, func() { _ = site.Close() })()
			}
		}
		if err == nil {
			_, _ = site.Write(said)
		}
	}
	if err != nil {
		_ = c.Close()
		return
	}
	_ = site.SetReadDeadline(time.Time{})
	ferry.Join(c, site)
}

// opening is what a stranger says first, as far as it says which site he asks for.
func opening(c net.Conn) (said []byte, name string) {
	_ = c.SetReadDeadline(time.Now().Add(time.Second)) // as long as a hello may take to come
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	said = make([]byte, 5) // a record's header
	n, err := io.ReadFull(c, said)
	if err != nil || said[0] != 22 {
		return said[:n], ""
	}
	said = append(said, make([]byte, binary.BigEndian.Uint16(said[3:]))...)
	n, _ = io.ReadFull(c, said[5:])
	return said[:5+n], mimic.NameAsked(said[:5+n])
}

// dial makes a connection to the site.
func (r *siteRelay) dial(ctx context.Context) (*net.TCPConn, error) {
	c, err := (&net.Dialer{Timeout: lookSiteDial}).DialContext(ctx, "tcp", r.target.String())
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

// siteFor is the site that a stranger at from is carried to who asks for the one called name: that one, if a client of the
// server's asks for it too; or else, as a host answers who asks it for a name it does not have, the eldest. It is nil where
// it is not known, and for the site itself: its name is this server's, and what went there came back.
func (lk *serverLook) siteFor(name string, from netip.Addr) *siteRelay {
	lk.mu.Lock()
	defer lk.mu.Unlock()
	r := lk.sites[name]
	if r == nil {
		r = lk.sites[lk.eldest]
	}
	if r == nil || r.ProbeRelay == nil || from == r.target.Addr() && !from.IsLoopback() {
		return nil
	}
	return r
}

func (lk *serverLook) several() bool {
	lk.mu.Lock()
	defer lk.mu.Unlock()
	return len(lk.sites) > 1
}
