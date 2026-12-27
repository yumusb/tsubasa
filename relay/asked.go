// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/internal/things"
	"github.com/AFK-in-RL/tsubasa/mesh"
)

// What one node asks another for.
//
// The address a stream between nodes is opened to says what its opener wants of the
// other machine, and with that how it is had:
//
//	:22              a port of its own. It is opened from the asker's address inside,
//	                 by the adapter (Adapter): what listens on the loopback alone is
//	                 not reached, for that takes whoever comes for one of its own.
//	:                what there is of those, as JSON (things.Thing)
//	192.168.1.5:445  something on a network behind it, which its owner has said there is
//	example.org:443  something on the internet, of an exit; resolved here
//	tsubasa:         its tsubasa: HTTP, to what answers its own control interface
//	ip:              packets of no connection, whole (Mesh.sendWhole)
//
// With udp: before one of the first three it is datagrams. Who may have it is by the
// asker's certificate (mesh.Map.May), and is looked up here, once: when that gives less
// than it did, what the asker has open is over (lessens).

const (
	itsKeeper = "tsubasa:"
	itsThings = ":"
)

var errNotGiven = errors.New("it is not given to that node")

// asked has a node what it opened a stream for.
func (x *Mesh) asked(from mesh.ID, c *rstream.Stream) {
	what := c.Addr()
	to, udp := strings.CutPrefix(what, udpPrefix)
	host, port, err := net.SplitHostPort(to)
	x.mu.Lock()
	name, theirs := "node "+x.m.Name(from), x.m.Inside(from)
	keeps, own := x.m.May(from, mesh.ItsKeeper, what), x.m.May(from, mesh.ItsOwn, what)
	x.mu.Unlock()
	switch {
	case what == wholeOnes:
		x.mu.Lock()
		x.newWhole(from, func(context.Context) (net.Conn, error) { return c, nil })
		x.mu.Unlock()
		return
	case what == itsKeeper:
		h := x.Keeper
		if h == nil {
			h = http.NotFoundHandler()
		}
		if !keeps { // said, and not left to be guessed
			h = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "the machine that asks is not one that may see to this one", http.StatusForbidden)
			})
		}
		x.keeps(from, c, h)
		return
	case what == itsThings:
		l, _ := x.Things.On(x.ctx, x.Adapter.Addr) // none, where the system does not say
		x.mu.Lock()
		l = slices.DeleteFunc(l, func(t things.Thing) bool { return !x.m.May(from, mesh.ItsOwn, ":"+strconv.Itoa(int(t.Port))) })
		x.mu.Unlock()
		_ = json.NewEncoder(c).Encode(l)
		_ = c.Close()
		return
	}
	dial := func(ctx context.Context, network string) (net.Conn, error) {
		if host != "" {
			return x.beyond(ctx, from, what, network, to)
		}
		n, err := strconv.ParseUint(port, 10, 16)
		e := x.engine.Load()
		if err != nil || !own || e == nil {
			return nil, errNotGiven
		}
		return e.DialFrom(ctx, network, theirs, netip.AddrPortFrom(x.Adapter.Addr, uint16(n)))
	}
	if err != nil {
		dial = func(context.Context, string) (net.Conn, error) { return nil, err }
	}
	if udp {
		x.server.serveDatagrams(x.ctx, &datagrams{s: c}, to, name, func(ctx context.Context) (net.Conn, error) { return dial(ctx, "udp") })
	} else {
		x.server.serveTCP(x.ctx, c, name, func(ctx context.Context) (net.Conn, error) { return dial(ctx, "tcp") })
	}
}

// beyond opens what a node wants that is not on this machine. Whether it may have it is
// by where it turns out to be: an address on a private network is one behind this node,
// or nobody's.
func (x *Mesh) beyond(ctx context.Context, from mesh.ID, what, network, addr string) (net.Conn, error) {
	may := func(a netip.Addr) error {
		x.mu.Lock()
		defer x.mu.Unlock()
		kind := mesh.OutOfIt
		if x.isBehind(a) {
			kind = mesh.BehindIt
		} else if !open(a) && x.cfg.Dial == nil {
			return fmt.Errorf("%v is on no network that is said to be behind this node", a)
		}
		if !x.m.May(from, kind, what) {
			return errNotGiven
		}
		return nil
	}
	if dial := x.cfg.Dial; dial != nil {
		host, _, _ := net.SplitHostPort(addr)
		a, _ := netip.ParseAddr(host)
		if err := may(a); err != nil {
			return nil, err
		}
		return dial(ctx, network, addr)
	}
	d := net.Dialer{Control: func(n, address string, c syscall.RawConn) error {
		at, err := netip.ParseAddrPort(address)
		if err == nil {
			err = may(at.Addr().Unmap())
		}
		if err == nil && x.Outside != nil {
			err = x.Outside(n, address, c)
		}
		return err
	}}
	return d.DialContext(ctx, network, addr)
}

// isBehind says whether an address is on a network behind this node (mu).
func (x *Mesh) isBehind(a netip.Addr) bool {
	for _, p := range x.m.Node(x.m.Self()).Cert.Behind {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

type askedBy struct{}

// AskedBy is the node whose a request to a Mesh.Keeper is.
func AskedBy(ctx context.Context) (from mesh.ID, ok bool) {
	from, ok = ctx.Value(askedBy{}).(mesh.ID)
	return from, ok
}

// keeps has h answer a node on a stream it opened to this one's tsubasa.
func (x *Mesh) keeps(from mesh.ID, c net.Conn, h http.Handler) {
	s := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second,
		BaseContext: func(net.Listener) context.Context { return context.WithValue(x.ctx, askedBy{}, from) }}
	one := &oneConn{c: c, over: make(chan struct{})}
	stop := context.AfterFunc(x.ctx, func() { _ = s.Close() })
	defer stop()
	_ = s.Serve(one)
}

// oneConn is a listener of one connection.
type oneConn struct {
	c     net.Conn
	given atomic.Bool
	once  sync.Once
	over  chan struct{}
}

func (l *oneConn) Accept() (net.Conn, error) {
	if l.given.CompareAndSwap(false, true) {
		return &closing{l.c, l}, nil
	}
	<-l.over
	return nil, net.ErrClosed
}
func (l *oneConn) Close() error   { l.once.Do(func() { close(l.over) }); return nil }
func (l *oneConn) Addr() net.Addr { return l.c.LocalAddr() }

type closing struct {
	net.Conn
	l *oneConn
}

func (c *closing) Close() error { _ = c.l.Close(); return c.Conn.Close() }

// HTTP is a client of what answers a node's control interface: the host of a request to
// it is not looked at.
func (x *Mesh) HTTP(to mesh.ID) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, streamDialTimeout)
			defer cancel()
			return x.Open(ctx, to, itsKeeper)
		},
		MaxIdleConns:    2,
		IdleConnTimeout: time.Minute,
	}
}

// ThingsOf is what a node has that this one may open there, by its ports.
func (x *Mesh) ThingsOf(ctx context.Context, of mesh.ID) (l []things.Thing, err error) {
	if of == x.m.Self() {
		return x.Things.On(ctx, x.Adapter.Addr)
	}
	ctx, cancel := context.WithTimeout(ctx, streamDialTimeout)
	defer cancel()
	c, err := x.Open(ctx, of, itsThings)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })()
	err = json.NewDecoder(io.LimitReader(c, 1<<20)).Decode(&l)
	return l, err
}

// lastly is when something last was.
type lastly struct{ at atomic.Int64 }

func (l *lastly) now()                 { l.at.Store(time.Now().UnixNano()) }
func (l *lastly) when() time.Time      { return time.Unix(0, l.at.Load()) }
func (l *lastly) since() time.Duration { return time.Since(l.when()) }
