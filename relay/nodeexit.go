// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/netstack"
)

// NodeExit is a way out by a node that is an exit (mesh.Exit), for what goes to the
// internet from here: a Transport that takes streams, like a Client.
//
// What goes out there is opened on the talk the two have, as anything of that node's is
// (asked.go). To go by one node of the owner's choosing, in at b and out at d, they have
// a talk beside it (talk), on a session of its own whose only way is by b, which hands
// on what it cannot read. It goes out there from the node's own line, whatever way out
// that node has for what is its own: so nothing goes round in a circle.
type NodeExit struct {
	x      *Mesh
	name   string
	to, by mesh.ID // by: zero, by any way there is
	app    PacketIO
	open   atomic.Int64 // connections, while they are

	mu  sync.Mutex
	own *Client // of the session by that node
	on  *nodeSession
	at  *talk // on it
}

var errNoExit = errors.New("its owner does not let it take the others' traffic out")

// Exit is the way out at a node, by another if by is one. What of app's packets is TCP
// or UDP goes as streams too, and the rest whole.
func (x *Mesh) Exit(to, by mesh.ID, app PacketIO) (*NodeExit, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	switch {
	case x.m.Node(to).Cert.Can&(mesh.Exit|mesh.Revoked) != mesh.Exit:
		return nil, fmt.Errorf("node %s: %w", x.m.Name(to), errNoExit)
	case !x.m.Has(to, mesh.OutOfIt, ""):
		return nil, errors.New("this node's owner does not let it go out by the others")
	case by != mesh.ID{} && (x.m.Node(by).Cert.Can&(mesh.Relay|mesh.Revoked) != mesh.Relay || !x.m.Deal(x.m.Self(), by)):
		return nil, fmt.Errorf("node %s: its owner does not let it carry the others' sessions", x.m.Name(by))
	}
	return &NodeExit{x: x, name: x.m.Name(to), to: to, by: by, app: app}, nil
}

// MayLeaveBy says whether this node may go out at another.
func (x *Mesh) MayLeaveBy(to mesh.ID) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.m.Has(to, mesh.OutOfIt, "")
}

// Gone says that this node may go out there no longer.
func (e *NodeExit) Gone() bool { return !e.x.MayLeaveBy(e.to) }

// CameBy says whether this node came into its network by a line.
func (x *Mesh) CameBy(line string) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.m.CameBy(line)
}

// with is cfg for a session that this node makes with another.
func (x *Mesh) with(id mesh.ID, psk []byte, cfg Config) Config {
	cfg.PSK, cfg.Mesh, cfg.node = psk, x, id
	cfg.Obfs, cfg.ObfsPrefix, cfg.Look = true, "", ""
	if cfg.Transport != "udp" && cfg.Transport != "" {
		cfg.Transport = "auto" // UDP, and TCP headers where they are counted to do better
	}
	cfg.Also, cfg.Inner = nil, nil // the map says the one, and there is none of the other
	cfg.further = func() []netip.AddrPort {
		x.mu.Lock()
		defer x.mu.Unlock()
		at := append(reachedAt(x.m.Node(id)), x.meet(id)...)
		if n := x.near[id]; n != nil && !n.makes() {
			return at // the other's session goes by way of others: there is one already that does
		}
		return append(at, x.ways(id)...)
	}
	cfg.straight = func() []netip.AddrPort {
		x.mu.Lock()
		defer x.mu.Unlock()
		return reachedAt(x.m.Node(id))
	}
	return cfg.ofNode()
}

// sessionConfig is what of this node's own settings a session it makes is made with.
func (x *Mesh) sessionConfig() Config {
	return Config{Win: x.cfg.Win, MaxWire: x.cfg.MaxWire, Policy: x.cfg.Policy, Measure: true, FEC: x.cfg.FEC, Paths: x.cfg.Paths,
		Reorder: x.cfg.Reorder, ReorderHold: x.cfg.ReorderHold, ReorderDepth: x.cfg.ReorderDepth, Control: x.cfg.Control, Logger: x.cfg.Logger, Transport: x.cfg.Transport}
}

// Start waits for the session, and has the packets go until ctx ends.
func (e *NodeExit) Start(ctx context.Context) error {
	if e.by != (mesh.ID{}) {
		if err := e.startsOwn(ctx); err != nil {
			return err
		}
	}
	for {
		told := e.x.talking.Next()
		if t := e.talk(); t != nil && t.on.Load() != nil {
			break
		}
		select {
		case <-told:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if !e.x.Adapter.Addr.IsValid() {
		return nil
	}
	engine, err := netstack.New(uint32(e.x.Adapter.MTU), exitDialer{e}, e.app.WritePacket)
	if err != nil {
		return err
	}
	go engine.Run(ctx)
	go func() {
		defer engine.Close()
		e.pump(ctx, engine)
	}()
	return nil
}

// startsOwn makes the session by one node alone.
func (e *NodeExit) startsOwn(ctx context.Context) error {
	x := e.x
	x.mu.Lock()
	cfg := x.with(e.to, x.m.Shared(e.to), x.sessionConfig())
	x.mu.Unlock()
	way := byWay(e.by)
	cfg.Transport, cfg.straight = "udp", nil
	cfg.further = func() []netip.AddrPort { return []netip.AddrPort{way} }
	e.own = NewPacketClient(noPackets{ctx}, []*net.UDPAddr{net.UDPAddrFromAddrPort(way)}, cfg, nodeKeepalive)
	go x.follow(ctx, e.own, e.stands)
	go func() {
		<-ctx.Done()
		if t := e.talk(); t != nil {
			t.conn.Close()
		}
	}()
	return e.own.Start(ctx)
}

// stands is what follow tells of that session.
func (e *NodeExit) stands(s *nodeSession, answers bool) {
	e.mu.Lock()
	if answers {
		e.on = s
	} else if e.on == s {
		e.on = nil
	}
	on := e.on
	e.mu.Unlock()
	if t := e.talk(); t != nil {
		t.goOn(on)
	}
}

// talk is the one what goes out is opened on, nil while there is none.
func (e *NodeExit) talk() *talk {
	x := e.x
	x.mu.Lock()
	defer x.mu.Unlock()
	if e.by == (mesh.ID{}) {
		return x.talks[e.to]
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if t := e.at; t != nil && x.beside[talkKey{e.to, t.token}] == t {
		return t
	}
	if e.on == nil || x.leaving {
		return nil
	}
	e.at = x.newTalk(e.to, besideOf(x.half(e.to)), true, e.on)
	if t := x.talks[e.to]; t != nil {
		e.at.half = t.half
	}
	x.beside[talkKey{e.to, e.at.token}] = e.at
	x.index()
	return e.at
}

// pump sends what the application gives as packets.
func (e *NodeExit) pump(ctx context.Context, engine *netstack.Engine) {
	defer WakeAtEnd(ctx, e.app)()
	for ctx.Err() == nil {
		pkt, err := e.app.ReadPacket()
		if err != nil {
			continue
		}
		src, dst, ok := innerIPs(pkt)
		switch {
		case !ok:
		case dst.Is6() && (pkt[6] == 6 || pkt[6] == 17), dst.Is4() && (pkt[9] == 6 || pkt[9] == 17):
			engine.Inject(pkt)
		case dst.Is4():
			e.x.sendWhole(e.to, src, append([]byte(nil), pkt...))
		}
	}
}

// exitDialer opens what those packets are of.
type exitDialer struct{ e *NodeExit }

func (d exitDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "udp" {
		s, err := d.e.opens(ctx, addr)
		if err != nil {
			return nil, err
		}
		return s, nil
	}
	s, err := d.e.opens(ctx, udpPrefix+addr)
	if err != nil {
		return nil, err
	}
	return &datagrams{s: s}, nil
}

// opens waits a while for a talk where there is none: the node may be starting anew.
func (e *NodeExit) opens(ctx context.Context, what string) (*exitStream, error) {
	for late := time.After(streamDialTimeout); ; {
		told := e.x.talking.Next()
		if t := e.talk(); t != nil {
			if s, err := t.conn.Open(what); err == nil {
				e.open.Add(1)
				return &exitStream{Stream: s, e: e}, nil
			}
		}
		select {
		case <-told:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-late:
			return nil, ErrNoStreams
		}
	}
}

// exitStream is a stream that is counted while it is open.
type exitStream struct {
	*rstream.Stream
	e    *NodeExit
	once sync.Once
}

func (s *exitStream) Close() error {
	s.once.Do(func() { s.e.open.Add(-1) })
	return s.Stream.Close()
}

// OpenStream opens a stream to addr (host:port), which the node connects to.
func (e *NodeExit) OpenStream(addr string) (net.Conn, error) {
	s, err := e.opens(context.Background(), addr)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// OpenUDP opens a stream for datagrams to addr.
func (e *NodeExit) OpenUDP(addr string) (DatagramFlow, error) {
	s, err := e.opens(context.Background(), udpPrefix+addr)
	if err != nil {
		return nil, err
	}
	return &datagrams{s: s}, nil
}

func (e *NodeExit) StreamsAvailable() bool   { return true }
func (e *NodeExit) DatagramsAvailable() bool { return true }
func (e *NodeExit) StreamsOpen() int         { return int(e.open.Load()) }

// session is the one what goes out is on now.
func (e *NodeExit) session() (l *link.Link, c *Client, up, down uint64) {
	if t := e.talk(); t != nil {
		if up, down = t.up.Load(), t.down.Load(); t.on.Load() != nil {
			l, c = t.on.Load().link, t.on.Load().client
		}
	}
	return l, c, up, down
}

func (e *NodeExit) Stats() Stats {
	l, _, up, down := e.session()
	return statsOf(l, up, down)
}

func (e *NodeExit) Paths() []link.PathStat {
	if l, _, _, _ := e.session(); l != nil {
		return l.Paths()
	}
	return nil
}

// Score is the session's (Client.Score), if it is this end that made it.
func (e *NodeExit) Score() (points int, ok bool) {
	if _, c, _, _ := e.session(); c != nil {
		return c.Score()
	}
	return 0, false
}

func (e *NodeExit) Hops() []link.HopStatus { return nil }
func (e *NodeExit) ActiveServer() int      { return 0 }
func (e *NodeExit) ServerCount() int       { return 1 }
func (e *NodeExit) SwitchTo(int) error     { return nil }

var _ Transport = (*NodeExit)(nil)
