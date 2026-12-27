// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/netstack"
)

// meshNode is a server that is a node, on this machine.
type meshNode struct {
	id   mesh.ID
	dir  mesh.Dir
	addr netip.AddrPort
	conn *net.UDPConn // its socket, which it keeps while it is stopped: another test would have the port
	of   mesh.Network // what network it is in, and what was signed in it
	has  [][]byte
	x    *Mesh
	prog *programs // on its adapter
	s    *Server
	stop func()

	alone bool                    // it is no server (RunAlone)
	finds func(*meshNode) *Finder // what it looks for others by
}

// programs is what a machine's adapter leads to: a TCP stack for the programs, each of
// which says back what it is sent, with whose it was and what it was opened to.
type programs struct {
	*netstack.Engine
	at    netip.Addr
	whole chan []byte // packets of no connection that came to them
}

// newPrograms is those of the machine of x, whose adapter's address is 10.9.0.2 as every
// other's is.
func newPrograms(t *testing.T, x *Mesh) *programs {
	p := &programs{at: netip.MustParseAddr("10.9.0.2"), whole: make(chan []byte, 100)}
	var err error
	p.Engine, err = netstack.New(1380, answering{}, func(pkt []byte) error { x.FromHere(pkt); return nil })
	if err != nil {
		t.Fatal(err)
	}
	x.Adapter = Adapter{Addr: p.at, MTU: 1380, Write: func(pkt []byte) error {
		if pkt[9] == 6 || pkt[9] == 17 {
			p.Inject(pkt)
		} else {
			p.whole <- slices.Clone(pkt)
		}
		return nil
	}}
	return p
}

// answering is a netstack.Dialer whose every connection says back what it is sent.
type answering struct{}

func (answering) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	here, there := net.Pipe()
	go func() {
		defer there.Close()
		b := make([]byte, 1<<16)
		for {
			n, err := there.Read(b)
			if err != nil {
				return
			}
			_, _ = there.Write(append([]byte(network+" "+netstack.Source(ctx).Addr().String()+" "+addr+" "), b[:n]...))
		}
	}()
	return here, nil
}

// ask has a program of n's say something to what is at to, and returns what came back.
func (n *meshNode) ask(network string, to netip.AddrPort, say string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := n.prog.DialFrom(ctx, network, n.prog.at, to)
	if err != nil {
		return "", err
	}
	defer c.Close()
	for range 4 {
		if got, err := exchange(c, say); network == "tcp" || !isTimeout(err) {
			return got, err
		} // a datagram may be lost, and whoever sends one says it again
	}
	return exchange(c, say)
}

func exchange(c net.Conn, say string) (string, error) {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, udp := c.RemoteAddr().(*net.UDPAddr); udp {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
	}
	if _, err := c.Write([]byte(say)); err != nil {
		return "", err
	}
	b := make([]byte, 1<<16)
	n, err := c.Read(b)
	return string(b[:n]), err
}

// inside is where another node is by n's map.
func (n *meshNode) inside(o *meshNode, port uint16) netip.AddrPort {
	n.x.mu.Lock()
	defer n.x.mu.Unlock()
	return netip.AddrPortFrom(n.x.m.Inside(o.id), port)
}

func (n *meshNode) start(t *testing.T) { t.Helper(); n.goesOn(t, nil, nil) }

// goesOn is start, for one that has what another program left (hold.go).
func (n *meshNode) goesOn(t *testing.T, h *Held, socks []net.Conn) {
	t.Helper()
	if _, err := os.Stat(string(n.dir) + "/map"); err != nil && n.has != nil {
		k, err := n.dir.Key()
		if err != nil {
			t.Fatal(err)
		}
		m, err := mesh.New(n.of, k, n.has...)
		if err != nil {
			t.Fatal(err)
		}
		if err := n.dir.Keep(m); err != nil {
			t.Fatal(err)
		}
	}
	m, err := n.dir.Open(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n.conn == nil && !n.alone {
		if n.conn, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(n.addr)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.conn.Close() })
	}
	if n.conn != nil && h == nil { // what came while it was stopped came to nobody
		_ = n.conn.SetReadDeadline(time.Now())
		for b := make([]byte, 2048); ; {
			if _, _, err := n.conn.ReadFromUDP(b); isTimeout(err) {
				break
			}
		}
		_ = n.conn.SetReadDeadline(time.Time{})
	}
	cfg := Config{PSK: crypto.DerivePSK("the clients'"), MaxWire: 1452, Idle: time.Minute, FEC: FECConfig{Enabled: true},
		Logger: log.New(io.Discard, "", 0), Users: NewUsers(), Streams: true, Dial: new(net.Dialer).DialContext}
	if testing.Verbose() {
		cfg.Logger = log.New(os.Stderr, n.addr.String()+" ", log.Lmicroseconds)
	}
	n.x = NewMesh(m, n.dir.Keep, cfg)
	if n.finds != nil {
		n.x.Find = n.finds(n)
	}
	n.prog = newPrograms(t, n.x)
	cfg.Mesh = n.x
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go n.prog.Run(ctx)
	if n.s = nil; !n.alone {
		n.s = newMultiTunServerHub(n.conn, newTunHub(nil), cfg)
		if h != nil {
			n.s.GoOn(h, socks, func() {})
		}
	}
	go func() {
		defer close(ran)
		if n.alone {
			_ = n.x.RunAlone(ctx)
			return
		}
		_ = n.s.Run(ctx)
	}()
	n.stop = func() {
		cancel()
		<-ran
		n.prog.Close()
		n.stop = func() {}
	}
	t.Cleanup(func() { n.stop() })
}

// take has a node hear a certificate.
func (n *meshNode) take(t *testing.T, raw []byte) {
	t.Helper()
	if err := n.x.change(func(now time.Time) error {
		if is, err := n.x.m.Add(raw, now); err != nil || is {
			return err
		}
		return errors.New("it was not taken")
	}); err != nil {
		t.Fatal(err)
	}
}

// meshOf is nodes of one owner's network on this machine.
type meshOf struct {
	owner mesh.Owner
	nodes []*meshNode
}

func (x *meshOf) sign(t *testing.T, i int, but func(*mesh.Cert)) []byte {
	t.Helper()
	n := x.nodes[i]
	k, err := n.dir.Key()
	if err != nil {
		t.Fatal(err)
	}
	n.id = k.Public().ID()
	c := mesh.Cert{Rank: uint32(i + 1), Serial: 1, Can: mesh.Relay | mesh.Own, Key: k.Public(), Name: "n" + strconv.Itoa(i), At: []netip.AddrPort{n.addr}}
	but(&c)
	raw, err := x.owner.Sign(c)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// newMeshOf starts count nodes, each with every certificate, as but leaves them.
func newMeshOf(t *testing.T, count int, but func(i int, c *mesh.Cert), alone ...int) *meshOf {
	x := &meshOf{owner: mesh.NewOwner()}
	var has [][]byte
	for i := range count {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		n := &meshNode{dir: mesh.Dir(t.TempDir()), addr: conn.LocalAddr().(*net.UDPAddr).AddrPort(), alone: slices.Contains(alone, i)}
		if x.nodes = append(x.nodes, n); n.alone {
			_ = conn.Close()
		} else {
			n.conn = conn
			t.Cleanup(func() { _ = conn.Close() })
		}
		has = append(has, x.sign(t, i, func(c *mesh.Cert) { but(i, c) }))
	}
	for _, n := range x.nodes {
		n.of, n.has = x.owner.Net(), has
		n.start(t)
	}
	return x
}

// While a tunnel comes up beside it the routes of a machine change all the time, and where it goes
// out from does not: what it asks meanwhile is answered.
func TestAsksGoOnWhileTheRoutesChange(t *testing.T) {
	x := newMeshOf(t, 2, func(i int, c *mesh.Cert) {
		if i == 0 {
			c.At = nil
			return
		}
		g := newGate(t, c.At[0], 60*time.Millisecond)
		g.open.Store(true)
		c.At = []netip.AddrPort{g.at}
	}, 0)
	a, b := x.nodes[0], x.nodes[1]
	a.stop()
	a.start(t)
	began := time.Now()
	for !a.talksWith(b) {
		if time.Since(began) > 3*time.Second {
			t.Fatal("a round trip of 120 ms, and there is no session after three seconds")
		}
		a.x.mu.Lock()
		if a.x.ctx != nil {
			a.x.places()
		}
		a.x.mu.Unlock()
		time.Sleep(40 * time.Millisecond)
	}
	t.Logf("after %v", time.Since(began).Round(time.Millisecond))
}

// Of two sessions between two nodes both speak on the same, that of the one which is to
// make it: here the straight one of a machine that nobody can send to, and not the
// server's by way of another, whichever of them has the lower ID.
func TestOfTwoSessionsBothSpeakOnOne(t *testing.T) {
	for _, lower := range []bool{true, false} { // the server's
		var x *meshOf
		for {
			x = newMeshOf(t, 3, func(i int, c *mesh.Cert) {
				if i == 0 {
					c.At = nil
				}
			}, 0)
			if (bytes.Compare(x.nodes[1].id[:], x.nodes[0].id[:]) < 0) == lower {
				break
			}
			for _, n := range x.nodes {
				n.stop()
			}
		}
		alone, server := x.nodes[0], x.nodes[1]
		until := func(what string, ok func() bool) {
			t.Helper()
			for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("the server's the lower ID %v: %s, 10 s on", lower, what)
				}
			}
		}
		spoken := func(n, o *meshNode) (s *nodeSession, others int) {
			n.x.mu.Lock()
			defer n.x.mu.Unlock()
			if at := n.x.near[o.id]; at != nil {
				return at.spoken(), len(at.on) - 1
			}
			return nil, 0
		}
		until("no session", func() bool {
			a, _ := spoken(alone, server)
			b, _ := spoken(server, alone)
			server.x.mu.Lock()
			defer server.x.mu.Unlock()
			return a != nil && b != nil && len(server.x.ways(alone.id)) > 0
		})
		server.x.mu.Lock()
		d := server.x.dials[alone.id]
		d.end()
		server.x.dial(d) // and one by way of the third
		server.x.mu.Unlock()
		time.Sleep(500 * time.Millisecond)
		until("the two do not speak on the machine's session alone", func() bool {
			a, more := spoken(alone, server)
			b, _ := spoken(server, alone)
			return a != nil && b != nil && a.link.ID() == b.link.ID() && a.mine && more == 0
		})
		for _, n := range x.nodes {
			n.stop()
		}
	}
}

// A firewall may let in nobody at the one of two and everything out: they have a path with none
// between, whichever of them has the lower ID, and have it again when that one has begun anew.
// Where neither lets the other in they have a session by a third, which has such a path to each.
func TestWhicheverOfTwoCanGoesStraight(t *testing.T) {
	for _, shut := range [][]int{{0}, {1}, {0, 1}} {
		x := newMeshOf(t, 4, func(i int, c *mesh.Cert) {
			if c.Can = mesh.Serves; slices.Contains(shut, i) {
				c.At = []netip.AddrPort{newGate(t, c.At[0], 0).at}
			}
		})
		all := func(what string) {
			t.Helper()
			eventually(t, fmt.Sprintf("with %v shut, %s", shut, what), func() bool {
				for i, a := range x.nodes {
					for j, b := range x.nodes {
						neither := slices.Contains(shut, i) && slices.Contains(shut, j)
						if i != j && (!a.talksWith(b) || a.x.Straight(b.id) == neither) {
							return false
						}
					}
				}
				return true
			})
		}
		all("at first")
		x.nodes[shut[0]].stop()
		x.nodes[shut[0]].start(t)
		all("and begun anew")
		for _, n := range x.nodes {
			n.stop()
		}
	}
}

// A session made when no third node was there to go by has a way by one when it comes.
func TestAWayThatComesLater(t *testing.T) {
	x := newMeshOf(t, 3, func(int, *mesh.Cert) {})
	a, b, third := x.nodes[0], x.nodes[1], x.nodes[2]
	third.stop()
	a.stop()
	a.start(t)
	ways := func() (n int) {
		for _, x := range []*Mesh{a.x, b.x} {
			x.wmu.Lock()
			n += len(x.wires)
			x.wmu.Unlock()
		}
		return n
	}
	cross := func(until func() bool, within time.Duration) bool {
		for end := time.Now().Add(within); !until() && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			_, _ = a.ask("udp", a.inside(b, 9), "x")
		}
		return until()
	}
	if cross(func() bool { return ways() > 0 }, 3*time.Second) {
		t.Fatal("a way by a node that is not there")
	}
	third.start(t)
	if !cross(func() bool { return ways() > 0 }, 15*time.Second) {
		t.Fatal("no way by the third 15 s after it came")
	}
}

// eventually fails the test if ok does not come to hold.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not in 20 s: %s", what)
		}
	}
}

// talksWith says whether n can open something to o at once.
func (n *meshNode) talksWith(o *meshNode) bool {
	n.x.mu.Lock()
	defer n.x.mu.Unlock()
	t := n.x.talks[o.id]
	return t != nil && t.on.Load() != nil
}

// gate stands before a node, at an address of its own: what is sent there comes to the node
// while it is open, each sender's from a socket of its own, and as far as the gate is off.
type gate struct {
	at   netip.AddrPort
	far  time.Duration
	open atomic.Bool
	lost atomic.Int32 // of a hundred datagrams, either way

	came, records atomic.Int32 // the datagrams, and those that begin as a TLS record does
}

func newGate(t *testing.T, to netip.AddrPort, far time.Duration) *gate {
	in, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	g := &gate{at: in.LocalAddr().(*net.UDPAddr).AddrPort(), far: far}
	later := func(p []byte, send func()) {
		if g.came.Add(1); bytes.HasPrefix(p, []byte{0x17, 3, 3}) {
			g.records.Add(1)
		}
		if rand.Int32N(100) < g.lost.Load() {
			return
		}
		if far == 0 {
			send()
		} else {
			time.AfterFunc(far, send)
		}
	}
	go func() {
		by := map[netip.AddrPort]*net.UDPConn{}
		for b := make([]byte, 2048); ; {
			n, from, err := in.ReadFromUDPAddrPort(b)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil || !g.open.Load() {
				continue
			}
			c := by[from]
			if c == nil {
				if c, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(to)); err != nil {
					return
				}
				by[from] = c
				t.Cleanup(func() { c.Close() })
				go func() {
					for b := make([]byte, 2048); ; {
						n, err := c.Read(b)
						if errors.Is(err, net.ErrClosed) {
							return
						}
						if err == nil && g.open.Load() {
							p := slices.Clone(b[:n])
							later(p, func() { _, _ = in.WriteToUDPAddrPort(p, from) })
						}
					}
				}()
			}
			p := slices.Clone(b[:n])
			later(p, func() { _, _ = c.Write(p) })
		}
	}()
	return g
}

// Over UDP nothing begins as a TLS record does, and nor does what goes between two machines.
func TestBetweenTwoMachinesNothingBeginsAsARecord(t *testing.T) {
	var g *gate
	x := newMeshOf(t, 2, func(i int, c *mesh.Cert) {
		if i == 0 {
			c.At = nil
			return
		}
		g = newGate(t, c.At[0], 0)
		g.open.Store(true)
		c.At = []netip.AddrPort{g.at}
	}, 0)
	a, b := x.nodes[0], x.nodes[1]
	eventually(t, "a session", func() bool { return a.talksWith(b) && b.talksWith(a) })
	if got, err := a.ask("tcp", a.inside(b, 80), "hello"); !strings.HasSuffix(got, "hello") {
		t.Fatalf("%q, %v", got, err)
	}
	if came, records := g.came.Load(), g.records.Load(); came < 10 || records > 0 {
		t.Errorf("%d of %d datagrams do", records, came)
	}
}

// Two that have their session by way of a third have a path with none between as soon as
// there is one to have, with nothing crossing, and what they say goes there from then on, if
// that is quicker; and when it is there no longer what they open goes by the third.
func TestTheWayWithNoneBetweenIsLookedFor(t *testing.T) {
	var g *gate
	x := newMeshOf(t, 3, func(i int, c *mesh.Cert) {
		switch i {
		case 0:
			c.At = nil
		case 1:
			g = newGate(t, c.At[0], 0)
			c.At = []netip.AddrPort{g.at}
		case 2:
			further := newGate(t, c.At[0], 15*time.Millisecond)
			further.open.Store(true)
			c.At = []netip.AddrPort{further.at}
		}
	}, 0)
	a, b := x.nodes[0], x.nodes[1]
	eventually(t, "a session by the third", func() bool { return a.talksWith(b) && b.talksWith(a) })
	time.Sleep(500 * time.Millisecond)
	if a.x.Straight(b.id) {
		t.Fatal("there is a path where nothing gets through")
	}
	g.open.Store(true)
	began := time.Now()
	eventually(t, "a path with none between", func() bool { return a.x.Straight(b.id) && b.x.Straight(a.id) })
	if took := time.Since(began); took > time.Second {
		t.Errorf("found after %v", took)
	} else {
		t.Logf("found after %v", took.Round(time.Millisecond))
	}
	var took []time.Duration
	for range 11 {
		began := time.Now()
		if got, err := a.ask("tcp", a.inside(b, 80), "hello"); !strings.HasSuffix(got, "hello") {
			t.Fatalf("on it: %q, %v", got, err)
		}
		took = append(took, time.Since(began))
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("asked and answered in %v", took)
	if slices.Sort(took); took[5] > 10*time.Millisecond { // either way by the third takes 15 and more
		t.Errorf("an answer took %v: it does not go there and back with none between", took[5])
	}
	g.open.Store(false)
	for range 3 {
		if got, err := a.ask("tcp", a.inside(b, 80), "hello"); !strings.HasSuffix(got, "hello") {
			t.Fatalf("once it is shut again: %q, %v", got, err)
		}
	}
}

// Requests that go straight go on so when a way by a third is held beside it, which is twice
// as long: the word of the last before a pause that has yet to come is no reason to go round.
func TestARequestDoesNotGoTheLongWayRound(t *testing.T) {
	x := newMeshOf(t, 3, func(i int, c *mesh.Cert) {
		if i > 0 {
			g := newGate(t, c.At[0], 10*time.Millisecond)
			g.open.Store(true)
			c.At = []netip.AddrPort{g.at}
		}
		if i == 0 {
			c.At = nil
		}
	}, 0)
	a, b, third := x.nodes[0], x.nodes[1], x.nodes[2]
	eventually(t, "all talk", func() bool {
		return a.talksWith(b) && a.talksWith(third) && third.talksWith(b) && a.x.Straight(b.id)
	})
	by := byWay(third.id)
	held := func() bool {
		a.x.wmu.Lock()
		defer a.x.wmu.Unlock()
		return len(a.x.wires[wayTo{by: third.id, to: b.id}]) > 0
	}
	var took []time.Duration
	for len(took) < 13 {
		began := time.Now()
		if got, err := a.ask("tcp", a.inside(b, 80), "hello"); !strings.HasSuffix(got, "hello") {
			t.Fatalf("%q, %v", got, err)
		}
		if held() {
			took = append(took, time.Since(began))
		}
		time.Sleep(120 * time.Millisecond)
	}
	t.Logf("once there was a way by %v: %v", by, took)
	if slices.Sort(took); took[len(took)/2] > 32*time.Millisecond {
		t.Errorf("half of the requests took %v and more, where 20 ms would do", took[len(took)/2])
	}
}

// A machine that begins anew is had again a moment after it is there, and straight, though
// there is one between that it is had by as well.
func TestAMachineThatIsBackIsHadStraight(t *testing.T) {
	x := newMeshOf(t, 3, func(i int, c *mesh.Cert) {
		if i == 0 {
			c.At = nil
		}
	}, 0)
	a, b, third := x.nodes[0], x.nodes[1], x.nodes[2]
	for range 3 {
		eventually(t, "all talk", func() bool { return a.talksWith(b) && a.talksWith(third) && third.talksWith(b) && a.x.Straight(b.id) })
		b.stop()
		eventually(t, "the other has heard", func() bool { return !a.talksWith(b) })
		time.Sleep(300 * time.Millisecond)
		b.start(t)
		began := time.Now()
		eventually(t, "it is had straight again", func() bool { return a.talksWith(b) && a.x.Straight(b.id) })
		if took := time.Since(began); took > time.Second {
			t.Errorf("had again after %v", took)
		} else {
			t.Logf("had again after %v", took.Round(time.Millisecond))
		}
	}
}

// One that begins anew without having said that it would is had again as soon as it is heard
// of: the session that was with the program before is over.
func TestAMachineThatWasCutOffIsHadStraight(t *testing.T) {
	x := newMeshOf(t, 3, func(i int, c *mesh.Cert) {
		if i == 0 {
			c.At = nil
			return
		}
		g := newGate(t, c.At[0], 60*time.Millisecond)
		g.open.Store(true)
		c.At = []netip.AddrPort{g.at}
	}, 0)
	a, b, third := x.nodes[0], x.nodes[1], x.nodes[2]
	eventually(t, "all talk", func() bool { return a.talksWith(b) && a.talksWith(third) && third.talksWith(b) && a.x.Straight(b.id) })
	session := func() *nodeSession {
		a.x.mu.Lock()
		defer a.x.mu.Unlock()
		if n := a.x.near[b.id]; n != nil {
			return n.spoken()
		}
		return nil
	}
	was := session()
	_ = b.conn.Close()
	b.stop()
	b.conn = nil
	b.start(t)
	began := time.Now()
	eventually(t, "it is had straight again", func() bool { return session() != was && a.talksWith(b) && a.x.Straight(b.id) })
	took := time.Since(began)
	t.Logf("had again after %v", took)
	if took > waitForNode+time.Second {
		t.Error("it waits for what nobody answers")
	}
}

// Two machines that are no servers, and are nowhere to be sent to, have their session
// by way of a third; and once something crosses they go to each other's doors, where
// the third sees them, and have a path with none between. They follow a door that is
// opened anew, as it is when a machine's way out is another.
func TestTwoThatAreNoServersMeet(t *testing.T) {
	x := newMeshOf(t, 3, func(i int, c *mesh.Cert) {
		if i < 2 {
			c.At = nil
		}
	}, 0, 1)
	a, b := x.nodes[0], x.nodes[1]
	door := func(n *meshNode) netip.AddrPort { return n.x.server.conn.LocalAddr().(*net.UDPAddr).AddrPort() }
	straight := func(n, o *meshNode) bool { return (*n.x.direct.Load())[o.id] != nil }
	goes := func(n, o *meshNode) bool { return len((*n.x.doors.Load())[door(o)]) > 0 }
	crossing, err := a.prog.DialFrom(t.Context(), "udp", a.prog.at, a.inside(b, 9))
	if err != nil {
		t.Fatal(err)
	}
	defer crossing.Close()
	meet := func(when string) {
		t.Helper()
		began := time.Now()
		for !(straight(a, b) && straight(b, a) && (goes(a, b) || goes(b, a))) {
			if time.Since(began) > 30*time.Second {
				t.Fatalf("%s: they have not met in 30 s: %+v", when, a.x.State())
			}
			_, _ = crossing.Write([]byte("x"))
			time.Sleep(10 * time.Millisecond)
		}
		t.Logf("%s: met after %v", when, time.Since(began).Round(time.Millisecond))
	}
	meet("from nothing")
	for _, n := range x.nodes[:2] {
		was, d := door(n), n.x.server.conn.(*lateDoor)
		d.here = net.IPv4(192, 0, 2, 1) // no longer this machine's
		n.x.mu.Lock()
		for _, d := range n.x.dials {
			if d.stop != nil {
				d.c.mu.Lock()
				d.c.wayOut = net.IPv4(192, 0, 2, 1)
				d.c.mu.Unlock()
			}
		}
		n.x.places()
		n.x.mu.Unlock()
		if door(n) == was {
			t.Fatalf("the door is still at %v", was)
		}
		meet("a door opened anew")
	}
}

// A machine that is no server and says where it is reached has its door there: the
// port that its router forwards.
func TestADoorWhereTheOwnerSays(t *testing.T) {
	x := newMeshOf(t, 2, func(i int, c *mesh.Cert) {
		if i == 1 {
			c.At = nil
		}
	}, 0, 1)
	for end := time.Now().Add(10 * time.Second); (*x.nodes[1].x.direct.Load())[x.nodes[0].id] == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no session in 10 s")
		}
	}
	if at := x.nodes[0].x.server.conn.LocalAddr().String(); at != x.nodes[0].addr.String() {
		t.Errorf("its door is at %v, want %v", at, x.nodes[0].addr)
	}
}

// A door's reader goes on at the socket that takes another's place, and ends when it
// is told to, whichever it reads.
func TestADoorIsReadOnAcrossSockets(t *testing.T) {
	home := net.IPv4(127, 0, 0, 1)
	cfg := Config{wayOutOf: func(*net.UDPAddr) (net.IP, int, error) { return home, 0, nil }}
	to := netip.MustParseAddrPort("192.0.2.9:300")
	d := &lateDoor{opened: make(chan struct{})}
	open := func(port int) netip.AddrPort {
		t.Helper()
		if err := d.open(cfg, to, port); err != nil {
			t.Fatal(err)
		}
		return d.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	type read struct {
		n   int
		err error
	}
	reads := make(chan read)
	go func() {
		for {
			n, _, err := d.ReadFromUDP(make([]byte, 100))
			if reads <- (read{n, err}); err != nil {
				return
			}
		}
	}()
	first := open(0)
	if again := open(0); again != first {
		t.Errorf("opened twice: at %v, then at %v", first, again)
	}
	d.here = net.IPv4(192, 0, 2, 1)
	second := open(0)
	if second == first {
		t.Error("not opened anew")
	}
	if third := open(int(first.Port())); third != first {
		t.Errorf("at %v, want %v", third, first)
	}
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(first))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(make([]byte, 7)); err != nil {
		t.Fatal(err)
	}
	if r := <-reads; r != (read{7, nil}) {
		t.Errorf("read %+v, want the 7 bytes sent", r)
	}
	_ = d.SetReadDeadline(time.Now())
	if r := <-reads; !isTimeout(r.err) {
		t.Errorf("read %+v, want the deadline", r)
	}
	_ = d.Close()
	if _, err := d.WriteToUDP([]byte{1}, net.UDPAddrFromAddrPort(first)); err == nil {
		t.Error("written to when shut")
	}
}

// Where the others see a node's door is said when they agree on it: a router that
// shows it to each at another port shows it to one more at none of them. One that
// sees it elsewhere, by what stands before it alone, does not spoil that; one on
// this side of the router has no say; and IPv6 has no such router.
func TestWhereADoorIs(t *testing.T) {
	owner := mesh.NewOwner()
	key, err := mesh.Dir(t.TempDir()).Key()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := owner.Sign(mesh.Cert{Rank: 1, Serial: 1, Key: key.Public(), Name: "n"})
	if err != nil {
		t.Fatal(err)
	}
	m, err := mesh.New(owner.Net(), key, raw)
	if err != nil {
		t.Fatal(err)
	}
	x := NewMesh(m, nil, Config{wayOutOf: func(to *net.UDPAddr) (net.IP, int, error) {
		if to.IP.To4() == nil {
			return net.ParseIP("2001:db8::7"), 0, nil
		}
		return net.IPv4(192, 168, 1, 5), 0, nil
	}})
	const near, six = "192.168.1.5:4000 near", "[2001:db8::7]:4000 seen"
	for _, c := range []struct {
		at   string // the door
		seen []string
		want []string
	}{
		{"[::]:4000", []string{"203.0.113.7:500"}, []string{"203.0.113.7:500 seen", near, six}},
		{"[::]:4000", []string{"203.0.113.7:500", "203.0.113.7:500"}, []string{"203.0.113.7:500 seen", near, six}},
		{"[::]:4000", []string{"203.0.113.7:500", "203.0.113.7:501"}, []string{six}},
		{"[::]:4000", []string{"198.51.100.1:9", "203.0.113.7:500", "203.0.113.7:500"}, []string{"203.0.113.7:500 seen", near, six}},
		{"[::]:4000", []string{"203.0.113.7:501", "203.0.113.7:501", "203.0.113.7:500", "203.0.113.7:500"}, []string{"203.0.113.7:500 seen", near, six}},
		{"[::]:4000", []string{"203.0.113.7:500", "192.168.1.5:4000"}, []string{"203.0.113.7:500 seen", near, six}},
		{"[::]:4000", []string{"192.168.1.5:4000"}, []string{"192.168.1.5:4000 seen", six}},
		{"[::]:4000", nil, []string{six}},
		{"0.0.0.0:4000", []string{"203.0.113.7:500"}, []string{"203.0.113.7:500 seen", near}},
		{"", nil, nil},
	} {
		x.server = &Server{conn: &lateDoor{}}
		if c.at != "" {
			x.server.conn = wireAt{at: net.UDPAddrFromAddrPort(netip.MustParseAddrPort(c.at))}
		}
		clear(x.seen)
		for i, a := range c.seen {
			x.seen[mesh.ID{byte(i + 1)}] = netip.MustParseAddrPort(a)
		}
		x.reach(time.Now())
		var got []string
		for _, p := range x.place {
			got = append(got, p.Addr.String()+map[bool]string{true: " seen"}[p.Seen]+map[bool]string{true: " near"}[p.Near])
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("a door at %q, seen at %v: said to be at %v, want %v", c.at, c.seen, got, c.want)
		}
	}
}

// A machine whose router lets the others in to it is also said to be on the network there,
// and one behind the same router goes to it by that; one behind another does not, and for one
// that has the public address itself there is no other.
func TestBehindOneRouter(t *testing.T) {
	owner := mesh.NewOwner()
	forwarded := netip.MustParseAddrPort("203.0.113.7:15300")
	var keys []mesh.Key
	var certs [][]byte
	for i, at := range [][]netip.AddrPort{nil, {forwarded}} {
		key, err := mesh.Dir(t.TempDir()).Key()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := owner.Sign(mesh.Cert{Rank: uint32(i + 1), Serial: 1, Key: key.Public(), Name: string(rune('a' + i)), At: at})
		if err != nil {
			t.Fatal(err)
		}
		keys, certs = append(keys, key), append(certs, raw)
	}
	of := func(i int, here net.IP) *Mesh {
		m, err := mesh.New(owner.Net(), keys[i], certs...)
		if err != nil {
			t.Fatal(err)
		}
		x := NewMesh(m, nil, Config{wayOutOf: func(*net.UDPAddr) (net.IP, int, error) { return here, 0, nil }})
		x.server = &Server{conn: wireAt{at: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("0.0.0.0:15300"))}}
		return x
	}
	server := mesh.ID{9}
	for _, c := range []struct {
		here net.IP // the machine with the port, on its network
		seen string // where a comes from, outside
		want []netip.AddrPort
	}{
		{net.IPv4(192, 168, 1, 9), "203.0.113.7", []netip.AddrPort{netip.MustParseAddrPort("192.168.1.9:15300")}},
		{net.IPv4(192, 168, 1, 9), "198.51.100.4", nil},
		{net.IPv4(203, 0, 113, 7), "203.0.113.7", nil},
	} {
		a, b := of(0, net.IPv4(192, 168, 1, 5)), of(1, c.here)
		b.reach(time.Now())
		b.m.Due(b.m.Next(time.Now()), func(mesh.ID) int { return 1200 }) // it says so a moment later
		for _, raw := range b.m.All() {
			if _, err := a.m.Add(raw, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		a.from[server] = netip.MustParseAddr(c.seen)
		if got := a.meet(b.m.Self()); !slices.Equal(got, c.want) {
			t.Errorf("one at %v, and one that comes from %s: %v beside where it is reached, want %v", c.here, c.seen, got, c.want)
		}
	}
}

type wireAt struct {
	packetWire
	at net.Addr
}

func (w wireAt) LocalAddr() net.Addr { return w.at }

func other(n, a, b *meshNode) *meshNode {
	if n == a {
		return b
	}
	return a
}

// Two nodes that have no way to each other but a third: they have a session all
// the same, made by way of it, and what they open to one another goes on that. The third
// hands on what it cannot read; without the right to, it does not.
func TestNodesMeetByWayOfAThird(t *testing.T) {
	for _, may := range []bool{true, false} {
		x := newMeshOf(t, 3, func(i int, c *mesh.Cert) {
			if i < 2 {
				// It is said to be where nobody listens: it can only go to the others.
				c.At = []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 9)}
			}
			if i == 2 && !may {
				c.Can = mesh.Exit
			}
		})
		a, b, third := x.nodes[0], x.nodes[1], x.nodes[2]
		has := func(n, other *meshNode) bool {
			n.x.mu.Lock()
			defer n.x.mu.Unlock()
			return n.x.near[other.id] != nil
		}
		end := time.Now().Add(30 * time.Second)
		if !may {
			end = time.Now().Add(6 * time.Second)
		}
		for !(has(a, b) && has(b, a)) && time.Now().Before(end) {
			time.Sleep(20 * time.Millisecond)
		}
		if met := has(a, b) && has(b, a); met != may {
			t.Fatalf("the third may hand on: %v; the two have a session: %v", may, met)
		}
		if !may {
			for _, n := range x.nodes {
				n.stop()
			}
			continue
		}
		if by := a.x.State().By; by[b.id] != third.id || len(by) != 1 {
			t.Errorf("one goes by way of %v", by)
		}
		if (*a.x.direct.Load())[b.id] != nil || (*a.x.direct.Load())[third.id] == nil {
			t.Fatal("a path by way of another node counts as one with none between, or the other way about")
		}
		for _, p := range [][2]*meshNode{{a, b}, {b, a}, {a, third}} {
			from, to := p[0], p[1]
			if got, err := from.ask("tcp", from.inside(to, 80), "hello"); got != "tcp "+to.inside(from, 0).Addr().String()+" 10.9.0.2:80 hello" {
				t.Fatalf("over a connection between two came %q, %v", got, err)
			}
		}
		if st := third.x.State(); st.Handed == 0 || a.x.State().Handed != 0 {
			t.Fatalf("handed on by the third %d bytes, by one of the two %d", st.Handed, a.x.State().Handed)
		}
		for _, n := range []*meshNode{a, b} {
			// The longest datagram the two make goes by the third.
			n.x.mu.Lock()
			most, room := n.x.near[other(n, a, b).id].spoken().link.Params().MaxWire, n.x.near[third.id].spoken().link.MaxVia()
			n.x.mu.Unlock()
			if room < most {
				t.Fatalf("a datagram of %d bytes between the two, and the third takes %d", most, room)
			}
		}
	}
}

// Servers that hold one another's certificates make sessions and come to hold one
// map, by which each has a session with each; one that starts anew, with or
// without what it had, is among them again; and one the owner puts out is put out
// by all, though only one was told.
func TestNodesHoldOneMap(t *testing.T) {
	x := newMeshOf(t, 5, func(i int, c *mesh.Cert) {})
	nodes := x.nodes
	// agree waits until every one of these holds the same, and each has a session
	// with each of the rest and says so.
	agree := func(why string, of []*meshNode) {
		t.Helper()
		from := time.Now()
		for {
			same := true
			first := of[0].x.State().Digest
			for _, n := range of {
				st := n.x.State()
				n.x.mu.Lock()
				same = same && st.Digest == first && len(n.x.near) == len(of)-1 // and not what it held when it was stopped
				n.x.mu.Unlock()
				for _, m := range st.Nodes {
					if slices.ContainsFunc(of, func(o *meshNode) bool { return o.id == m.ID }) {
						same = same && len(m.Said.Links) == len(of)-1
					}
				}
			}
			if same {
				t.Logf("%s: one map after %v", why, time.Since(from).Round(time.Millisecond))
				return
			}
			if time.Since(from) > 20*time.Second {
				for _, n := range of {
					t.Logf("%+v", n.x.State())
				}
				t.Fatalf("%s: no one map in 20 s", why)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	agree("from nothing", nodes)

	nodes[1].stop()
	nodes[1].start(t)
	agree("one started anew", nodes)

	nodes[2].stop()
	if err := os.Remove(string(nodes[2].dir) + "/map"); err != nil {
		t.Fatal(err)
	}
	nodes[2].start(t)
	agree("one started anew, with no memory", nodes)

	nodes[0].take(t, x.sign(t, 3, func(c *mesh.Cert) { c.Serial, c.Can = 2, mesh.Revoked }))
	agree("one put out", slices.Delete(slices.Clone(nodes), 3, 4))
	for from := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		nodes[3].x.mu.Lock()
		left, out := len(nodes[3].x.near), nodes[3].x.m.Node(nodes[3].id).Cert.Can == mesh.Revoked
		nodes[3].x.mu.Unlock()
		if left == 0 && out {
			break // it was told
		}
		if time.Since(from) > 5*time.Second {
			t.Fatalf("the one put out has %d sessions, and knows of it: %v", left, out)
		}
	}
}

// A machine comes into the network by one line, from nothing: it calls as the invitation, or
// where nobody there can be called is called, is heard of by all, and from then on is itself,
// also when it starts anew.
func TestAMachineComesInByALine(t *testing.T) {
	for _, called := range []bool{false, true} {
		t.Run(map[bool]string{false: "it calls", true: "it is called"}[called], func(t *testing.T) { comesIn(t, called) })
	}
}

func comesIn(t *testing.T, called bool) {
	count, alone := 2, []int{}
	if called { // a laptop at home, and nothing else
		count, alone = 1, []int{0}
	}
	x := newMeshOf(t, count, func(i int, c *mesh.Cert) {
		if i == 1 {
			c.Can = mesh.Serves
		}
		if called {
			c.At = nil
		}
	}, alone...)
	laptop, all := x.nodes[0], slices.Clone(x.nodes)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	late := &meshNode{dir: mesh.Dir(t.TempDir()), addr: conn.LocalAddr().(*net.UDPAddr).AddrPort(), alone: !called}
	_ = conn.Close()
	a := mesh.Ask{Do: "invite", Can: "own"}
	if called {
		if _, err := laptop.x.Do(a); !errors.Is(err, mesh.ErrNobody) {
			t.Fatalf("a machine was invited that has nobody to call: %v", err)
		}
		a.Can, a.At = "server", []string{late.addr.String()}
	} else {
		eventually(t, "the two are in touch", func() bool { return laptop.talksWith(x.nodes[1]) })
		if _, err := x.nodes[1].x.Do(a); err == nil {
			t.Fatal("a server that may not invite did")
		}
	}
	got, err := laptop.x.Do(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := late.dir.Join(got.Line, "late"); err != nil {
		t.Fatal(err)
	}
	late.start(t)
	k, err := late.dir.Key()
	if err != nil {
		t.Fatal(err)
	}
	late.id = k.Public().ID()
	can, _ := mesh.ParseRights(a.Can)
	in := func(n *meshNode) bool {
		st := n.x.State()
		return slices.ContainsFunc(st.Nodes, func(o mesh.Node) bool {
			return o.ID == late.id && o.Cert.Can == can && o.Said.Version > 0 && (!called || slices.Equal(o.Cert.At, []netip.AddrPort{late.addr}))
		}) && len(st.Asked) == 0 && len(st.Nodes) == len(all)+1
	}
	began := time.Now()
	eventually(t, "it is in, and the invitation is not", func() bool { return in(late) && !slices.ContainsFunc(all, func(n *meshNode) bool { return !in(n) }) })
	t.Logf("in after %v", time.Since(began).Round(time.Millisecond))
	eventually(t, "it talks to all", func() bool { return !slices.ContainsFunc(all, func(n *meshNode) bool { return !late.talksWith(n) }) })
	from, to := late, all[len(all)-1]
	if called {
		from, to = to, late
	}
	eventually(t, "one has something of the other's", func() bool {
		got, _ := from.ask("tcp", from.inside(to, 80), "hello")
		return strings.HasSuffix(got, " 10.9.0.2:80 hello")
	})
	if b, err := os.ReadFile(string(late.dir) + "/network"); err != nil || strings.Contains(string(b), "join") {
		t.Fatalf("it would go by the invitation again: %s, %v", b, err)
	}
	late.stop()
	late.start(t)
	eventually(t, "it talks to the first again", func() bool { return late.talksWith(laptop) && laptop.talksWith(late) })
	if !in(late) {
		t.Fatal("started anew it is not what it was")
	}
}
