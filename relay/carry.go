// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// Sessions carried by a chain.
//
// A relay opens what it carries, so through a plain chain the two ends' keys,
// who the client is and the streams between them are cut at every relay.
// Here the two ends keep a session of their own and the chain carries its
// datagrams as any application's: the client's wire is a channel of the chain
// (CarryPort), and the server at the far end reads that channel as a socket
// (NewCarrier). A relay sees only bytes sealed under keys it does not have.
//
// A channel is two bytes before each datagram. Nothing opens or closes one:
// the client takes a new number for each wire it would have dialled, and the
// far end takes a channel it has not seen for a new peer, so a lossy chain
// has no exchange to lose.
//
// The session inside leaves error correction, size shaping, a look and pacing
// to the hops. Its stream packets go bare (classed): no hop repairs them or
// holds them for order, since the stream layer does both. Over two emulated
// hops of 50 Mbit/s, 40 ms and a tenth lost, a carried download ran at 26
// Mbit/s with the hops repairing and ordering, 5 with them ordering only, and
// 33 bare, as fast as the same session straight over the path. An end without
// crypto.CapCarry is sent them as datagrams, behind their channel.

// carryHdr is the channel number before each carried datagram.
const carryHdr = 2

// classed is a carried packet as a hop is to take it: a datagram, its channel
// before it, which the hop repairs and orders like any other; or, bare, a
// packet the hop is only to pass on, its channel beside it.
type classed struct {
	b       []byte
	channel uint32
	bare    bool
}

// datagram is a bare packet as a datagram: for a hop that takes none bare.
func (c classed) datagram() []byte {
	d := make([]byte, carryHdr+len(c.b))
	binary.BigEndian.PutUint16(d, uint16(c.channel))
	copy(d[carryHdr:], c.b)
	return d
}

// carriedPacket is a copy of b for channel: bare, or as a datagram.
func carriedPacket(b []byte, channel uint32, bare bool) classed {
	c := classed{b: b, channel: channel}
	if !bare {
		return classed{b: c.datagram()}
	}
	c.b, c.bare = append([]byte(nil), b...), true
	return c
}

// encodeBare seals a bare packet for a link whose two ends take them, when it
// fits one datagram there.
func encodeBare(l *link.Link, c classed) ([]byte, bool) {
	if !l.Has(crypto.CapCarry) {
		return nil, false
	}
	w, err := l.EncodeStream(c.channel, c.b, false)
	return w, err == nil
}

// barePort is the application of a client that carries for others: it says
// which of what it sends goes bare, and takes what came bare.
type barePort interface {
	nextOut() (classed, error)
	bareIn(channel uint32, pkt []byte)
}

// bareUpstream is the same of a server session's upstream.
type bareUpstream interface {
	bareUp(channel uint32, pkt []byte)
	nextBack() (classed, error)
}

// bareWire is a client's wire that is a chain's channel, and bareWriter a
// server's: they send what the chain is to pass on bare.
type bareWire interface {
	writeBare(b []byte) (int, error)
}

type bareWriter interface {
	writeBareToUDP(b []byte, addr *net.UDPAddr) (int, error)
}

// takeClassed is the next of q: at once when one waits, as it does under
// load, and otherwise within a second (errUpTimeout) or until done.
func takeClassed(q chan classed, done <-chan struct{}) (classed, error) {
	select {
	case c := <-q:
		return c, nil
	default:
	}
	t := time.NewTimer(time.Second)
	defer t.Stop()
	select {
	case c := <-q:
		return c, nil
	case <-done:
		return classed{}, net.ErrClosed
	case <-t.C:
		return classed{}, errUpTimeout
	}
}

// asDatagram is c as an application that knows no classes reads it.
func asDatagram(c classed, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	if c.bare {
		return c.datagram(), nil
	}
	return c.b, nil
}

// shed counts what the queues below had no room for.
var shed eventLog

// offer puts v in q, or sheds it when q is full, as a full socket buffer
// does, and says so now and then: to the ends it is loss, and of no path.
func offer[T any](q chan<- T, v T, way string) {
	select {
	case q <- v:
	default:
		if n, due := shed.count(time.Now()); due {
			log.Printf("relay: dropped %d carried packet(s), the latest %s: %d were waiting already", n, way, cap(q))
		}
	}
}

// carryQueue is how many datagrams wait each way where a carried wire meets
// the chain: what a socket's buffer is to a socket.
const carryQueue = 1024

// CarryPort is the application of a chain's client when what the chain
// carries is sessions: hand it to NewPacketClient for the client of the first
// relay, and to NewCarriedClient for each session that goes through the chain.
type CarryPort struct {
	out    chan classed // what the sessions send, for the chain
	closed chan struct{}
	once   sync.Once

	mu    sync.Mutex
	chans map[uint16]*carriedConn
	last  uint16

	cameBare atomic.Uint64 // packets the chain brought bare
}

// NewCarryPort makes the port between a chain's client and the sessions it
// carries.
func NewCarryPort() *CarryPort {
	return &CarryPort{out: make(chan classed, carryQueue), closed: make(chan struct{}), chans: make(map[uint16]*carriedConn)}
}

// ReadPacket is what the chain's client sends next.
func (p *CarryPort) ReadPacket() ([]byte, error) { return asDatagram(p.nextOut()) }

func (p *CarryPort) nextOut() (classed, error) { return takeClassed(p.out, p.closed) }

// WritePacket takes what the chain brought: a datagram for the channel it
// names, dropped when that channel is not open.
func (p *CarryPort) WritePacket(pkt []byte) error {
	if len(pkt) >= carryHdr {
		p.deliver(uint32(binary.BigEndian.Uint16(pkt)), pkt[carryHdr:])
	}
	return nil
}

func (p *CarryPort) bareIn(channel uint32, pkt []byte) {
	p.cameBare.Add(1)
	p.deliver(channel, append([]byte(nil), pkt...)) // pkt is in the reader's buffer
}

func (p *CarryPort) deliver(channel uint32, pkt []byte) {
	if channel > 0xffff {
		return
	}
	p.mu.Lock()
	c := p.chans[uint16(channel)]
	p.mu.Unlock()
	if c != nil {
		offer(c.in, pkt, "for a session here")
	}
}

// Close ends the port: the wires dialled on it read no more.
func (p *CarryPort) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

// dial opens a channel: the wire of one handshake and of the session it makes.
func (p *CarryPort) dial() (*carriedConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for range 1 << 16 {
		p.last++
		if _, taken := p.chans[p.last]; p.last != 0 && !taken {
			c := &carriedConn{p: p, channel: p.last, in: make(chan []byte, carryQueue), closed: make(chan struct{}), moved: make(chan struct{}, 1)}
			p.chans[p.last] = c
			return c, nil
		}
	}
	return nil, errors.New("relay: every channel of the chain is in use")
}

// carriedConn is a client's wire through a chain: a wireConn.
type carriedConn struct {
	p       *CarryPort
	channel uint16
	in      chan []byte
	closed  chan struct{}
	once    sync.Once

	mu       sync.Mutex
	deadline time.Time
	moved    chan struct{} // the deadline was set: a read under way looks at it again
}

func (c *carriedConn) Read(b []byte) (int, error) {
	for {
		select {
		case d := <-c.in:
			return copy(b, d), nil
		default:
		}
		c.mu.Lock()
		deadline := c.deadline
		c.mu.Unlock()
		var late <-chan time.Time
		var t *time.Timer
		if !deadline.IsZero() {
			if !time.Now().Before(deadline) {
				return 0, os.ErrDeadlineExceeded
			}
			t = time.NewTimer(time.Until(deadline))
			late = t.C
		}
		var d []byte
		var err error
		again := false
		select {
		case d = <-c.in:
		case <-late:
			err = os.ErrDeadlineExceeded
		case <-c.closed:
			err = net.ErrClosed
		case <-c.p.closed:
			err = net.ErrClosed
		case <-c.moved:
			again = true
		}
		if t != nil {
			t.Stop()
		}
		if !again {
			return copy(b, d), err
		}
	}
}

func (c *carriedConn) Write(b []byte) (int, error) { return c.send(b, false) }

func (c *carriedConn) writeBare(b []byte) (int, error) { return c.send(b, true) }

func (c *carriedConn) send(b []byte, bare bool) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case c.p.out <- carriedPacket(b, uint32(c.channel), bare):
	default: // shed, as a full socket buffer does
	}
	return len(b), nil
}

// SetReadDeadline bounds reads, the one under way too, as a socket's does: a
// client that has made its session again ends its read of the old wire so.
func (c *carriedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	select {
	case c.moved <- struct{}{}:
	default:
	}
	return nil
}

func (c *carriedConn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.p.mu.Lock()
		delete(c.p.chans, c.channel)
		c.p.mu.Unlock()
	})
	return nil
}

// carriedFar stands for the server at the far end of a chain where a client
// wants an address: the chain has the address, the session inside has none.
var carriedFar = &net.UDPAddr{IP: net.IP{0xfd, 'c', 'a', 'r', 'r', 'i', 'e', 'd', 0, 0, 0, 0, 0, 0, 0, 1}, Port: 1}

// NewCarriedClient is a client whose session goes through a chain: port is
// the application of the chain's client (NewPacketClient), and app this
// client's own. What cfg says of the wire is left to the hops; its MaxWire is
// to be what the chain carries in one datagram less CarriedOverhead.
func NewCarriedClient(app PacketIO, port *CarryPort, cfg Config, keepalive time.Duration) *Client {
	cfg = carriedConfig(cfg)
	cfg.carry = port
	cfg.wayOutOf = func(*net.UDPAddr) (net.IP, error) { return carriedFar.IP, nil } // the chain's client watches the way out
	return &Client{app: app, servers: []*net.UDPAddr{carriedFar}, cfg: cfg, keepalive: keepalive, silence: make(chan *link.Link, 1)}
}

// NewCarriedClientVia is NewCarriedClient with a chain of its own: relays are
// the addresses of the chain's first relay, and hop the chain's settings,
// under its key. Start starts the chain first, and Hops gives its hops.
func NewCarriedClientVia(app PacketIO, relays []*net.UDPAddr, hop, cfg Config, keepalive time.Duration) *Client {
	port := NewCarryPort()
	c := NewCarriedClient(app, port, cfg, keepalive)
	hop.OnSession = nil // the session with the relay is not the one streams are of
	c.chain = NewPacketClient(port, relays, hop, keepalive)
	return c
}

// CarriedOverhead is what a carried session adds to each of its datagrams:
// the channel.
const CarriedOverhead = carryHdr

// carriedConfig is cfg without what a chain does for the session it carries:
// repairs, the sizes kept clear of, the look and the rest are each hop's.
func carriedConfig(cfg Config) Config {
	cfg.FEC = FECConfig{}
	cfg.Win = sizing.Window{}
	cfg.Calibrate, cfg.CC = false, false
	cfg.Obfs, cfg.ObfsPrefix, cfg.Look, cfg.LookName, cfg.LookTarget = false, "", "", "", ""
	cfg.Transport, cfg.Paths, cfg.Hop, cfg.Autotune = "", 1, 0, 0
	cfg.Control = nil
	return cfg
}

// NewCarrier is the server of a chain's last hop where what the chain carries
// is sessions. It returns the wire they come in on: another server runs on it
// as on a socket, under its own keys, and each channel of each client of this
// one is a peer to it.
func NewCarrier(conn packetWire, cfg Config) (*Server, packetWire) {
	w := &carriedWire{in: make(chan carriedDatagram, carryQueue), closed: make(chan struct{}), carriers: make(map[uint32]*carrier)}
	cfg.bare = true
	s := NewServer(conn, nil, cfg)
	s.newUpstream = func(context.Context, uint32) (upConn, error) { return w.join(), nil }
	return s, w
}

// Carried is where a VPN server takes the last hop of chains that carry
// sessions with it (Config.Carried).
type Carried struct {
	// Conn is the wire the last hop comes to: what ListenWire or ListenPorts
	// returns. The caller closes it.
	Conn packetWire
	// PSK is the last hop's key: the chain's, not the server's. A relay that
	// held the server's key could answer the server's clients in its place.
	PSK []byte
}

// hopCost is what a hop's own framing takes of each datagram: at the default
// -mtu, 1452, it carries 1380, a TUN's MTU over one hop.
const hopCost = 1452 - 1380

// CarriedSizes is, for a session carried by a chain whose hop from this end
// puts datagrams of up to hopMaxWire on the wire (0: the default -mtu), the
// session's MaxWire and the MTU for its TUN. A hop further on with a smaller
// -mtu splits what does not fit.
func CarriedSizes(hopMaxWire int) (maxWire, mtu int) {
	if hopMaxWire <= 0 {
		hopMaxWire = 1452
	}
	maxWire = hopMaxWire - hopCost - carryHdr
	return maxWire, maxWire - crypto.Overhead - frame.DataHdr
}

// alsoCarried starts, where cfg says so, the server of chains' last hops, and
// on the wire of what they carry one more server of the hub.
func alsoCarried(ctx context.Context, hub *tunHub, cfg Config) {
	if cfg.Carried == nil || cfg.Carried.Conn == nil {
		return
	}
	hop := cfg
	hop.PSK, hop.Peers, hop.Streams, hop.Transport = cfg.Carried.PSK, nil, false, "udp"
	carrier, wire := NewCarrier(cfg.Carried.Conn, hop)
	inner := carriedConfig(cfg)
	inner.MaxWire, _ = CarriedSizes(cfg.MaxWire)
	srv := newMultiTunServerHub(wire, hub, inner)
	for name, run := range map[string]func(context.Context) error{"the last hop of chains": carrier.Run, "sessions that chains carry": srv.Run} {
		go func() {
			if err := run(ctx); err != nil && ctx.Err() == nil {
				cfg.notef("the server for %s stopped: %v", name, err)
			}
		}()
	}
}

// carriedWire is the wire of carried sessions at the far end: a packetWire.
// A peer's address there names the session of the chain that brought it and
// its channel: where an answer goes back.
type carriedWire struct {
	in     chan carriedDatagram
	closed chan struct{}
	once   sync.Once

	mu       sync.Mutex
	carriers map[uint32]*carrier
	last     uint32
	deadline time.Time

	cameBare atomic.Uint64 // packets the chain brought bare
}

type carriedDatagram struct {
	b    []byte
	from *net.UDPAddr
}

// carriedPeer is the address of a channel of a carrier, and carrierOf reads
// it back.
func carriedPeer(id uint32, channel uint16) *net.UDPAddr {
	ip := net.IP{0xfd, 'c', 'a', 'r', 'r', 'i', 'e', 'd', 0, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(ip[12:], id)
	return &net.UDPAddr{IP: ip, Port: int(channel)}
}

func carrierOf(addr *net.UDPAddr) (id uint32, channel uint16, ok bool) {
	if addr == nil || len(addr.IP) != net.IPv6len || string(addr.IP[:8]) != "\xfdcarried" || addr.Port < 1 || addr.Port > 0xffff {
		return 0, 0, false
	}
	return binary.BigEndian.Uint32(addr.IP[12:]), uint16(addr.Port), true
}

func (w *carriedWire) join() *carrier {
	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		w.last++
		if _, taken := w.carriers[w.last]; w.last != 0 && !taken {
			break
		}
	}
	c := &carrier{w: w, id: w.last, back: make(chan classed, carryQueue), closed: make(chan struct{})}
	w.carriers[c.id] = c
	return c
}

func (w *carriedWire) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	select {
	case d := <-w.in:
		return copy(b, d.b), d.from, nil
	default:
	}
	w.mu.Lock()
	deadline := w.deadline
	w.mu.Unlock()
	var late <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		late = t.C
	}
	select {
	case d := <-w.in:
		return copy(b, d.b), d.from, nil
	case <-late:
		return 0, nil, os.ErrDeadlineExceeded
	case <-w.closed:
		return 0, nil, net.ErrClosed
	}
}

func (w *carriedWire) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return w.send(b, addr, false)
}

func (w *carriedWire) writeBareToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return w.send(b, addr, true)
}

func (w *carriedWire) send(b []byte, addr *net.UDPAddr, bare bool) (int, error) {
	if id, channel, ok := carrierOf(addr); ok {
		w.mu.Lock()
		c := w.carriers[id]
		w.mu.Unlock()
		if c != nil {
			offer(c.back, carriedPacket(b, uint32(channel), bare), "on its way back into the chain")
		}
	}
	return len(b), nil
}

func (w *carriedWire) SetReadDeadline(t time.Time) error {
	w.mu.Lock()
	w.deadline = t
	w.mu.Unlock()
	return nil
}

func (w *carriedWire) LocalAddr() net.Addr { return carriedFar }

func (w *carriedWire) Close() error {
	w.once.Do(func() { close(w.closed) })
	return nil
}

// carrier is one session of the chain at the far end, as the upstream of
// that session: what it decodes goes to the carried wire, and what the
// server on that wire sends to its channels comes back through it.
type carrier struct {
	w      *carriedWire
	id     uint32
	back   chan classed
	closed chan struct{}
	once   sync.Once
}

func (c *carrier) WriteApp(app []byte) error {
	if len(app) >= carryHdr {
		c.deliver(uint32(binary.BigEndian.Uint16(app)), app[carryHdr:])
	}
	return nil
}

func (c *carrier) bareUp(channel uint32, pkt []byte) {
	c.w.cameBare.Add(1)
	c.deliver(channel, pkt)
}

func (c *carrier) deliver(channel uint32, pkt []byte) {
	if channel == 0 || channel > 0xffff {
		return
	}
	offer(c.w.in, carriedDatagram{append([]byte(nil), pkt...), carriedPeer(c.id, uint16(channel))}, "come out of the chain")
}

func (c *carrier) ReadApp() ([]byte, error) { return asDatagram(c.nextBack()) }

func (c *carrier) nextBack() (classed, error) { return takeClassed(c.back, c.closed) }

func (c *carrier) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.w.mu.Lock()
		delete(c.w.carriers, c.id)
		c.w.mu.Unlock()
	})
	return nil
}
