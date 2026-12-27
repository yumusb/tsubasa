// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package relay is the deployable plumbing: a Server that terminates tsubasa
// sessions and forwards their payloads to an upstream UDP service, and a Client
// that accepts plain UDP locally and tunnels it to the Server. The size-window
// shaping, framing and crypto all live below this layer in package link.
//
//	app  ──udp──▶  Client(:local)  ──tsubasa wire──▶  Server(:wan)  ──udp──▶  upstream
//	     ◀──udp──            ◀──tsubasa wire──                 ◀──udp──
//
// One Client carries one local application (e.g. a WireGuard interface or a
// QUIC application); run several Clients for several peers. The Server tracks
// each peer as its own keyed session and gives each its own upstream socket.
package relay

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/calib"
	"github.com/AFK-in-RL/tsubasa/internal/cc"
	"github.com/AFK-in-RL/tsubasa/internal/due"
	"github.com/AFK-in-RL/tsubasa/internal/fec"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
	"github.com/AFK-in-RL/tsubasa/internal/reorder"
	"github.com/AFK-in-RL/tsubasa/internal/report"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/netcfg"
	"github.com/AFK-in-RL/tsubasa/news"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

const maxDatagram = 65535

// Config is shared by Server and Client; both ends must agree on PSK and Policy.
// Win/MaxWire are the *starting* shaping parameters; with Calibrate set, the
// client discovers the real window at runtime and pushes it to the server.
type Config struct {
	PSK       []byte
	Win       sizing.Window
	MaxWire   int
	Policy    sizing.Policy
	Idle      time.Duration  // Server: reap sessions idle this long (0 -> 120s)
	Calibrate bool           // Client: run self-calibration after handshake
	Calib     calib.Settings // Client: calibration tuning (MaxWire/Logger filled in if unset)
	FEC       FECConfig      // forward error correction
	Measure   bool           // send periodic ACKs so RTT/bandwidth can be estimated
	CC        bool           // pace application datagrams at the path's rate (implies Measure)
	Report    time.Duration  // Client: emit a scorecard every interval (0 = off)
	OnReport  func(string)   // Client: sink for rendered scorecards (default: Logger)
	Hellos    *Hellos        // Client, under a look: which servers take a browser's hello; shared, or nil for one of its own
	News      *news.News     // Client: told of everything there is to see of the session: a datagram has come, a path or the session is another, or is silent
	// OnSession (clients), if set, is told whether a session just made carries
	// streams: of the first, and of any that differs from the last in that or
	// in the server it is with.
	OnSession func(server string, streams bool)
	// Inner is the inner networks a client holds: its adapter's addresses.
	// It says them to a server of several clients when its session is made,
	// which then sends it what is for them before it has sent anything. Such a
	// server has its own here, which are no client's to have.
	Inner []netip.Prefix
	// Servers (a client whose adapter is its own) says which addresses the tunnel's
	// servers are at. What the system puts into the adapter for one of them is not
	// carried: it does so while it has no other way there, as on a machine that
	// changes networks, with the session's own packets, and each would make another.
	Servers    func(netip.Addr) bool
	Workers    int           // Server: parallel receive workers via SO_REUSEPORT (Linux; <=1 -> single)
	Autotune   time.Duration // Client: try the obfuscation's prefixes and keep the one that loses less, this often (0 = off)
	Obfs       bool          // Client: wrap the wire in the PSK-keyed obfuscation layer (a server answers in what its client wears)
	ObfsPrefix string        // what a datagram begins with under Obfs: "none", nothing that is known; "tls", as a TLS record does; "", what suits the wire (obfsMode)
	// Look (Client) is how the wire looks to someone watching it. "": as Obfs
	// says. "quic": a session opens as a browser's QUIC handshake and every
	// packet after is a QUIC short-header packet, in the obfuscation's place.
	// See look.go. A server answers a look whether it has one or not.
	Look string
	// LookName (Client) is the name of the site the look's handshake asks for.
	LookName string
	// TwoKeys (Client) says that the server takes a look's hello as a browser
	// makes it, for as long as nothing else is known (Hellos): its link says so.
	TwoKeys bool
	// LookTarget (Server) is the real site, host:port, that who is no client is
	// carried to: over UDP within three times what he has sent, over TCP as he
	// came. Empty: the sites the clients' looks ask for, at port 443
	// (serverLook.follow).
	LookTarget string
	auto       bool // Transport was "auto", and is what on made of it
	// Also (client) is further ways to the server: an address of its own, an
	// IPv6 one beside its IPv4 one say, where it listens on the same ports
	// (port 0), or a port of a host that forwards to it. Flows are tried on
	// them as on its ports (explore.go).
	Also      []netip.AddrPort
	Transport string // datagram wire: "" / "udp" (default), "faketcp", or "auto" (UDP, and a path under TCP headers where that delivers more: undertcp.go)
	// Control, if set, is run on every socket a client opens to its server,
	// before it is connected (as net.Dialer.Control). A client that routes the
	// host's traffic into its own tunnel binds its wire to the physical
	// interface with it, so that the wire never rides in the tunnel.
	Control func(network, address string, c syscall.RawConn) error
	// Dial (Server), if set, opens what a stream asks for -- network "tcp" or
	// "udp", addr as the client gave it -- in place of the server's own
	// dialer and of what that refuses (dialTarget).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// FreePorts (Server), if set, says that the UDP ports of the host which no program has lead
	// to the one that is listened on (netcfg.ServerRules), and whether the flow from an address
	// came by one of them (freePorts).
	FreePorts func(from netip.AddrPort) bool
	// Users (servers), if set, is where this server's clients are changed
	// while it runs and counted, with the other servers of the process made
	// with it (users.go).
	Users *Users
	// Mesh (Server), if set, makes this server a node of a network (mesh.go),
	// which has its Users. node (a node's client) is the node it is to be with.
	Mesh        *Mesh
	node        mesh.ID
	further     func() []netip.AddrPort // Also, as it stands (a node's client): the ways by other nodes come and go
	straight    func() []netip.AddrPort // of those, where the node can be sent to by anyone: a flow under TCP headers goes nowhere else
	ask         *ask                    // whose handshake it is (asknode.go)
	door        bool                    // the session's first path is from the door (door.go)
	wayRoom     int                     // what a session between nodes leaves of a datagram for one that goes by way of another (ofNode)
	Reorder     bool                    // resequence the received inner stream (undo path reordering so inner TCP doesn't false-retransmit); receiver-local, no peer agreement needed
	ReorderHold time.Duration           // max hold for a missing packet before treating it as lost (default 40ms; kept above the FEC flush interval so a reconstructed packet fills the gap before it is skipped)
	// ReorderDepth is how many sequence numbers past the packet it waits for
	// the reorder buffer keeps slots for (default 256; made a power of two).
	// A packet further ahead than that has the buffer give the wait up.
	ReorderDepth int
	Logger       *log.Logger
	Paths        int // Client: sockets to the server, each a path of the session with a source port of its own (0 or 1: one)
	// Hop (Client): after about this long a session that has carried
	// something is left at its next rest for a new one, made from fresh source
	// ports with a handshake of its own, as a reconnection is: the new one is
	// serving before the old one is let go, and streams go on across it. To an
	// observer a session is then a flow of minutes to one address and port,
	// not of days. 0: under a look lookHop, for what it looks like does not
	// last for days either, and otherwise never; negative: never.
	Hop time.Duration
	// Rests (Client): all that is open in the session is streams and exchanges of datagrams
	// that this end began, so that with none open nobody at the far end waits to say
	// something. Under the QUIC look the session's flows then end as a browser's connections
	// do, and come back (rest.go).
	Rests    bool
	returns  bool                                           // the look's site is one this client has been to
	oneKey   bool                                           // the look's hello is one for a server that takes no browser's (Hellos)
	gone     func(*link.Link)                               // told that a server does not have the session any more
	back     func()                                         // told that a flow has come back
	without  crypto.Caps                                    // tests: what this end does not announce, as an older one
	judgeOn  int                                            // tests: packets a path is judged on (link.JudgeOn); 0 for the link's own
	mtu      int                                            // how long a packet may be on the way to the server; 0: nobody says (routeMTU)
	wayOutOf func(server *net.UDPAddr) (net.IP, int, error) // tests: wayOut
	changes  func(context.Context) <-chan struct{}          // tests: netcfg.Changes
	carry    *CarryPort                                     // the session's wire is a channel of a chain, not a socket (NewCarriedClient)
	bare     bool                                           // this end carries for others, and takes bare payloads to carry (crypto.CapCarry)
	relays   bool                                           // this end is a chain's relay: it says how the hops beyond it are doing (crypto.CapHops)
	Router   PacketRouter                                   // Client (VPN): optional per-app router; nil = plain split tunnel (unchanged path)
	// Peers (Server) are clients with a key of their own, each optionally bound
	// to the inner addresses it may use; see Peer. A server with peers may leave
	// PSK empty, and then serves nobody else.
	Peers []Peer
	// BlockIPv6 (Client, VPN) answers every IPv6 packet read from the TUN with an
	// ICMPv6 "no route" instead of tunnelling it. With the host's global IPv6
	// routed into the TUN, IPv6 then fails at once and applications fall back to
	// IPv4, where before it left by the physical interface, outside the tunnel.
	BlockIPv6 bool
	// Streams (Server) takes reliable streams from clients and opens the TCP
	// connections they ask for (crypto.CapStream). Off, the server does not
	// announce it and clients carry TCP inside the tunnel as before.
	Streams bool
	// NoTailRepair turns off the repair symbols a stream connection sends
	// ahead of loss (internal/stream, stripe.go) on what this end sends:
	// repairs then go only for what has been found lost.
	NoTailRepair bool
	// StreamWindow and ConnWindow are how much a stream connection lets
	// its peer send ahead of what the application has read: on one stream,
	// and on all of them together. It is what the receiving end may have to
	// hold, so an end short of memory sets them. 0 is the stream layer's
	// own: 32 MB for the connection, a quarter of it for a stream to
	// begin with and half for one whose reader keeps up.
	StreamWindow uint64
	ConnWindow   uint64
	// ClientWindows optionally selects receive windows from the handshake RTT
	// when creating a stream connection. Existing streams keep their credit.
	ClientWindows func(time.Duration) (stream, connection uint64)
	// MaxRate is the most bits a second, IP and UDP headers counted, that
	// the streams this end sends take on the wire, a server's shared by its
	// stream connections (rateLine). What goes as packets is not held to it.
	// 0: no bound.
	MaxRate int64
	// ClientToClient, on a VPN server of several clients over one TUN, hands a
	// packet from one client for another's inner address to that client, and
	// lets a stream be opened to one. Off, such a packet is dropped and such a
	// stream refused.
	ClientToClient bool
	// Carried, on a VPN server that serves several clients over one TUN, also
	// takes the clients whose sessions a chain of relays carries (carry.go):
	// the chain's last hop comes to Carried.Conn under Carried.PSK, and the
	// sessions inside are under this server's keys.
	Carried *Carried
	// StreamSendBuffer is how many bytes a stream takes from its writer
	// ahead of what it has sent: what the sending end may have to hold for
	// each stream that is written faster than the path carries. 0 is the
	// stream layer's own (8 MB).
	StreamSendBuffer int
}

// reorderDepth is how many sequence numbers past the packet it waits for the
// reorder buffer has slots for (its ring: a power of two at least this).
func (c Config) reorderDepth() int {
	if c.ReorderDepth <= 0 {
		return 256
	}
	return c.ReorderDepth
}

func (c Config) reorderHold() time.Duration {
	if c.ReorderHold <= 0 {
		return 40 * time.Millisecond // > FEC flush (25ms) so a reconstruction fills the gap before it is skipped
	}
	return c.ReorderHold
}

func (c Config) workers() int {
	if c.Workers < 1 {
		return 1
	}
	return c.Workers
}

// reclaimEvery is how often at most a session looks for its inner addresses
// where another session has them (tunHub.reclaim): on what it sends, and on
// its keepalives.
const reclaimEvery = 500 * time.Millisecond

// maxPaceWait caps how long the pacer delays a datagram before shedding it, so
// an unreliable tunnel never builds an unbounded queue.
const maxPaceWait = 50 * time.Millisecond

// ackInterval is how often each side ACKs delivery so the peer can estimate RTT
// and bandwidth. Short enough that the windowed-min RTT stays close to true.
const ackInterval = 20 * time.Millisecond

// pathAckInterval is how often an end reports when nothing but the choice of
// paths needs the reports: that needs a loss figure, not a controller's sample
// rate. (What the link takes a silence against: no longer than that.)
const pathAckInterval = link.ReportEvery

// ackEvery is how often this end wants to be told what has arrived of its
// sending.
func (c Config) ackEvery() time.Duration {
	if c.Measure || c.CC || c.Autotune > 0 {
		return ackInterval
	}
	return pathAckInterval
}

// paths is how many paths a client opens.
func (c Config) paths() int {
	if c.Paths < 1 || c.carry != nil {
		return 1
	}
	return min(c.Paths, crypto.MaxPaths)
}

// FECConfig tunes forward error correction. Each side measures the loss on its
// inbound path and tells the peer how much redundancy to add to that direction.
type FECConfig struct {
	Enabled       bool
	MaxGen        int           // source datagrams per generation (default 16)
	FlushInterval time.Duration // emit repairs for a partial generation this often (default 25ms)
	MinRedundancy int           // the least repairs a generation asked of the peer. 0 (default): one, and none once the path has shown itself clean (calm)
	MaxRedundancy int           // cap on repairs/generation (default = MaxGen)
	AdaptInterval time.Duration // re-evaluate loss and push a redundancy update (default 2s)
	// ResidualTarget is the fraction of source datagrams the redundancy asked of
	// the peer may leave unrecovered (default 1e-3). Repairs are sized for the
	// tail of the loss distribution rather than its mean, from a confidence bound
	// on the measured loss and the generation size the peer actually sends.
	ResidualTarget float64
	// HARQ has each end ask the other for fresh repairs for generations it still
	// cannot decode, and answer the other's requests. It takes effect only when
	// both ends run it.
	HARQ bool
}

// lateWindow is how long after the reorder buffer skips a gap a datagram from it
// may still be delivered, once. FEC rebuilds a lost datagram only when its
// generation's repair arrives, HARQ only when a fresh repair answers a NACK, and
// the path may simply hold one back; any of them can land after the gap was given
// up on, and for the transport inside, late beats never.
const lateWindow = time.Second

// strayLog counts datagrams that reached a wire without authenticating, and says
// so at most every ten seconds. They change nothing else. A client used to
// re-handshake on one, which let anyone able to put a datagram on the path -- or a
// previous session of the same server still sending to a reused NAT mapping --
// reset the tunnel every second and a half. What does mean a dead session is
// what was put to the server going unanswered (link.Silent).
type strayLog struct{ eventLog }

func (s *strayLog) note(cfg Config, who string, now time.Time) {
	if n, due := s.count(now); due {
		cfg.logf("%s: ignored %d datagram(s) that did not authenticate", who, n)
	}
}

func (f FECConfig) maxGen() int {
	if f.MaxGen <= 0 {
		return 16
	}
	if f.MaxGen > fec.MaxGenK {
		return fec.MaxGenK
	}
	return f.MaxGen
}

func (f FECConfig) flushInterval() time.Duration {
	if f.FlushInterval <= 0 {
		return 25 * time.Millisecond
	}
	return f.FlushInterval
}

func (f FECConfig) adaptInterval() time.Duration {
	if f.AdaptInterval <= 0 {
		return 2 * time.Second
	}
	return f.AdaptInterval
}

func (f FECConfig) minR() int {
	if f.MinRedundancy <= 0 {
		return 1
	}
	return f.MinRedundancy
}

func (f FECConfig) maxR() int {
	if f.MaxRedundancy <= 0 {
		return f.maxGen()
	}
	if f.MaxRedundancy > f.maxGen() {
		return f.maxGen()
	}
	return f.MaxRedundancy
}

// target is the residual-loss budget redundancy is sized for.
func (f FECConfig) target() float64 {
	if f.ResidualTarget <= 0 {
		return 1e-3
	}
	return f.ResidualTarget
}

// generationFor is the generation size to size redundancy for: the size seen on
// the peer's generations once a repair has shown it -- the peer's own -fec-gen
// governs that, and it need not match ours -- else a full generation of ours.
func (f FECConfig) generationFor(k int) int {
	if k < 1 {
		return f.maxGen()
	}
	if k > fec.MaxGenK {
		return fec.MaxGenK
	}
	return k
}

// redundancyFor returns the repairs per generation to ask of the peer: the fewest
// that keep residual loss within target for generations of k sources (see
// generationFor), never below minR -- which the autotuner may raise at runtime --
// nor above the cap.
//
// It sizes for the tail of the loss distribution, not its mean. Covering the
// expected losses in a full generation plus a baseline repair left 1.7-4.5% of
// datagrams unrecovered on paths losing 6-12%, mostly in generations short by a
// single symbol. Nor does it take a thin sample at its word: when symbols > 0 the
// loss is first raised to the top of its one-sided 95% Wilson interval over that
// many symbols; symbols <= 0 takes the loss as given.
func (f FECConfig) redundancyFor(loss float64, symbols, k, minR int) int {
	if minR < 1 {
		minR = 1
	}
	p := loss
	if symbols > 0 {
		p = wilsonUpper(loss, symbols, 1.645)
	}
	return fec.RepairsFor(p, f.generationFor(k), f.target(), minR, f.maxR())
}

// wilsonUpper is the upper end of a one-sided Wilson score interval for a
// proportion p observed over n trials: how bad the loss could plausibly be, given
// how little has been seen.
func wilsonUpper(p float64, n int, z float64) float64 {
	if n <= 0 {
		return p
	}
	if p < 0 {
		p = 0
	} else if p > 1 {
		p = 1
	}
	nf, z2 := float64(n), z*z
	centre := p + z2/(2*nf)
	margin := z * math.Sqrt(p*(1-p)/nf+z2/(4*nf*nf))
	u := (centre + margin) / (1 + z2/nf)
	if u > 1 {
		u = 1
	}
	return u
}

// fecAdaptLog reports, when a logger is set, what an adaptive FEC loop measured
// and asked of the peer, beside the repairs this end generated per generation on
// its own egress since the last report, so the redundancy asked for can be
// checked against what went out. It reports when the request changes and
// otherwise every tenth round.
type fecAdaptLog struct {
	link                   *link.Link // the link the counters below were read from
	gens, sources, repairs uint64     // its egress counters at the last report
	lastR, rounds          int
	at                     time.Time // when that was, where nothing is asked (link.Along)
}

// along reports, every half minute that something goes, what the line loses of what l sends and
// what l adds to make it good.
func (a *fecAdaptLog) along(cfg Config, l *link.Link, who string, now time.Time) {
	if cfg.Logger == nil || now.Sub(a.at) < 30*time.Second {
		return
	}
	if l != a.link {
		a.link, a.sources, a.repairs = l, 0, 0
	}
	_, sources, repairs := l.RepairStats()
	ds, dr := sources-a.sources, repairs-a.repairs
	if ds == 0 {
		return
	}
	a.at, a.sources, a.repairs = now, sources, repairs
	asks, answered := l.HARQStats()
	cfg.logf("fec: %s session %d: %d packets went and %d repairs among them (%.1f%%), for a line that loses %.2f%% | %d asked for, %d answered with",
		who, l.ID(), ds, dr, 100*float64(dr)/float64(ds), 100*l.LineLoss(), asks, answered)
}

func (a *fecAdaptLog) report(cfg Config, l *link.Link, who string, loss float64, symbols, k, r int) {
	if cfg.Logger == nil {
		return
	}
	a.rounds++
	if r == a.lastR && a.rounds < 10 {
		return
	}
	a.lastR, a.rounds = r, 0
	if l != a.link { // a new link after a handshake: its counters start at zero
		a.link, a.gens, a.sources, a.repairs = l, 0, 0, 0
	}
	gens, sources, repairs := l.RepairStats()
	dg, ds, dr := gens-a.gens, sources-a.sources, repairs-a.repairs
	a.gens, a.sources, a.repairs = gens, sources, repairs
	per, overhead := 0.0, 0.0
	if dg > 0 {
		per = float64(dr) / float64(dg)
	}
	if ds > 0 {
		overhead = 100 * float64(dr) / float64(ds)
	}
	nacks, answered := l.HARQStats()
	cfg.logf("fec: %s session %d: inbound loss %.2f%% over %d symbols, generations ~%d sources -> asking the peer for %d repairs/gen | egress: %.2f repairs/gen over %d generations of %d sources (%.1f%% repair overhead), peer asks %d | harq: %d NACK entries sent, %d repairs answered",
		who, l.ID(), 100*loss, symbols, k, r, per, dg, ds, overhead, l.Redundancy(), nacks, answered)
}

func (c Config) idle() time.Duration {
	if c.Idle <= 0 {
		return 120 * time.Second
	}
	return c.Idle
}

func (c Config) logf(format string, a ...any) {
	if c.Logger != nil {
		c.Logger.Printf(format, a...)
	}
}

// notef is for what the operator has to be told whether or not they asked
// for the details: it goes to the standard logger when they did not.
func (c Config) notef(format string, a ...any) {
	if c.Logger != nil {
		c.Logger.Printf(format, a...)
		return
	}
	log.Printf("tsubasa: "+format, a...)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// A read waits for what is to come. Who wants the reader to look up moves the
// read's deadline to now.
type readDeadliner interface{ SetReadDeadline(time.Time) error }

// untilDone ends the read of r under way, or the next, when ctx is done.
func untilDone(ctx context.Context, r readDeadliner) (stop func() bool) {
	return context.AfterFunc(ctx, func() { _ = r.SetReadDeadline(time.Now()) })
}

// woken is what a read of r that failed with err says: errUpTimeout where its
// deadline was moved to end it, and the next waits again. The reader looks
// after that whether it is to go on: the word may have been for one who read r
// before it. (So a reader does not clear the deadline as it begins, which would
// take the word from who is still to hear it.)
func woken(r readDeadliner, err error) error {
	if !isTimeout(err) {
		return err
	}
	_ = r.SetReadDeadline(time.Time{})
	return errUpTimeout
}

// errUpTimeout is returned by an upstream's ReadApp, or a PacketIO's
// ReadPacket, that ended with nothing: the caller looks whether it is to go on.
// Any other error means that what was read is gone.
var errUpTimeout = errors.New("relay: nothing to read")

// upConn is where a server session sends decoded downstream payloads, and from
// which it reads payloads to send back downstream. A plain Server forwards to a
// UDP service (udpUpstream); a Middle node forwards to the next tsubasa hop
// (hop, a Client of it), keeping that segment's own sizing / FEC / CC.
type upConn interface {
	WriteApp(app []byte) error // send one decoded downstream payload upstream
	ReadApp() ([]byte, error)  // block for a payload; Close, or WakeRead where it has one, ends the wait
	Close() error
}

// udpUpstream forwards a session's payloads to a plain UDP upstream service.
type udpUpstream struct {
	c   *net.UDPConn
	buf []byte
}

func (u *udpUpstream) WriteApp(app []byte) error { _, err := u.c.Write(app); return err }

func (u *udpUpstream) ReadApp() ([]byte, error) {
	if u.buf == nil {
		u.buf = make([]byte, maxDatagram)
	}
	for {
		n, err := u.c.Read(u.buf)
		if err == nil || errors.Is(err, net.ErrClosed) {
			return u.buf[:n], err
		}
		// What was sent found nobody there. The service may come back.
	}
}

func (u *udpUpstream) Close() error { return u.c.Close() }

// ---- Server ---------------------------------------------------------------

// packetWire is the datagram socket a Server reads and writes — the subset of
// *net.UDPConn it uses. *net.UDPConn satisfies it directly (UDP transport); the
// fake-TCP listener is adapted to it for transport=faketcp.
type packetWire interface {
	ReadFromUDP(b []byte) (int, *net.UDPAddr, error)
	WriteToUDP(b []byte, addr *net.UDPAddr) (int, error)
	SetReadDeadline(t time.Time) error
	LocalAddr() net.Addr
	Close() error
}

type Server struct {
	conn     packetWire
	upstream *net.UDPAddr
	cfg      Config

	keys *keyring // the shared key and the peers'

	// newUpstream builds the upstream for a new session. The default dials the
	// configured UDP upstream; a Middle overrides it to splice in the next hop.
	newUpstream func(ctx context.Context, sid uint32) (upConn, error)

	mu       sync.Mutex
	sessions map[uint32]*serverSession
	reaper   due.Timer
	// sole is what every session's datagrams are under, where that is one
	// thing: they are then read under it, and nothing is tried (recvLoop).
	sole atomic.Pointer[worn]
	// hints remembers, per source address, what the last datagram from it was
	// under, so that a server tries that first and not every key and dress on
	// every datagram. ipHints is the same by address alone, and outlives the
	// sessions: a client's next session comes from a port of its own, and is
	// tried under its key first all the same.
	hints   map[netip.AddrPort]worn
	ipHints map[netip.Addr]worn

	// ousted is, of a single-client server's sessions that another took over from (heard), which
	// that was. A client that finds its session gone says which one its new one is in place of: had
	// another's client taken over from it, there are two.
	ousted map[uint32]uint32

	look    *serverLook          // the QUIC look's front (startLook)
	ticket  int                  // under a look, how long the first datagram is that a session has after the handshake
	segLook *mimic.SegAcceptor   // the front for a look's hellos on a wire of segments (fake-TCP); nil without such a wire
	fakes   []*faketcpServerConn // the wires under TCP headers, or those among others (JoinFakeTCP)

	hub         *tunHub // multi-client VPN mode (NewMultiTunServer); nil for all others
	hubExternal bool    // hub.run is driven by an orchestrator (dual UDP+TCP), not this Server
	// single: one client, its sessions sharing one upstream (a TUN without
	// -multi). The upstream has one reader, which sends what it reads to the
	// current session: the newest one the client has sent on. A new session
	// becomes current with its first datagram -- not before, since until then
	// the server may not yet have the keys to send on it, nor the client be
	// listening -- and the one it replaces is closed a moment after that
	// (replacedGrace), not at once: a client that moves to a new session
	// while it is sending (Config.Hop) has datagrams of the old one on their
	// way still.
	sayPorts []uint16   // tests: the ports to tell a client of, in place of the ones listened on (a network in between that renumbers them)
	free     *freePorts // the host's ports that lead here without being listened on; nil: there are none

	single     bool
	current    atomic.Pointer[serverSession]
	singleOnce sync.Once
	born       atomic.Uint64 // counts the sessions made, for serverSession.born

	streamMu    sync.Mutex
	streamConns map[streamKey]*serverStreams // each client's stream connection (Streams)
	sends       sync.Pool                    // of *together
	flowMu      sync.Mutex
	flows       map[*flow]struct{}                                       // connections opened for clients, while open (users.go)
	holding     context.Context                                          // over once the server stands still (hold.go), as hold has it
	leaves      atomic.Bool                                              // leave
	hold        context.CancelFunc                                       //
	reads       sync.WaitGroup                                           // recvLoop
	joined      sync.WaitGroup                                           // whoever joins a stream to a connection (begins)
	taking      sync.Mutex                                               // of the next, while it is taken up
	left        *left                                                    // what another server left it to go on with (GoOn)
	were        atomic.Pointer[map[netip.AddrPort][]*wasPeer]            // and who had a session with that one, for a while
	rateOnce    sync.Once                                                // sets rateLine up
	rateLine    *rateLine                                                // MaxRate's, its stream connections' together
	streamDial  func(ctx context.Context, addr string) (net.Conn, error) // tests: in place of dialTarget("tcp")
	udpDial     func(ctx context.Context, addr string) (net.Conn, error) // tests: in place of dialTarget("udp")
	udpIdle     time.Duration                                            // tests: in place of udpFlowIdle
	streamFails eventLog
	crowdedAt   atomic.Int64           // when it last said that two clients are in each other's way (crowded)
	pathMem     map[pathKey]pathMemory // each client's path, as its last stream connection measured it
}

// tellTo writes a datagram that tells the peer something, where there is one:
// a declaration that stands is not made again, and has none.
func tellTo(w wireConn, b []byte) {
	if len(b) > 0 {
		_, _ = w.Write(b)
	}
}

// writeTo sends one wire datagram to a session's peer, applying the outer
// obfuscation layer -- keyed as the session's key is -- when enabled. All server
// egress goes through here.
func (s *Server) writeTo(ss *serverSession, b []byte, addr *net.UDPAddr) (int, error) {
	if len(b) == 0 || ss.resting() {
		return 0, nil // a declaration that stands is not made again, and nobody is there
	}
	b, addr = s.outbound(ss, b, addr)
	return s.put(ss, b, addr)
}

// put sends what outbound made of a datagram: to an address, or by way of a node.
func (s *Server) put(ss *serverSession, b []byte, addr *net.UDPAddr) (int, error) {
	if by, ok := wayOf(addr); ok {
		return s.cfg.Mesh.hand(by, ss.key.node, frame.ViaToMaker, b)
	}
	return s.conn.WriteToUDP(b, addr)
}

// outbound is a sealed datagram as it goes on the wire, and where: a packet of
// the session sealed for another path than the first goes to that path's
// address (the client's other socket), and the outer obfuscation wraps it.
func (s *Server) outbound(ss *serverSession, b []byte, addr *net.UDPAddr) ([]byte, *net.UDPAddr) {
	addr = ss.leaving(b, addr)
	if _, ok := wayOf(addr); ok {
		return b, addr // it goes inside another session
	}
	return ss.shaper(s.underTCP(addr)).Wrap(b), addr
}

// underTCP says whether what goes to addr goes under TCP headers.
func (s *Server) underTCP(addr *net.UDPAddr) bool {
	if set, ok := s.conn.(*PortSet); ok {
		return set.underTCP(addr)
	}
	return len(s.fakes) > 0
}

// leaving counts a sealed datagram out, and is where it goes: addr, or the
// address of the path it was sealed for.
func (ss *serverSession) leaving(b []byte, addr *net.UDPAddr) *net.UDPAddr {
	if ss.link != nil && len(b) >= crypto.ShortHeader && binary.BigEndian.Uint32(b[0:4]) == ss.link.ID() {
		if path := crypto.Path(b); path != 0 && path < crypto.MaxPaths {
			if a := ss.pathAddr(path); a != nil {
				addr = a
			}
		}
	}
	ss.out.Add(uint64(len(b)))
	return addr
}

type serverSession struct {
	link *link.Link

	sent     atomic.Uint64 // packets from the upstream sent on to the client
	sentSeen uint64        // and as the reaper last saw it
	sentAt   time.Time     // when it last saw that there were more

	reclaimed atomic.Int64  // when its inner addresses were last looked for elsewhere (reclaim)
	ask       func()        // puts the link's questions to the client (doubt)
	worn                    // what the handshake was made under
	site      string        // the name a look's handshake asked for
	in, out   atomic.Uint64 // the session's datagrams' bytes, received and sent
	up        upConn
	rb        *reorder.Buffer // resequences this client's upload stream (nil if Reorder off)
	rbMu      sync.Mutex      // serializes rb, its timer and writeUp (the receive path and the timer)
	rbEmit    func([]byte)    // writes a packet that has left rb to the upstream
	rbTimer   *time.Timer     // fires when rb gives up the packet it waits for (releaseAt)
	rbDue     time.Time       // the time rbTimer is set for; zero when it is not
	done      chan struct{}   // closed when the session is reaped
	born      uint64          // its number among the server's sessions, in the order made

	asker asker                         // tend's own
	after atomic.Pointer[serverSession] // the session this one has just taken the place of, until its asker has taken over that one's
	heir  atomic.Pointer[serverSession] // the session that took this one's place, and its upstream with it

	comesBack atomic.Bool                                     // the client is waited for (rest.go), once it has been silent for
	quiet     time.Duration                                   // so long
	tcp       atomic.Uint32                                   // the paths that have come under TCP headers, a bit each (underTCP)
	back      [crypto.MaxPaths]atomic.Pointer[netip.AddrPort] // where a flow that came back is, by path

	learned atomic.Pointer[rstream.Learned] // of its last stream connection
	early   early                           // of its next (Server.streamMu)
	past    atomic.Pointer[pastStreams]     // the one before the one it has

	attended atomic.Bool                    // it is a node's, and in the map (Mesh.attend)
	ofNode   atomic.Pointer[nodeSession]    // and as the node here has it (asNode)
	from     atomic.Pointer[netip.AddrPort] // where a node was last told it comes from

	// hub mode: every inner (tun) source address this client has sent from.
	// One address is not enough: a freshly-up TUN emits IPv6 link-local
	// chatter before any IPv4 traffic, so binding the session to whichever
	// address happened to arrive first left the client's real address
	// unrouted and blackholed every reply until it re-handshaked.
	innerAddrs []netip.Addr
	saidAddrs  []netip.Addr // of innerAddrs, those the client said it holds (holds)

	mu    sync.Mutex
	peer  *net.UDPAddr                  // where the session's first path comes from
	came  bool                          // a packet of the session has, and not its handshake alone
	paths [crypto.MaxPaths]*net.UDPAddr // and each further one, by path
	last  time.Time
	free  []uint16 // the free ports the client was told of (freePorts)
}

// maxInnerAddrs caps the inner addresses one session may claim, so a misbehaving
// peer cannot grow the hub's routing table by spraying source addresses. A real
// client needs a handful at most (IPv4 + IPv6 link-local + IPv6 global).
const maxInnerAddrs = 8

// touch notes that the session is alive at now and, given peer, where a path's
// packets come from. It reports how far that is from where they came from before,
// and whether the session was at rest until now.
func (ss *serverSession) touch(path uint8, peer *net.UDPAddr, now time.Time) (moved movement, slept bool) {
	ss.mu.Lock()
	slept = now.Sub(ss.last) > ss.quiet && ss.comesBack.Load()
	if peer != nil {
		at := &ss.paths[path]
		if path == 0 {
			at = &ss.peer
		}
		switch was := *at; {
		case was == nil, path == 0 && !ss.came: // of the ports that a handshake is answered at the client goes on by one
			moved = came
		case !was.IP.Equal(peer.IP):
			moved = movedFar
		case was.Port != peer.Port:
			moved = movedNear
		}
		*at, ss.came = peer, ss.came || path == 0
	}
	ss.last = now
	ss.mu.Unlock()
	return moved, slept
}

// pathAddr is where a path's datagrams come from, nil if none has yet.
func (ss *serverSession) pathAddr(path uint8) *net.UDPAddr {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.paths[path]
}

// addInner records src as one of this session's inner addresses, reporting true
// only the first time it is seen (and while under the cap) so the caller installs
// exactly one hub route per address.
func (ss *serverSession) addInner(src netip.Addr) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if hasAddr(ss.innerAddrs, src) || len(ss.innerAddrs) >= maxInnerAddrs {
		return false
	}
	ss.innerAddrs = append(ss.innerAddrs, src)
	return true
}

// inners returns a copy of the session's registered hub inner addresses under the
// lock, so the reaper reads a value consistent with addInner's writes.
func (ss *serverSession) inners() []netip.Addr {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return append([]netip.Addr(nil), ss.innerAddrs...)
}

// upstream is the session's upstream: its own, or after inPlaceOf the one of
// the session it took the place of.
func (ss *serverSession) upstream() upConn {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.up
}

func (ss *serverSession) snapshot() (*net.UDPAddr, time.Time) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.peer, ss.last
}

// gone and doubt make the session a holder of its inner addresses
// (tunHub.reclaim).
func (ss *serverSession) gone() bool { return ss.link == nil || ss.resting() || ss.link.Silent() }

func (ss *serverSession) doubt() {
	if ss.ask == nil || time.Since(ss.heardAt()) < ss.link.AnswerTime() || ss.link.Asking() {
		return
	}
	ss.ask()
}

// heardAt is when the session's client was last heard from.
func (ss *serverSession) heardAt() time.Time {
	_, last := ss.snapshot()
	return last
}

// NewServer binds nothing new; it takes an already-listening UDP socket and the
// upstream address to forward decrypted payloads to.
func NewServer(conn packetWire, upstream *net.UDPAddr, cfg Config) *Server {
	s := &Server{
		conn:     conn,
		upstream: upstream,
		cfg:      cfg,
		keys:     newKeyring(cfg),
		sessions: make(map[uint32]*serverSession),
		hints:    make(map[netip.AddrPort]worn),
		ticket:   lookTicket + mrand.IntN(lookTicket), // a site's is always as long
		ipHints:  make(map[netip.Addr]worn),
		ousted:   make(map[uint32]uint32),
	}
	s.holding, s.hold = context.WithCancel(context.Background())
	if cfg.Users != nil {
		cfg.Users.add(s)
	}
	if cfg.FreePorts != nil {
		s.free = &freePorts{came: cfg.FreePorts, draw: vacantPort}
	}
	s.fakes = fakesOf(conn)
	s.newUpstream = func(_ context.Context, _ uint32) (upConn, error) {
		c, err := net.DialUDP("udp", nil, s.upstream)
		if err != nil {
			return nil, err
		}
		// The service's replies queue here whenever the session falls behind for a
		// moment (a descheduled host, a busy core); at a small host's default buffer
		// a stall of well under a second overflows it.
		setUDPBuffers(c)
		return &udpUpstream{c: c}, nil
	}
	return s
}

// unwrap takes off a datagram what its sender put it under, and reports what
// that was and which session it is of: nil for a handshake-init. The first four
// bytes inside tell: under the right key and dress they name a session made
// under them, or are an init's zeros. underTCP says that it came under TCP
// headers. What fits nothing is a stranger's.
func (s *Server) unwrap(pkt []byte, addr *net.UDPAddr, underTCP bool) (inner []byte, w worn, ss *serverSession, ok bool) {
	fits := func(try worn) bool {
		if try.as != bare && try.key.removed.Load() {
			return false
		}
		sid, whole := try.shaper(underTCP).PeekSID(pkt)
		if !whole {
			return false
		}
		w, ss = try, nil
		if sid == 0 {
			return try.as != looking && !try.short // a look's session is made by its flight (lookLong), and no other way
		}
		ss = s.session(sid, try)
		return ss != nil
	}
	from := addr.AddrPort()
	hint, exact, hinted := s.hinted(from)
	other := hint // what a handshake comes in, from where a session was, and the session's packets behind it
	other.short = !hint.short
	switch {
	case hinted && (fits(hint) || hint.as != bare && fits(other)):
	case fits(worn{}):
		if ss == nil {
			return pkt, worn{}, nil, true // an init, and which key it is under the handshake says
		}
		w = ss.worn
	default:
		start := time.Now()
		if !s.keys.gate.open(start) {
			return nil, worn{}, nil, false // see trialGate
		}
		if !slices.ContainsFunc(s.keys.list(), func(k *serverKey) bool {
			return fits(worn{k, veiled, false}) || fits(worn{k, veiled, true}) || fits(worn{k, looking, false}) || fits(worn{k, looking, true})
		}) {
			s.keys.gate.spent(time.Since(start), time.Now())
			return nil, worn{}, nil, false
		}
	}
	if !exact || hint != w {
		s.hint(from, w)
	}
	inner, err := w.shaper(underTCP).UnwrapIn(pkt)
	return inner, w, ss, err == nil
}

// session is the session named sid, if it is under w. A bare w is any key's:
// nothing in a bare datagram says which.
func (s *Server) session(sid uint32, w worn) *serverSession {
	s.mu.Lock()
	ss := s.sessions[sid]
	s.mu.Unlock()
	if ss == nil || ss.as != w.as || w.key != nil && ss.key != w.key {
		return nil
	}
	return ss
}

// hinted is what a datagram from from was last under: from its address and
// port (exact), or failing that from its address.
func (s *Server) hinted(from netip.AddrPort) (w worn, exact, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if w, ok = s.hints[from]; ok {
		return w, true, true
	}
	w, ok = s.ipHints[from.Addr()]
	return w, false, ok
}

// hint notes what a datagram from from was under.
func (s *Server) hint(from netip.AddrPort, w worn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hints) > 4*len(s.sessions)+1024 {
		clear(s.hints) // addresses come and go; start over rather than grow
	}
	if len(s.ipHints) > 4*len(s.sessions)+1024 {
		clear(s.ipHints)
	}
	s.hints[from], s.ipHints[from.Addr()] = w, w
}

// settle works out again what follows from which sessions there are: what they
// are all under, and the sites strangers are carried to.
func (s *Server) settle() {
	s.mu.Lock()
	var one *worn
	var several bool
	var asking []*serverSession
	for _, ss := range s.sessions {
		if one == nil {
			one = &ss.worn
		} else if *one != ss.worn {
			several = true
		}
		if ss.site != "" {
			asking = append(asking, ss)
		}
	}
	if several {
		one = nil
	}
	s.sole.Store(one)
	s.mu.Unlock()
	slices.SortFunc(asking, func(a, b *serverSession) int { return cmp.Compare(a.born, b.born) })
	var sites []string
	for _, ss := range asking {
		if !slices.Contains(sites, ss.site) {
			sites = append(sites, ss.site)
		}
	}
	s.look.follow(sites)
}

// Run serves until ctx is cancelled. With Config.Workers > 1 on Linux it runs
// several SO_REUSEPORT receive sockets in parallel for multi-core scaling.
// Replies always go out the primary socket, which shares the same address, so
// the peer sees a stable source. An unexpected listener failure stops the whole
// server and is returned to the caller.
func (s *Server) Run(ctx context.Context) error {
	if s.conn == nil {
		return errors.New("relay: server wire is required")
	}
	if err := s.cfg.Validate(); err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer s.keepRoom()()
	if err := s.startLook(runCtx); err != nil {
		return err
	}
	nodeOver := func() {}
	if s.cfg.Mesh != nil {
		over, err := s.cfg.Mesh.begin(runCtx, s)
		if err != nil {
			return err
		}
		nodeOver = over
	}
	s.takeUp(runCtx)
	var hubErr <-chan error
	if s.hub != nil && !s.hubExternal {
		ch := make(chan error, 1)
		hubErr = ch
		reads, still := context.WithCancel(runCtx)
		defer still()
		context.AfterFunc(s.holding, still)
		s.reads.Add(1)
		go func() { // multi-client: one device reader demuxes replies
			defer s.reads.Done()
			if err := s.hub.run(reads); s.holding.Err() == nil {
				ch <- err
			}
		}()
		alsoCarried(runCtx, s.hub, s.cfg)
	}
	conns := reusePortConns(s.conn, s.cfg.workers())
	if set, ok := s.conn.(*PortSet); ok {
		conns = set.listeners() // a receive loop for each socket
		if n := len(set.ports()); n > 1 {
			s.cfg.logf("server: listening on %d ports", n)
		}
		if set.own > 0 {
			s.cfg.logf("server: %d of this machine's addresses have a socket of their own, to answer from the address a client sent to", set.own)
		}
		if len(set.twins) > 0 {
			s.cfg.logf("server: %d receive workers at each socket (SO_REUSEPORT)", len(conns)/len(set.socks))
		}
	} else if len(conns) > 1 {
		s.cfg.logf("server: %d receive workers (SO_REUSEPORT)", len(conns))
	} else if want := s.cfg.workers(); want > 1 {
		s.cfg.logf("server: %d receive workers requested but only 1 socket opened (wire lacks SO_REUSEPORT or the platform has none)", want)
	}
	noneListens()
	errs := make(chan error, len(conns))
	for _, c := range conns {
		s.reads.Add(1)
		go func(c packetWire) {
			defer s.reads.Done()
			if err := s.recvLoop(runCtx, c); err != nil {
				errs <- err
			}
		}(c)
	}
	var runErr error
	select {
	case <-ctx.Done():
		runErr = ctx.Err()
	case runErr = <-errs:
	case runErr = <-hubErr:
	}
	s.leave()
	cancel()
	nodeOver()       // it has the other nodes to tell, by these,
	s.closeStreams() // and which have their clients
	if s.holding.Err() == nil {
		s.farewell()
	}
	for _, c := range conns {
		if c != s.conn {
			_ = c.Close() // primary is owned by the caller
		}
	}
	s.reads.Wait()
	s.closeAllSessions()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("relay: server listener: %w", runErr)
}

// fakeOf is a wire the server reads, if it is one under TCP headers, or nil.
func fakeOf(w packetWire) *faketcpServerConn {
	f, _ := socketOf(w).(*faketcpServerConn)
	return f
}

func socketOf(w packetWire) packetWire {
	if p, ok := w.(*portSock); ok {
		return p.c
	}
	return w
}

// recvLoop reads datagrams from one socket and dispatches each to handle.
func (s *Server) recvLoop(ctx context.Context, conn packetWire) error {
	fake := fakeOf(conn)
	underTCP := fake != nil
	if udp, ok := socketOf(conn).(*net.UDPConn); ok && !marksItself {
		uncut(udp, false)
	}
	defer untilDone(ctx, conn)()
	defer untilDone(s.holding, conn)()
	dispatch := func(pkt []byte, addr *net.UDPAddr) {
		behind := mimic.IsEarly(pkt)
		if x := s.cfg.Mesh; x != nil && (x.atDoor(pkt, addr) || x.tookFromTable(pkt, addr.AddrPort())) || s.wasHere(conn, pkt, addr, underTCP) {
			return
		}
		// The datagram is taken from the read buffer as it is, and unwrapped
		// and decrypted there: what handle keeps of it is a copy.
		if w := s.sole.Load(); w != nil {
			sh := w.shaper(underTCP)
			if sid, ok := sh.PeekSID(pkt); ok {
				if ss := s.session(sid, *w); ss != nil {
					if inner, err := sh.UnwrapIn(pkt); err == nil {
						if behind {
							ss.cameBack(inner[4]&0x7f, addr)
						}
						s.handle(ctx, inner, addr, ss, conn)
						return
					}
				}
			}
		}
		inner, w, ss, ok := s.unwrap(pkt, addr, underTCP)
		switch {
		case ok && ss != nil:
			if behind {
				ss.cameBack(inner[4]&0x7f, addr)
			}
			s.handle(ctx, inner, addr, ss, conn)
		case ok:
			if !s.accept(ctx, inner, addr, w) && underTCP {
				s.lookSegment(ctx, pkt, addr, fake) // the second of a hello may begin with zeros too
			}
		case underTCP:
			s.lookSegment(ctx, pkt, addr, fake)
		case len(pkt) > 0 && pkt[0]&0x80 != 0:
			s.lookLong(ctx, pkt, addr) // a long header: a handshake flight, or a stranger's
		default:
			s.lookStray(pkt, addr)
		}
	}
	if !underTCP {
		if br := newServerBatchReader(conn); br != nil {
			for ctx.Err() == nil && s.holding.Err() == nil {
				if err := br.readEach(dispatch); err != nil {
					if woken(conn, err) == errUpTimeout {
						continue
					}
					if ctx.Err() != nil {
						return nil
					}
					return err
				}
			}
			return nil
		}
	}
	buf := make([]byte, maxDatagram)
	for ctx.Err() == nil && s.holding.Err() == nil {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if woken(conn, err) == errUpTimeout {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		dispatch(buf[:n], addr)
	}
	return nil
}

// handle takes one datagram of ss, what it was under removed; from is the
// socket it was read from.
func (s *Server) handle(ctx context.Context, pkt []byte, addr *net.UDPAddr, ss *serverSession, from packetWire) {
	id := ss.link.ID()
	ss.in.Add(uint64(len(pkt)))
	var room [1]link.Event
	now := time.Now()
	evs, path, newest, err := ss.link.DecodeOn(room[:], pkt, now)
	fake := fakeOf(from)
	if err != nil {
		if fake != nil {
			fake.strange() // one of a client's that somebody has sent again
		}
		return
	}
	// Roaming: the source is trusted only after the AEAD verified, and only
	// of the newest packet of its path, so that one overtaken on the way does
	// not send the answers back to a flow the path has left.
	if !newest {
		ss.touch(path, nil, now)
	} else {
		if fake != nil {
			fake.confirm()
		}
		if port, ok := from.(*portSock); ok {
			port.confirm(addr) // and the answers leave from the port it came to
			if fake != nil {
				ss.underTCP(path)
			}
		}
		_, way := wayOf(addr)
		ss.link.ByWay(path, way)
		if from := addr.AddrPort(); path == 0 && !way && ss.key.node != (mesh.ID{}) {
			if was := ss.from.Load(); was == nil || *was != from {
				ss.from.Store(&from)
				ss.link.SayFrom(from)
			}
		}
		moved, slept := ss.touch(path, addr, now)
		if slept {
			defer s.awake(ss) // once this is taken
		}
		back := ss.back[path].Load()
		if moved != stayed && !way {
			s.flowBegins(addr)
		}
		switch {
		case moved == stayed || moved == came:
		case moved == movedNear && back != nil && *back == addr.AddrPort():
			ss.link.PathBack(path)
		case moved == movedFar && back != nil && *back == addr.AddrPort():
			ss.link.PathElsewhere(path)
		default:
			// The path's packets come from elsewhere than they did: another
			// flow, and another way through the network. What was measured
			// of the old one is not this one's.
			ss.link.PathMoved(path)
		}
	}
	for _, ev := range evs {
		switch ev.Type {
		case link.EventData:
			s.deliverUp(ss, ev)
		case link.EventPlace:
			s.inPlaceOf(ss, ev.InPlaceOf)
		case link.EventAddrs:
			if s.hub != nil {
				s.holds(ss, ev.Addrs, ev.Six)
			}
		case link.EventAnswer:
			// A keepalive asks what has arrived, and is answered with that:
			// how a client whose answer is late asks whether the path is
			// there (link.Silent).
			_, _ = s.writeTo(ss, ss.link.TellOn(ev.Path), addr)
		case link.EventKeepalive:
			if s.single {
				s.heard(ss) // a client that has moved here and has nothing to send says so with one
			}
			if s.hub != nil {
				s.reclaim(ss)
			}
		case link.EventCarry:
			ports := s.ports(ss)
			ss.link.Alone(ev.Alone)
			if len(ports) > 1 || ev.Few {
				// The client will try flows over these and wants its traffic
				// on the best few: so will this end, in what it sends.
				ss.link.Carry(ev.Carry)
			}
			if len(ports) > 0 {
				ss.link.SayPorts(ports) // goes with the answer to what told this, or at the next round (tend)
			}
		case link.EventProbeReq:
			s.respondProbeReq(ss, ev.Gen, ev.Specs)
		case link.EventShapeCfg:
			if err := ss.link.SetWindow(ev.Win, ev.MaxWire); err != nil {
				s.cfg.logf("session %d shapecfg rejected: %v", id, err)
			} else {
				s.cfg.logf("session %d egress shaped to wire [%d,%d] mtu %d",
					id, ev.Win.Lo, ev.Win.Hi, ev.MaxWire)
			}
		case link.EventFecCfg:
			ss.link.SetRedundancy(ev.Redundancy) // peer's loss feedback for our egress
			ss.link.SetEgressLoss(ev.LossPPM)
		case link.EventNack:
			s.answerNack(ss, ev.Nacks)
		case link.EventReply: // the post-quantum exchange, answered where it came from
			for _, w := range ev.Reply {
				if _, err := s.writeTo(ss, w, addr); err != nil {
					break
				}
			}
		case link.EventStream:
			if s.single {
				s.heard(ss) // a client whose traffic is streams is there on the session as one that sends datagrams
			}
			if from := ss.key.node; from != (mesh.ID{}) {
				s.cfg.Mesh.said(from, ev, func() *nodeSession { return s.asNode(ss) })
				continue
			}
			s.onStream(ctx, ss, ev)
		case link.EventMap, link.EventHave:
			if x := s.cfg.Mesh; x != nil && ss.key.node != (mesh.ID{}) {
				if ss.attended.CompareAndSwap(false, true) { // its first word: the answer to its handshake has arrived
					x.attend(s, ss)
				}
				x.heard(ss.key.node, ss.link, ev)
			}
		case link.EventVia:
			if ss.key.node != (mesh.ID{}) {
				s.cfg.Mesh.came(ss.key.node, ev)
			}
		}
	}
}

// deliverUp writes a decoded inner packet to the session's upstream. With Reorder
// on it first resequences the client->server stream so path reordering doesn't
// reach the upstream (the kernel routing the TUN, or a UDP service) out of order.
// rbMu serializes this with the timer's release, so that the two never interleave
// the resequenced output (which would reintroduce the reordering rb exists to remove).
func (s *Server) deliverUp(ss *serverSession, ev link.Event) {
	if ss.rb == nil {
		s.writeUp(ss, ev.Data)
		return
	}
	now := time.Now()
	ss.rbMu.Lock()
	ss.rb.Push(ev.Seq, ev.Data, now, ss.rbEmit)
	s.releaseAt(ss, now)
	ss.rbMu.Unlock()
}

// releaseAt releases what rb has waited long enough for, and sets the timer
// for when it next gives a packet up: the one time the buffer has, and none
// while nothing is held. (A ticker of the hold's length looked instead, for
// the life of the session: a packet waited for was given up between one
// hold and two after it was missed, as the ticks fell.) Caller holds rbMu.
func (s *Server) releaseAt(ss *serverSession, now time.Time) {
	ss.rb.Release(now, ss.rbEmit)
	due := ss.rb.Deadline()
	if due.Equal(ss.rbDue) {
		return
	}
	if ss.rbDue = due; due.IsZero() {
		ss.rbTimer.Stop()
	} else {
		ss.rbTimer.Reset(due.Sub(now))
	}
}

// releaseDue is rb's timer: the packet at its head is given up now.
func (s *Server) releaseDue(ss *serverSession) {
	select {
	case <-ss.done:
		return
	default:
	}
	ss.rbMu.Lock()
	ss.rbDue = time.Time{} // it has fired
	s.releaseAt(ss, time.Now())
	ss.rbMu.Unlock()
}

// reclaim gives ss back its inner addresses where another session has them
// and has been silent for as long as a client waits before it asks whether
// its path is there. A client whose reports come in time asks nothing: what
// it sends from them is as good.
func (s *Server) reclaim(ss *serverSession) {
	now := time.Now()
	if now.UnixNano()-ss.reclaimed.Load() < int64(reclaimEvery) {
		return
	}
	ss.reclaimed.Store(now.UnixNano())
	deliver := s.deliverTo(ss)
	for _, ip := range ss.inners() {
		if s.hub.reclaim(ip, ss, deliver) && ss.heir.Load() == nil {
			s.crowded("two sessions have the address %v in the tunnel, and what comes back for it goes to the later one. If they are two devices', the other has its pages, and no answers to DNS or any other UDP: give each a tun-addr of its own", ip)
		}
	}
}

// crowdAfter is how long after another session has come by an address of one's its client,
// which has gone over to that one, may still be heard on it.
const crowdAfter = time.Second

// crowded says, every ten minutes at most, that two clients are in each other's way. Nothing
// else shows it: each has its pages, for the server opens a stream's connection itself. What is
// received does not wait for the log.
func (s *Server) crowded(format string, a ...any) {
	now := time.Now().UnixNano()
	if last := s.crowdedAt.Load(); (last == 0 || now-last > int64(10*time.Minute)) && s.crowdedAt.CompareAndSwap(last, now) {
		go s.cfg.notef("warning: "+format, a...)
	}
}

func (s *Server) writeUp(ss *serverSession, pkt []byte) {
	if token, stream, p, ok := parseDatagramPacket(pkt); ok && ss.key.node != (mesh.ID{}) {
		s.cfg.Mesh.saidDatagram(ss.key.node, token, stream, p, func() *nodeSession { return s.asNode(ss) })
		return
	} else if ok && s.cfg.Streams {
		if s.single {
			s.heard(ss)
		}
		s.onDatagram(ss, token, stream, p)
		return
	}
	if s.hub != nil {
		if !s.keys.admit(s.cfg, ss.key, pkt) {
			return // from an inner address this client does not hold
		}
		s.registerHub(ss, pkt)
		s.reclaim(ss)
		if err := s.hub.fromClient(ss, pkt, s.cfg.ClientToClient, s.cfg.logf); err != nil {
			s.cfg.logf("upstream write (sid %d): %v", ss.link.ID(), err)
		}
		return
	}
	if s.single {
		s.heard(ss)
	}
	if err := ss.upstream().WriteApp(pkt); err != nil {
		s.cfg.logf("upstream write (sid %d): %v", ss.link.ID(), err)
	}
}

// answerNack sends the fresh repairs the peer asked for to its current address.
func (s *Server) answerNack(ss *serverSession, nacks []frame.NackEntry) {
	peer, _ := ss.snapshot()
	if peer == nil {
		return
	}
	for _, w := range ss.link.AnswerNack(nacks) {
		if _, err := s.writeTo(ss, w, peer); err != nil {
			return
		}
	}
}

// respondProbeReq emits the calibration probes the peer asked for, each sealed
// to the requested wire size, to the session's current peer address.
func (s *Server) respondProbeReq(ss *serverSession, gen uint32, specs []frame.ProbeSpec) {
	peer, _ := ss.snapshot()
	if peer == nil {
		return
	}
	for _, size := range probeSizes(specs) {
		wire, err := ss.link.EncodeProbe(gen, size)
		if err != nil {
			continue
		}
		if _, err := s.writeTo(ss, wire, peer); err != nil {
			return
		}
	}
}

// accept makes a session of a handshake-init, which came under w: bare, that
// does not say which key. It says whether it was a client's, or may have been.
func (s *Server) accept(ctx context.Context, pkt []byte, addr *net.UDPAddr, w worn) bool {
	if s.leaves.Load() {
		return true // it is asked again of the next that is here
	}
	from := addr.AddrPort()
	only := -1
	if w.key != nil {
		only = w.key.at
	} else if hint, _, hinted := s.hinted(from); hinted && len(s.keys.list()) > 1 {
		// An address that completed a handshake before is tried under that key
		// first: a peer coming back needs no trial of every key, and is not held
		// up by the budget for those (trialGate).
		only = hint.key.at
	}
	resp, sess, key, err := s.keys.accept(s.cfg, pkt, only, addr)
	if err != nil && only >= 0 && errors.Is(err, crypto.ErrAuth) && len(s.keys.list()) > 1 {
		resp, sess, key, err = s.keys.accept(s.cfg, pkt, -1, addr) // not that key after all
	}
	w.key = key
	answer := func(*serverSession) error {
		if len(resp) == 1 {
			_, err := s.writeTo(&serverSession{worn: w}, resp[0], addr)
			return err
		}
		out := s.together()
		out.apart = true // who it is for may be of any version
		for _, b := range resp {
			out.put(&serverSession{worn: w}, b, addr)
		}
		out.send()
		return nil
	}
	if err != nil {
		more := false
		if errors.Is(err, crypto.ErrMore) {
			if more = key != nil; more { // else it is one that is refused
				s.hint(from, w)
			}
		} else if n, due := s.keys.failed.count(time.Now()); due {
			// One line for all of them every ten seconds: these arrive at whatever
			// rate a stranger sends them.
			s.cfg.logf("%d handshake(s) did not complete, the latest from %v: %v", n, addr, err)
		}
		_ = answer(nil) // what there is, for a peer that authenticated
		return more || len(resp) > 0
	}
	s.adopt(ctx, sess, w, "", addr, answer)
	return true
}

// adopt takes a session a handshake has made, under w and asking for site,
// with the client at addr: it makes the session's link and state, sends the
// handshake's answer (answer, once the session is where a packet of it would be
// found) and starts serving it. Whichever handshake made the session, it is the
// same from here.
func (s *Server) adopt(ctx context.Context, sess *crypto.Session, w worn, site string, addr *net.UDPAddr, answer func(*serverSession) error) {
	w.short = w.as != bare && sess.Has(crypto.Cap312) // the packets, not the handshake that was
	s.hint(addr.AddrPort(), w)
	s.flowBegins(addr)
	cfg := s.cfg.wearing(w.as)
	if cfg.Transport = "udp"; s.underTCP(addr) {
		cfg.Transport = "faketcp"
	}
	cfg = cfg.linkConfig()
	if addr != nil && overIPv6(placeAt(addr)) {
		cfg.MaxWire -= ipv6More
	}
	if w.key.node != (mesh.ID{}) {
		cfg = cfg.ofNode()
	}
	l, err := link.New(sess, cfg.Win, cfg.MaxWire, cfg.Policy)
	if err != nil {
		s.cfg.logf("link: %v", err)
		return
	}
	if cfg.wayRoom > 0 {
		l.BetweenNodes(cfg.wayRoom)
	}
	s.fits(l, addr)
	l.JudgeOn(cfg.judgeOn)
	if cfg.FEC.Enabled {
		l.EnableFEC(cfg.FEC.maxGen(), cfg.FEC.minR())
		l.FlushEvery(cfg.FEC.flushInterval())
		if cfg.FEC.HARQ {
			l.EnableHARQ(link.HARQConfig{})
		}
	}
	// The wrapping's bytes are this end's own. A client's QUIC packet carries a connection
	// ID and a server's none, and an end that counted the other's would put the datagrams
	// it pads out of a drop window eight bytes off, which is to say back into it.
	n := w.shaper(s.underTCP(addr)).Overhead()
	if len(s.fakes) > 0 { // a further path may be on the other wire, where it may be more
		n = max(w.shaper(false).Overhead(), w.shaper(true).Overhead())
	}
	l.EnableObfs(n)
	if cfg.Measure || cfg.CC {
		l.WantReports(cfg.ackEvery())
	} else {
		l.WantReportsOfData(cfg.ackEvery()) // for the lengths that do not arrive, if for nothing else (crypto.Cap312)
	}
	l.Answered()
	if w.as == looking {
		l.PadWords(s.ticket)
	}
	up, err := s.newUpstream(ctx, l.ID())
	if err != nil {
		s.cfg.logf("upstream for session %d: %v", l.ID(), err)
		return
	}
	ss := &serverSession{link: l, worn: w, site: site, up: up, peer: addr, last: time.Now(), done: make(chan struct{}), born: s.born.Add(1),
		asker: asker{cfg: s.cfg, who: "server"}, quiet: cfg.idle()}
	if w.as == looking && l.Has(crypto.CapBack) {
		ss.quiet = flowOver + flowOver/16 // its last packet was some time on its way
		ss.comesBack.Store(true)
	}
	ss.ask = func() {
		if peer, _ := ss.snapshot(); peer != nil {
			for _, w := range l.Ask() {
				_, _ = s.writeTo(ss, w, peer)
			}
		}
	}
	if s.cfg.relays {
		l.HopsFrom(func() []link.HopStatus { // of the hop the session has when it asks: it may take another's (inPlaceOf)
			if h, ok := ss.upstream().(interface{ Hops() []link.HopStatus }); ok {
				return h.Hops()
			}
			return nil
		})
	}
	if s.cfg.Reorder {
		ss.rb = reorder.New(0, s.cfg.reorderDepth(), s.cfg.reorderHold())
		ss.rb.AcceptLate(lateWindow)
		ss.rbEmit = func(p []byte) { s.writeUp(ss, p) }
		ss.rbTimer = time.AfterFunc(time.Hour, func() { s.releaseDue(ss) })
		ss.rbTimer.Stop()
	}
	s.mu.Lock()
	if _, exists := s.sessions[l.ID()]; exists || s.leaves.Load() {
		s.mu.Unlock()
		_ = up.Close()
		if exists {
			s.cfg.logf("session id collision %d; rejecting new handshake", l.ID())
		}
		return
	}
	s.sessions[l.ID()] = ss
	s.reaper.In(s.cfg.idle(), s.reap)
	s.mu.Unlock()
	if err := answer(ss); err != nil {
		s.cfg.logf("write resp: %v", err)
		s.mu.Lock()
		if s.sessions[l.ID()] == ss {
			delete(s.sessions, l.ID())
		}
		s.mu.Unlock()
		close(ss.done)
		_ = up.Close()
		return
	}
	s.settle()
	if w.key.name != "" {
		s.cfg.logf("session %d up for %v (%s) -> %v", l.ID(), addr, w.key.who(), s.upstream)
	} else {
		s.cfg.logf("session %d up for %v -> %v", l.ID(), addr, s.upstream)
	}
	switch {
	case s.single:
		s.singleOnce.Do(func() { go s.pumpSingle(ctx, up) })
	case s.hub == nil:
		go s.pumpUpstream(ctx, ss) // hub mode replies via the shared device reader
	}
	go s.tend(ctx, ss)
}

// pumpUpstream relays upstream replies back over the link to the peer.
func (s *Server) pumpUpstream(ctx context.Context, ss *serverSession) {
	pacer := cc.NewPacer(0)
	up := ss.upstream() // the one this session was made with: the reader stays with it
	bare, _ := up.(bareUpstream)
	for {
		var cl classed
		var err error
		if bare != nil {
			cl, err = bare.nextBack()
		} else {
			cl.b, err = up.ReadApp()
		}
		if err != nil {
			return // closed with its session, or gone
		}
		// What the upstream sends goes to the session that has it now: this
		// one, or the one that took its place, and its upstream with it
		// (inPlaceOf).
		for h := ss.heir.Load(); h != nil; h = ss.heir.Load() {
			ss, pacer = h, cc.NewPacer(0)
		}
		if cl.bare {
			if w, ok := encodeBare(ss.link, cl); ok {
				ss.sent.Add(1)
				peer, _ := ss.snapshot()
				if _, err := s.writeTo(ss, w, peer); err != nil {
					s.cfg.logf("write to peer: %v", err)
				}
				continue
			}
			cl.b = cl.datagram() // this client takes none bare: behind its channel, as a datagram
		}
		s.sendUp(ss, cl.b, pacer, nil)
	}
}

// pumpSingle is the one reader of a single-client server's upstream: each
// packet goes to the session current when it is read. With a reader per
// session, a session being replaced could be inside a read (up to a second on
// a TUN) and take the next packet with it, to an address nobody listens on.
func (s *Server) pumpSingle(ctx context.Context, up upConn) {
	if w, ok := up.(ReadWaker); ok {
		defer context.AfterFunc(ctx, w.WakeRead)()
	}
	pacer := cc.NewPacer(0)
	var last *serverSession
	var out outgoing
	many, _ := up.(interface{ more() ([]byte, bool) })
	for ctx.Err() == nil {
		app, err := up.ReadApp()
		if err != nil {
			if err == errUpTimeout {
				continue
			}
			return
		}
		for ok := true; ok && ctx.Err() == nil; {
			if cur := s.current.Load(); cur != nil { // else no client: dropped, as with no session at all
				if cur != last {
					pacer, last = cc.NewPacer(0), cur
				}
				s.sendUp(cur, app, pacer, &out)
			}
			if ok = many != nil; ok {
				app, ok = many.more()
			}
		}
		out.send()
	}
}

// sendUp encodes one packet from the upstream for ss and sends it to ss's
// client, with what else out has if that is not nil.
func (s *Server) sendUp(ss *serverSession, app []byte, pacer *cc.Pacer, out *outgoing) {
	ss.sent.Add(1)
	peer, _ := ss.snapshot()
	// The rate holds a datagram back before it is sealed: one that does not
	// go is not entered in the path's account as sent and lost, and no
	// repair is made for it.
	gated := 0
	if s.cfg.CC {
		ss.link.Offer(time.Now())
		gated = len(app)
		drop := pacer.Pace(ss.link.PacingRate(), gated, maxPaceWait)
		if pacer.Held() {
			ss.link.Held(time.Now())
		}
		if drop {
			return // shed: over the paced rate
		}
	}
	wires, err := ss.link.Encode(app)
	if err != nil {
		s.cfg.logf("encode: %v", err)
		return
	}
	if out != nil && !s.cfg.CC {
		out.of(s).add(ss, wires)
		return
	}
	defer func() {
		if s.cfg.CC && gated < 0 {
			pacer.Spend(-gated) // what the wire took beyond the datagram: its wrapping, repairs
		}
	}()
	for _, w := range wires {
		gated -= len(w)
		if _, err := s.writeTo(ss, w, peer); err != nil {
			s.cfg.logf("write to peer: %v", err)
			return
		}
	}
}

// reap ends the sessions nothing was heard of or sent to for the idle time,
// and is called again when the first of those left would have been.
func (s *Server) reap() {
	var over, asleep []*serverSession
	now, first := time.Now(), keptFor
	s.were.Store(nil)
	s.mu.Lock()
	for id, ss := range s.sessions {
		idle := s.cfg.idle()
		if ss.comesBack.Load() {
			idle = max(idle, keptFor)
		} else if n := ss.sent.Load(); n != ss.sentSeen {
			// Sent to since the last look: alive, as a packet from it would
			// say. Counted, not timed, on the way out: the clock was read for
			// every packet sent to say so. But not heard: the stream connection
			// goes by that (Heard), and what it sent to a client that had gone
			// was then what it was kept for, and it what the session was.
			ss.sentSeen, ss.sentAt = n, now
		}
		last := ss.heardAt()
		if ss.sentAt.After(last) {
			last = ss.sentAt
		}
		if silent := now.Sub(last); silent < idle {
			if first = min(first, idle-silent); silent < ss.quiet {
				first = min(first, ss.quiet-silent)
			} else {
				asleep = append(asleep, ss)
			}
			ss.link.Rest(now)
		} else {
			delete(s.sessions, id)
			over = append(over, ss)
		}
	}
	if len(s.sessions) > 0 {
		s.reaper.In(first, s.reap)
	}
	s.mu.Unlock()
	for _, ss := range over {
		s.closeSession(ss)
		s.cfg.logf("session %d reaped (idle)", ss.link.ID())
	}
	s.forget(s.tooMany(asleep))
}

func (s *Server) closeSession(ss *serverSession) {
	close(ss.done)
	if ss.key != nil {
		ss.key.in.Add(ss.in.Load())
		ss.key.out.Add(ss.out.Load())
	}
	if ss.heir.Load() == nil { // else the session that took its place has the upstream
		_ = ss.upstream().Close()
	}
	s.current.CompareAndSwap(ss, nil)
	if peer, _ := ss.snapshot(); peer != nil {
		s.mu.Lock()
		delete(s.hints, peer.AddrPort())
		s.mu.Unlock()
	}
	s.settle()
	if s.hub != nil {
		for _, ip := range ss.inners() {
			s.hub.unregister(ip, ss)
		}
	}
}

// replacedGrace is how long a single-client server leaves a session open
// after its client was heard on a newer one: what the client sent on it before
// it moved arrives in that time.
const replacedGrace = 2 * time.Second

// closeUnheard closes, when the client of a single-client server is first
// heard on ss, the sessions that are neither ss nor cur, the one ss replaces:
// sessions the client made and did not take. A client whose handshake is
// answered later than handshakeRetry sends another, and takes the answer
// that arrives first; which that was, the server learns when the client
// sends. Closed as each newer one was made, the session the client had
// taken was gone before its first datagram arrived, and a client whose
// handshake took longer than handshakeRetry never connected.
func (s *Server) closeUnheard(ss, cur *serverSession) {
	s.mu.Lock()
	var old []*serverSession
	for id, o := range s.sessions {
		if o != ss && o != cur {
			delete(s.sessions, id)
			old = append(old, o)
		}
	}
	s.mu.Unlock()
	for _, o := range old {
		s.closeSession(o)
	}
}

// heard makes ss the current session of a single-client server, if it is
// newer than the one that is: the client has sent on it, so it has the keys
// and is listening, and the upstream's packets go to it from here on. A
// datagram of an older session, late on its way, does not take that back.
func (s *Server) heard(ss *serverSession) {
	for {
		cur := s.current.Load()
		if cur == ss || (cur != nil && cur.born > ss.born) {
			return
		}
		select {
		case <-ss.done:
			return // closed while this datagram was on its way through
		default:
		}
		if cur != nil {
			s.follows(ss, cur)
		}
		if !s.current.CompareAndSwap(cur, ss) {
			continue
		}
		select {
		case <-ss.done:
			s.current.CompareAndSwap(ss, nil) // closed meanwhile
		default:
		}
		if cur != nil {
			s.mu.Lock()
			if len(s.ousted) > 64 {
				clear(s.ousted)
			}
			s.ousted[cur.link.ID()] = ss.link.ID()
			s.mu.Unlock()
			s.cfg.logf("session %d replaced by session %d", cur.link.ID(), ss.link.ID())
			time.AfterFunc(replacedGrace, func() { s.drop(cur) })
		}
		s.closeUnheard(ss, cur)
		return
	}
}

// drop closes ss if nothing has closed it yet.
func (s *Server) drop(ss *serverSession) {
	s.mu.Lock()
	mine := s.sessions[ss.link.ID()] == ss
	if mine {
		delete(s.sessions, ss.link.ID())
	}
	s.mu.Unlock()
	if mine {
		s.closeSession(ss)
	}
}

// inPlaceOf takes ss, on its client's word, for the session that client has
// moved to from another: a hop, a way out that changed. The word is a
// datagram of the other session that names ss, so it comes from an end with
// the keys of both, and of the same key as far as this server tells its
// clients apart. What was the client's and not the session's is then ss's:
// the inner addresses the hub sends to it (a server of several clients,
// which would otherwise send to the old session until the client sent
// something from each address again, and to nobody once the client had let
// the old session go); the upstream socket (a relay: the service behind it
// goes on seeing the source port it knew); and what was asked for error
// correction, each way.
func (s *Server) inPlaceOf(ss *serverSession, proof []byte) {
	if len(proof) < 4 {
		return
	}
	sid := binary.BigEndian.Uint32(proof)
	s.mu.Lock()
	old := s.sessions[sid]
	by, ousted := s.ousted[sid]
	s.mu.Unlock()
	if ousted && by != ss.link.ID() {
		s.crowded("two clients use this server, which is for one, and what comes back goes to the later one. The other has its pages, and no answers to DNS or any other UDP: start the server with -multi, and give each device a tun-addr of its own")
	}
	if old == nil || old == ss || old.key != ss.key || old.born > ss.born || !old.link.MovedTo(proof, ss.link.ID()) {
		return
	}
	// Once, and not of a session that is being closed: whoever takes a
	// session out of the table closes its upstream unless it has an heir.
	s.mu.Lock()
	took := s.sessions[sid] == old && old.heir.CompareAndSwap(nil, ss)
	s.mu.Unlock()
	if !took {
		return
	}
	if !s.single && s.hub == nil {
		// A relay: each session has an upstream socket of its own. The one
		// made for ss has carried nothing; ss takes old's, whose reader goes
		// on reading it and sends what it reads to ss (pumpUpstream).
		ss.mu.Lock()
		fresh := ss.up
		ss.up = old.upstream()
		ss.mu.Unlock()
		_ = fresh.Close()
		if seg, ok := ss.upstream().(interface{ movedTo(uint32) }); ok {
			seg.movedTo(ss.link.ID()) // a chain's segment reports to the session that has it
		}
	}
	if s.hub != nil {
		for _, ip := range old.inners() {
			s.route(ss, ip)
		}
	}
	s.follows(ss, old)
	s.cfg.logf("session %d takes the place of session %d", ss.link.ID(), old.link.ID())
	if !s.single { // a single-client server lets the old session go when it hears the new one (heard)
		// What the client sent on the old session before it moved is still on
		// its way for a moment; after that nothing comes on it again, and it
		// need not wait out the idle time with its loops and buffers.
		time.AfterFunc(replacedGrace, func() { s.drop(old) })
	}
}

// follows has ss begin where old was: the same client over the same path.
// For error correction, what old was asked for holds for ss from its next
// packet, and ss asks what old asked (asker); and its path starts
// from the rate old's account measured (link.InheritRate).
func (s *Server) follows(ss, old *serverSession) {
	if s.cfg.FEC.Enabled && ss.after.CompareAndSwap(nil, old) {
		ss.link.InheritFEC(old.link)
		ss.link.By(time.Now())
	}
	ss.link.InheritRate(old.link)
	ss.link.InheritReach(old.link)
}

// live is the sessions that somebody may be heard on.
func (s *Server) live() (l []*serverSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ss := range s.sessions {
		if ss.link != nil && !ss.resting() && ss.heir.Load() == nil {
			l = append(l, ss)
		}
	}
	return l
}

// leave has nobody get a session from here on. What comes by way of another node comes until
// the last, and who had an answer to that after the farewell had a session with nobody, and
// was not to hear so.
func (s *Server) leave() {
	s.mu.Lock()
	s.leaves.Store(true)
	s.mu.Unlock()
}

// farewell tells everybody that has a session that it is over.
func (s *Server) farewell() {
	for _, ss := range s.live() {
		peer, _ := ss.snapshot()
		for _, w := range ss.link.Farewell(s.holding.Err() != nil) {
			_, _ = s.writeTo(ss, w, peer)
		}
	}
}

func (s *Server) closeAllSessions() {
	s.mu.Lock()
	s.reaper.Stop()
	sessions := make([]*serverSession, 0, len(s.sessions))
	for id, ss := range s.sessions {
		delete(s.sessions, id)
		sessions = append(sessions, ss)
	}
	s.mu.Unlock()
	for _, ss := range sessions {
		s.closeSession(ss)
	}
}

// ---- Client ---------------------------------------------------------------

// PacketRouter optionally diverts/rewrites TUN packets for per-app routing
// (implemented by internal/appengine). It is invoked only in VPN mode and only
// when set on Config; the plain split tunnel passes nil and is untouched.
type PacketRouter interface {
	// RouteOutbound is called for each packet read from the TUN. It returns
	// true if the (possibly rewritten) packet should be tunnelled, or false if
	// the router already handled it out-of-band (e.g. sent it out directly).
	RouteOutbound(pkt []byte) (forward bool)
	// RouteInbound is called for each packet arriving from the tunnel before it
	// is written to the TUN, to undo any outbound rewrite (e.g. DNS steering).
	// It returns false to keep the packet from the TUN: the router has taken
	// it, and writes it itself if and when it is due.
	RouteInbound(pkt []byte) (deliver bool)
}

// Routers chains packet routers. Outbound, each is asked in turn until one
// takes the packet; inbound, in the reverse order, so that a router sees its
// own rewrites undone by the ones after it before it reads a packet.
type Routers []PacketRouter

func (rs Routers) RouteOutbound(pkt []byte) bool {
	for _, r := range rs {
		if !r.RouteOutbound(pkt) {
			return false
		}
	}
	return true
}

func (rs Routers) RouteInbound(pkt []byte) bool {
	for i := len(rs) - 1; i >= 0; i-- {
		if !rs[i].RouteInbound(pkt) {
			return false
		}
	}
	return true
}

// udpApp is the proxy-mode application side: a local UDP socket. It remembers the
// last sender so replies go back to it (one local application per client).
type udpApp struct {
	conn *net.UDPConn
	buf  []byte
	mu   sync.Mutex
	peer *net.UDPAddr
}

func (u *udpApp) ReadPacket() ([]byte, error) {
	if u.buf == nil {
		u.buf = make([]byte, maxDatagram)
	}
	n, addr, err := u.conn.ReadFromUDP(u.buf)
	if err != nil {
		return nil, woken(u.conn, err)
	}
	u.mu.Lock()
	u.peer = addr
	u.mu.Unlock()
	return u.buf[:n], nil
}

// WakeRead ends the wait of a ReadPacket under way.
func (u *udpApp) WakeRead() { _ = u.conn.SetReadDeadline(time.Now()) }

func (u *udpApp) WritePacket(pkt []byte) error {
	u.mu.Lock()
	peer := u.peer
	u.mu.Unlock()
	if peer == nil {
		return nil // no local application has spoken yet
	}
	_, err := u.conn.WriteToUDP(pkt, peer)
	return err
}

func (u *udpApp) Close() error { return u.conn.Close() }

type Client struct {
	app       PacketIO              // application side: a local UDP socket (proxy) or a TUN device (VPN)
	door      atomic.Bool           // a node's: its sessions from now on are from the door (door.go)
	atDoor    bool                  // the one there is, is
	servers   []*net.UDPAddr        // one or more server addresses; multi-route fails over between them
	madeIn    map[int]time.Duration // how long the session last made with each server took to make (answerSilence)
	cfg       Config
	keepalive time.Duration
	cal       *calib.Calibrator

	hsMu sync.Mutex    // serializes (re)handshakes so failover and auth-recovery don't race
	shut bool          // under it: the client has ended, and what a handshake makes now is of nobody
	made chan struct{} // closed once there is a session, while Start waits for the first

	obf         *obfs.Obfuscator // owned outer obfuscator (nil if Config.Obfs off); reused across re-handshakes so an autotuned shaping mode persists
	overTCP     atomic.Bool      // transport=auto: the next handshake goes under TCP headers, the last under none having had no answer; or the reverse
	started     atomic.Bool      // Start is one-shot; duplicate starts would create competing app readers
	recent      report.Recent    // how the session has been in the last two minutes
	news        news.News        // there is something new to see of it (tell)
	lifecycleMu sync.Mutex
	runDone     chan struct{} // closed after every goroutine from the current Start has stopped
	wireDone    chan struct{} // closed once the wire is, after Start's context is done (WireClosed)

	mu        sync.Mutex
	serverIdx int
	tun       wireConn
	link      *link.Link
	lastHS    time.Time
	been      map[string]bool            // servers that this client has been to under a look, and that know one come back
	wayOut    net.IP                     // the local address the session was made from (watchWayOut)
	sessionOf string                     // the server the session is with
	told      string                     // what OnSession was last told (hsMu)
	exp       explorer                   // the flows it tries (exploreLoop)
	carryBits atomic.Int32               // tellCarry's
	changed   news.News                  // the client has taken another session
	dial      map[string]*dialPlan       // by server: its ports, and which the next handshake goes to (dialports.go)
	began     netip.AddrPort             // where the session was made
	lastTX    lastly                     // an application datagram was sent (health)
	packets   atomic.Int64               // when a packet that is of no stream last went, or came in an exchange still open (exchanging), unix nanoseconds
	awake     news.News                  // a flow has come back (rest.go)
	learned   map[string]rstream.Learned // by server: what the last stream connection there found out (streamMu)
	ended     atomic.Uint64              // what had crossed when flows of the session were last all over (tendFlows)
	silence   chan *link.Link            // a session found silent (tend), for failoverLoop
	// last calibration result, replayed onto a fresh link after re-handshake
	haveCalib bool
	calWin    sizing.Window
	calMaxW   int
	shorter   bool // the session goes over IPv6, or may come to (size)
	mtu       int  // Config.mtu of its way
	underTCP  bool // the session's first path is under TCP headers
	// The chain beyond, as the relay this client is of last said it (keyed by
	// absolute hop, 1-based; hop 0 is the client's own segment).
	hops map[int]link.HopStatus

	reading *link.Link // the session pumpWire is inside a read of, or decoding from: drainOld waits it out on the replaced one (under mu)
	readOn  sync.Cond  // told when that changes (of mu)

	refused atomic.Bool // a node's: the session's first socket was refused (wants)
	movedAt uint32      // and the last of this machine's moves that it has looked to (Mesh.moves)

	strays strayLog // datagrams on the wire that did not authenticate

	streamMu sync.Mutex
	streams  *clientStreams // the stream connection, once a stream was opened
	token    uint32         // the latest one's

	chain    *Client            // the client of the chain that carries this one's session, when this one runs it (NewCarriedClientVia)
	endChain context.CancelFunc // it ends after this one, which has its last to send by it

	traffic                      // the application's bytes in and out
	talk    atomic.Pointer[talk] // a node's: what goes on its session (talk.go)
}

// traffic counts the application's bytes through a client: as they cross the tunnel, those of streams
// with what repairs them and speaks of them; and both ways without that, in packets and on streams.
type traffic struct {
	up, down             atomic.Uint64
	inPackets, onStreams atomic.Uint64
}

// handUp gives a packet that came out of the tunnel to the application.
func (c *Client) handUp(pkt []byte) error {
	c.down.Add(uint64(len(pkt)))
	c.inPackets.Add(uint64(len(pkt)))
	if token, stream, p, ok := parseDatagramPacket(pkt); ok && c.cfg.Mesh != nil {
		c.cfg.Mesh.saidDatagram(c.cfg.node, token, stream, p, nil)
		return nil
	} else if ok {
		c.streamMu.Lock()
		cs, had := c.streams, c.token != 0
		c.streamMu.Unlock()
		if cs != nil && cs.token == token {
			cs.conn.Datagram(stream, p)
		}
		if had { // else it is none: a client that has no streams may carry anything
			return nil
		}
	}
	if c.cfg.Rests && c.exchanging() {
		c.packets.Store(time.Now().UnixNano())
	}
	return c.app.WritePacket(pkt)
}

// NewClient takes an already-listening local UDP socket and the server address.
// keepalive <= 0 disables keepalives.
func NewClient(local *net.UDPConn, server *net.UDPAddr, cfg Config, keepalive time.Duration) *Client {
	return &Client{app: &udpApp{conn: local}, servers: cloneServers([]*net.UDPAddr{server}), cfg: cfg, keepalive: keepalive, obf: cfg.newObf(), silence: make(chan *link.Link, 1)}
}

// NewMultiClient is like NewClient but takes several server addresses (e.g. one
// that reaches the exit over a leased line and one over the public internet). The client uses one at a
// time, and goes to the next when the one in use falls silent while it is
// sending and the next answers (answerSilence). A single end-to-end flow can't
// split its bytes across two egress IPs, so this buys resilience rather than
// aggregate bandwidth.
func NewMultiClient(local *net.UDPConn, servers []*net.UDPAddr, cfg Config, keepalive time.Duration) *Client {
	return &Client{app: &udpApp{conn: local}, servers: cloneServers(servers), cfg: cfg, keepalive: keepalive, obf: cfg.newObf(), silence: make(chan *link.Link, 1)}
}

func cloneServers(servers []*net.UDPAddr) []*net.UDPAddr {
	out := make([]*net.UDPAddr, len(servers))
	for i, addr := range servers {
		if addr != nil {
			cp := *addr
			cp.IP = append(net.IP(nil), addr.IP...)
			out[i] = &cp
		}
	}
	return out
}

// currentServer returns the address the client is presently using.
func (c *Client) currentServer() *net.UDPAddr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.servers[c.serverIdx]
}

// rotateServer advances to the next server (no-op with a single address).
func (c *Client) rotateServer() {
	c.mu.Lock()
	c.serverIdx = (c.serverIdx + 1) % len(c.servers)
	c.mu.Unlock()
}

// SwitchTo re-handshakes to server/exit index i, reusing the same local app and
// TUN device so the interface, routes and DNS never drop on a switch — only the
// wire re-handshakes (the new session replays the discovered shaping). This is
// what makes yamabiko's exit switching seamless, unlike a full proxy-config
// reload that tears the interface down.
func (c *Client) SwitchTo(i int) error {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	c.mu.Lock()
	n := len(c.servers)
	cur := c.serverIdx
	c.mu.Unlock()
	if i < 0 || i >= n {
		return fmt.Errorf("relay: exit index %d out of range [0,%d)", i, n)
	}
	if i == cur {
		return nil // already there
	}
	c.mu.Lock()
	c.serverIdx = i
	c.mu.Unlock()
	if err := c.handshake(); err != nil {
		// dialHandshake is make-before-break: a failed attempt leaves the old
		// wire serving traffic. Keep the advertised active index consistent with
		// that still-live wire instead of claiming that the failed exit is active.
		c.mu.Lock()
		c.serverIdx = cur
		c.mu.Unlock()
		return err
	}
	return nil
}

// ActiveServer returns the index of the server/exit currently in use.
func (c *Client) ActiveServer() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.serverIdx
}

// ServerCount returns how many servers/exits the client was configured with.
func (c *Client) ServerCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.servers)
}

// Start performs the initial handshake (retrying until ctx is cancelled or it
// succeeds) and launches the relay goroutines. It returns once the tunnel is up.
func (c *Client) Start(ctx context.Context) error {
	if err := c.validateStart(); err != nil {
		return err
	}
	if !c.started.CompareAndSwap(false, true) {
		return errors.New("relay: client already started")
	}
	c.cfg.gone, c.cfg.back = c.lost, c.awake.Tell
	if c.cfg.Hellos == nil {
		c.cfg.Hellos = new(Hellos)
	}
	done, wireDone := make(chan struct{}), make(chan struct{})
	c.lifecycleMu.Lock()
	c.runDone, c.wireDone = done, wireDone
	c.lifecycleMu.Unlock()
	started := false
	defer func() {
		if !started {
			c.started.Store(false)
			if c.chain != nil {
				c.endChain()
			}
			close(done)
			close(wireDone)
		}
	}()
	if c.chain != nil {
		// The chain first: the session's handshake goes through it.
		var on context.Context
		on, c.endChain = context.WithCancel(context.WithoutCancel(ctx))
		stop := context.AfterFunc(ctx, c.endChain)
		defer stop()
		if err := c.chain.Start(on); err != nil {
			return err
		}
	}
	var news <-chan struct{}
	node := c.cfg.further != nil                           // a node's client: asknode.go
	if len(c.servers) > 0 && c.cfg.carry == nil && !node { // a chain's client watches the way for those it carries
		changes := c.cfg.changes
		if changes == nil {
			changes = netcfg.Changes
		}
		news = changes(ctx) // from before there is a session: what changes while it is made counts
	}
	c.readOn.L = &c.mu
	if node {
		c.askAndHave(ctx, nil, nil, false)
		if err := ctx.Err(); err != nil {
			return err
		}
	} else if err := c.firstSession(ctx); err != nil {
		return err
	}
	if c.cfg.Calibrate {
		cs := c.cfg.Calib
		if cs.MaxWire <= 0 {
			c.mu.Lock()
			l := c.link
			c.mu.Unlock()
			if l != nil {
				cs.MaxWire = l.Params().MaxWire
			} else {
				cs.MaxWire = c.cfg.linkConfig().MaxWire
			}
		}
		if cs.Logger == nil {
			cs.Logger = c.cfg.Logger
		}
		cs.Watched = func() bool {
			l := c.currentLink()
			return l != nil && l.Has(crypto.Cap312)
		}
		c.cal = calib.New(cs, c.sendProbeReq, c.applyCalibration)
	}
	c.exp.trialPace = tryPace
	var workers sync.WaitGroup
	run := func(fn func()) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			fn()
		}()
	}
	run(func() { c.pumpWire(ctx) })
	run(func() { c.pumpLocal(ctx) })
	if node {
		run(func() { c.keepNode(ctx) })
	} else {
		run(func() { c.failoverLoop(ctx) })
	}
	if c.cfg.Transport == "auto" {
		run(func() { c.underTCPLoop(ctx) })
	}
	if c.keepalive > 0 {
		run(func() { c.keepaliveLoop(ctx) })
	}
	if c.cfg.hop() > 0 {
		run(func() { c.hopLoop(ctx) })
	}
	if news != nil {
		run(func() { c.watchWayOut(ctx, news) })
	}
	run(func() { c.exploreLoop(ctx) })
	if c.cal != nil {
		run(func() { c.cal.Run(ctx) })
	}
	run(func() { c.tend(ctx) })
	run(func() { c.watchLoop(ctx) })
	if c.cfg.Autotune > 0 {
		run(func() { c.autotuneLoop(ctx) })
	}
	run(func() { c.closeWireOnDone(ctx, wireDone) })
	go func() {
		workers.Wait()
		close(done)
	}()
	started = true
	return nil
}

func (c *Client) validateStart() error {
	switch app := c.app.(type) {
	case nil:
		return errors.New("relay: client application endpoint is required")
	case *udpApp:
		if app == nil || app.conn == nil {
			return errors.New("relay: client UDP application socket is required")
		}
	case *tunApp:
		if app == nil || app.dev == nil {
			return errors.New("relay: client TUN device is required")
		}
	case *routedApp:
		if app == nil || app.inner == nil || app.inner.dev == nil || app.r == nil {
			return errors.New("relay: routed client application endpoint is invalid")
		}
	}
	if len(c.servers) == 0 {
		return errors.New("relay: at least one server is required")
	}
	if len(c.cfg.PSK) != crypto.PSKSize { // only a server may run on its peers' keys alone
		return fmt.Errorf("relay: client PSK must be %d bytes, got %d", crypto.PSKSize, len(c.cfg.PSK))
	}
	if c.cfg.Look != "" && c.cfg.LookName == "" {
		return errors.New("relay: a look needs the server name to ask for (LookName)")
	}
	for i, server := range c.servers {
		if server == nil {
			return fmt.Errorf("relay: server %d is nil", i)
		}
	}
	return c.cfg.Validate()
}

// Wait blocks until all goroutines launched by the current Start have stopped.
// It is primarily used by transport fallback so two clients never consume the
// same application/TUN concurrently during a handoff.
func (c *Client) Wait() {
	c.lifecycleMu.Lock()
	done := c.runDone
	c.lifecycleMu.Unlock()
	if done != nil {
		<-done
	}
	if c.chain != nil {
		c.chain.Wait()
	}
}

// WireClosed is closed once the client's wire is, after the context its Start
// was given is done: what the wire holds -- a fake-TCP wire's firewall rule
// on Linux -- has been given back by then. A process that ends at once when
// its context is done ends before that; one that waits for this, not.
func (c *Client) WireClosed() <-chan struct{} {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	return c.wireDone
}

func (c *Client) closeWireOnDone(ctx context.Context, wireDone chan struct{}) {
	defer close(wireDone)
	<-ctx.Done()
	c.closeStreams()
	// Serialize with all make-before-break handshakes. The application side is
	// caller-owned (and may be reused by a TCP fallback), so only close the wire
	// this client opened.
	c.hsMu.Lock()
	c.shut = true
	c.mu.Lock()
	w := c.tun
	c.mu.Unlock()
	if w != nil {
		_ = w.Close()
	}
	c.hsMu.Unlock()
	if c.chain != nil {
		c.endChain()
		<-c.chain.WireClosed()
	}
}

// cardSample is the session as the scorecard reads it: each path's account
// (link.Paths). With no session nothing gets through.
func (c *Client) cardSample() report.Sample {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return report.Sample{At: time.Now(), Silent: true}
	}
	delivered, recovered := l.Delivery()
	s := report.Sample{At: time.Now(), Silent: l.Silent(), Sent: l.PeerSent(), Delivered: delivered, Recovered: recovered, Window: l.Params().Win}
	for _, p := range l.Paths() {
		s.Paths = append(s.Paths, report.PathSample{
			ID: p.ID, Active: p.Active, CarriesIn: p.CarriesIn(), MinRTT: p.MinRTT, SRTT: p.SRTT, RTTVar: p.RTTVar, Queue: p.Queue,
			Rate: p.Rate, Pressed: p.Pressed, LossOut: p.Loss, OutKnown: p.Known, LossIn: p.LossIn, InKnown: p.InKnown,
			Came: p.Came, Went: p.Went,
		})
	}
	return s
}

// Score is how good a line the session has had in the last two minutes, out of a
// hundred; ok is false while nothing has been measured.
func (c *Client) Score() (points int, ok bool) { return c.recent.Score(time.Now()) }

// tell says that there is something new to see of the session.
func (c *Client) tell() {
	c.news.Tell()
	c.cfg.News.Tell()
}

// watchLoop looks at the session when there is news of it, once a second at
// the most, for its score, and emits a scorecard every Report interval (and
// once on shutdown).
func (c *Client) watchLoop(ctx context.Context) {
	var card *report.Card
	var emit <-chan time.Time
	emitCard := func() {
		if card == nil {
			return
		}
		if c.cfg.OnReport != nil {
			c.cfg.OnReport(card.Render(time.Now()))
		} else {
			c.cfg.logf("%s", card.Render(time.Now()))
		}
		card = report.New(time.Now())
	}
	if c.cfg.Report > 0 {
		card = report.New(time.Now())
		t := time.NewTicker(c.cfg.Report)
		defer t.Stop()
		emit = t.C
	}
	for ctx.Err() == nil {
		next := c.news.Next()
		s := c.cardSample()
		c.recent.Observe(s)
		if card != nil {
			card.Observe(s)
			if hops := c.Hops(); len(hops) > 1 { // link-aware: only when a chain is seen
				hs := make([]report.HopSample, len(hops))
				for i, h := range hops {
					hs[i] = report.HopSample{Hop: h.Hop, MinRTT: h.MinRTT, Loss: h.Loss, BtlBw: h.BtlBw, Win: h.Win}
				}
				card.ObserveHops(hs)
			}
		}
		select {
		case <-ctx.Done():
		case <-emit:
			emitCard()
		case <-next:
			select {
			case <-ctx.Done():
			case <-emit:
				emitCard()
			case <-time.After(time.Second):
			}
		}
	}
	emitCard()
}

// tuneModes is what the tuner tries: the obfuscation's two prefixes, which the
// path may treat differently and which cost the same, the one it is set to
// first. Without obfuscation there is nothing to try. Nor are the repairs asked
// for: they follow the loss that is counted, all the time (FECConfig.ask).
func (c *Client) tuneModes() []obfs.Mode {
	if c.obf == nil {
		return nil
	}
	set := c.cfg.obfsMode()
	if set == obfs.ModeTLS {
		return []obfs.Mode{set, obfs.ModePlain}
	}
	return []obfs.Mode{set, obfs.ModeTLS}
}

// fate is packets this end sent whose fate is known, and those that did not
// arrive.
type fate struct{ known, lost uint64 }

func (f fate) since(was fate) fate { return fate{f.known - was.known, f.lost - was.lost} }

// less says that f lost less than g, beyond what chance would show: what a path
// is chosen by.
func (f fate) less(g fate) bool {
	if f.known == 0 || g.known == 0 {
		return false
	}
	return link.LessLoss(float64(f.lost)/float64(f.known), float64(f.known), float64(g.lost)/float64(g.known), float64(g.known))
}

// sentOn is the fate of what this end has sent, on the paths the session has.
func (c *Client) sentOn() (f fate) {
	for _, p := range c.Paths() {
		f.known, f.lost = f.known+p.Fated, f.lost+p.Lost
	}
	return f
}

// fateFor is the fate of what goes in the next d.
func (c *Client) fateFor(ctx context.Context, d time.Duration) fate {
	was := c.sentOn()
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
	now := c.sentOn()
	if now.known < was.known || now.lost < was.lost {
		return fate{} // another session meanwhile: its counts begin again
	}
	return now.since(was)
}

// bestMode is the mode of those whose packets fared as tried says that loses
// least; the first, which is the one that is set, unless another clearly does.
func bestMode(tried []fate) int {
	best := 0
	for i, f := range tried {
		if f.less(tried[best]) {
			best = i
		}
	}
	return best
}

// autotuneLoop tries the prefixes and keeps the one that loses less on the way
// out, the only way they go; and again after the interval, or once the path
// loses clearly more than it did then.
func (c *Client) autotuneLoop(ctx context.Context) {
	const settle, measure = 4 * time.Second, 12 * time.Second
	modes := c.tuneModes()
	if modes == nil {
		return
	}
	for {
		c.cfg.logf("autotune: trying %d prefixes (~%s)", len(modes), time.Duration(len(modes))*(settle+measure))
		tried := make([]fate, len(modes))
		for i, m := range modes {
			c.setPrefix(m)
			c.fateFor(ctx, settle)
			tried[i] = c.fateFor(ctx, measure)
		}
		if ctx.Err() != nil {
			return
		}
		best := bestMode(tried)
		c.setPrefix(modes[best])
		c.cfg.logf("autotune: chose obfs=%s (%d of %d packets lost)", modes[best], tried[best].lost, tried[best].known)
		for end := time.Now().Add(c.cfg.Autotune); ctx.Err() == nil && time.Now().Before(end); {
			if now := c.fateFor(ctx, min(30*time.Second, time.Until(end))); tried[best].less(now) {
				c.cfg.logf("autotune: %d of %d packets lost now, trying again", now.lost, now.known)
				break
			}
		}
	}
}

// setPrefix has the datagrams begin as m says, which the peer reads as well as the other,
// and be as long as the session means them to with it.
func (c *Client) setPrefix(m obfs.Mode) {
	c.obf.SetMode(m)
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l != nil {
		l.EnableObfs(c.cfg.shaper(c.obf, l.Has(crypto.Cap312)).Overhead())
	}
}

// Paths is how each path of the current session stands, as this end sees its
// own sending on it. One entry on a session with one path.
func (c *Client) Paths() []link.PathStat {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return nil
	}
	return l.Paths()
}

// describePaths is one line on a session's paths: which carry the traffic, and
// the loss and round trip measured on each.
func describePaths(paths []link.PathStat) string {
	var b strings.Builder
	for i, p := range paths {
		if i > 0 {
			b.WriteString(" | ")
		}
		fmt.Fprintf(&b, "%d", p.ID)
		if p.Active {
			b.WriteString("*")
		}
		switch {
		case p.Dead:
			b.WriteString(" dead")
		case !p.Known:
			b.WriteString(" measuring")
		default:
			fmt.Fprintf(&b, " %.1f%% %dms", 100*p.Loss, p.MinRTT.Milliseconds())
		}
	}
	return b.String()
}

// Stats is a snapshot of the client's measured path quality.
type Stats struct {
	MinRTT    time.Duration
	LastRTT   time.Duration
	BtlBw     float64 // bytes/sec
	Loss      float64 // 0..1 (from FEC; 0 if FEC off)
	Window    sizing.Window
	MaxWire   int    // current max wire payload (reduced if PMTU discovery found fragmentation)
	Delivered uint64 // application datagrams handed up
	Recovered uint64 // of those, reconstructed by FEC (loss masked)
	// The application's bytes that have gone into the tunnel and come out of it
	// since the client started, across every session it has had.
	BytesUp, BytesDown uint64
	Secured            bool // the session is under its post-quantum keys
}

// Stats returns the current measured path quality (zero until ACKs arrive).
func (c *Client) Stats() Stats {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	return statsOf(l, c.up.Load(), c.down.Load())
}

// statsOf is those of a session, or of none, by which so many bytes have gone and come.
func statsOf(l *link.Link, up, down uint64) Stats {
	if l == nil {
		return Stats{BytesUp: up, BytesDown: down}
	}
	delivered, recovered := l.Delivery()
	p := l.Params()
	return Stats{
		MinRTT:    l.MinRTT(),
		LastRTT:   l.LastRTT(),
		BtlBw:     l.BtlBw(),
		Loss:      l.Loss(),
		Window:    p.Win,
		MaxWire:   p.MaxWire,
		Delivered: delivered,
		Recovered: recovered,
		BytesUp:   up,
		BytesDown: down,
		Secured:   l.Secured(),
	}
}

// CurrentWindow reports the window the client is currently shaping its egress
// to (inactive until calibration finds one, unless seeded via Config.Win).
func (c *Client) CurrentWindow() sizing.Window {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return sizing.Window{}
	}
	return l.Params().Win
}

// sendProbeReq transmits a PROBEREQ over the current tunnel (used by the calibrator).
func (c *Client) sendProbeReq(gen uint32, specs []frame.ProbeSpec) error {
	c.mu.Lock()
	l, tun := c.link, c.tun
	c.mu.Unlock()
	if l == nil || tun == nil {
		return errors.New("relay: tunnel not ready")
	}
	wire, err := l.EncodeProbeReq(gen, specs)
	if err != nil {
		return err
	}
	_, err = tun.Write(wire)
	return err
}

// applyCalibration is the calibrator's result hook: shape our own egress and
// tell the server to shape the (filtered) return path.
func (c *Client) applyCalibration(win sizing.Window, maxWire int) {
	c.mu.Lock()
	first := c.underTCP
	if first {
		maxWire += fakeTCPWireOverhead // kept as a UDP flow has it: size
	}
	c.haveCalib, c.calWin, c.calMaxW = true, win, maxWire
	l, tun := c.link, c.tun
	c.mu.Unlock()
	if l == nil {
		return
	}
	_, apart := l.ApartPath()
	c.size(l, tun, first || apart)
	c.cfg.logf("calibrated: shaping wire [%d,%d] (IP total [%d,%d]) mtu %d",
		win.Lo, win.Hi, win.Lo+28, win.Hi+28, maxWire)
}

// handshakeTimeout is how long a dial waits for a handshake to be answered, and
// handshakeRetry how long after its first handshake-init it sends another; each
// later one waits twice as long as the one before.
var (
	handshakeTimeout = 5 * time.Second
	handshakeRetry   = 250 * time.Millisecond
)

// handshakeOver makes the handshake on a wire, and returns the session and the
// round trip of the init that was answered.
//
// On the paths this is built for a datagram is lost about one time in seven. So the init
// goes in more pieces than the server needs (crypto, pieces.go), and if nothing is heard of it
// a new one goes when the answer is due (retry), then after twice as long, and so on, until one is
// answered or the timeout runs out. Each is a fresh handshake with its own ephemeral key -- a
// server that knows nothing of pieces takes the same init only once -- and an answer to any of
// them is taken, so a late answer to an early init is not wasted. Of one that is answered in
// part the rest is asked for a round trip later.
func handshakeOver(tun wireConn, cfg Config, retry time.Duration) (*crypto.Session, time.Duration, error) {
	type attempt struct {
		init *crypto.Initiator
		by   outlet
		sent time.Time
		rtt  time.Duration // once some of the answer is here
	}
	var tries []*attempt
	var part *attempt // the one answered in part
	end := time.Now().Add(handshakeTimeout)
	wait := retry
	buf := make([]byte, 2048)
	if cfg.ask != nil {
		defer cfg.ask.wakes(tun)()
	}
	to := []outlet{oneWire{tun}}
	if f, ok := tun.(*several); ok {
		to = f.hosts // to each its own (askports.go)
	}
	for {
		now := time.Now()
		if wait > pqTimeout {
			part = nil // whoever answered that is gone
		}
		if part != nil {
			if err := part.by.more(part.init); err != nil {
				return nil, 0, err
			}
		} else {
			for _, by := range to {
				init, err := cfg.newInitiator()
				if err != nil {
					return nil, 0, err
				}
				tries = append(tries[max(len(tries)-15, 0):], &attempt{init: init, by: by, sent: time.Now()})
				if err := by.ask(init); err != nil {
					return nil, 0, err
				}
			}
		}
		next := now.Add(wait)
		wait *= 2
		if cfg.ask != nil && part == nil {
			next = cfg.ask.again(now)
		} else if next.After(end) && cfg.ask == nil {
			next = end
		}
		for {
			_ = tun.SetReadDeadline(next)
			if cfg.ask != nil && cfg.ask.now() {
				if err := cfg.ask.ctx.Err(); err != nil {
					return nil, 0, err
				}
				break
			}
			n, err := tun.Read(buf)
			if err != nil {
				if cfg.ask != nil && !errors.Is(err, net.ErrClosed) {
					if !isTimeout(err) { // nothing listens there: not yet, or not any more
						cfg.ask.rest(next)
					}
					break
				}
				if isTimeout(err) && time.Now().Before(end) {
					break // send another
				}
				return nil, 0, err
			}
			for _, t := range slices.Backward(tries) {
				sess, err := t.init.Finish(buf[:n])
				if errors.Is(err, crypto.ErrAuth) || errors.Is(err, crypto.ErrShort) {
					continue // not this init's answer, or not an answer at all
				}
				if t.rtt == 0 {
					t.rtt = time.Since(t.sent)
				}
				if err == nil {
					if h, ok := t.by.(*oneHost); ok {
						h.of.won = h
					}
					return sess, t.rtt, nil
				}
				if !errors.Is(err, crypto.ErrMore) {
					return nil, 0, err // an answer that says no
				}
				wait = pqWait(t.rtt)
				if part == nil {
					part, next = t, time.Now().Add(wait)
				}
				break
			}
		}
	}
}

// dialUDP opens a client's socket to its server, through Control if there is
// one. It is an error if the system would send by the tunnel's own adapter, as
// while a machine that changes networks has no other way out: the session's
// packets would go into the session.
func (c Config) dialUDP(addr *net.UDPAddr) (*net.UDPConn, error) {
	d := net.Dialer{Control: c.Control}
	conn, err := d.Dial("udp", addr.String())
	if err != nil {
		return nil, err
	}
	from := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	if c.Servers != nil && slices.ContainsFunc(c.Inner, func(own netip.Prefix) bool { return own.Addr() == from }) {
		_ = conn.Close()
		return nil, fmt.Errorf("the way to %v leads into the tunnel itself", addr)
	}
	return conn.(*net.UDPConn), nil
}

// wayOut is the local address this machine would send to server from now, and
// how long a packet may be on that way (routeMTU): a socket made the way the
// wire's are, asked where it is, and closed. Nothing is sent.
func (c Config) wayOut(server *net.UDPAddr) (from net.IP, mtu int, err error) {
	if c.wayOutOf != nil {
		return c.wayOutOf(server)
	}
	conn, err := c.dialUDP(server)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP, routeMTU(conn), nil
}

// dialHandshake dials addr and completes the initiator side of the handshake,
// returning the connected socket and an established, cfg-shaped link. obf, when
// non-nil, is the caller-owned obfuscator to reuse so an autotuned shaping mode
// survives a reconnect; pass nil to derive a fresh one from cfg.
func dialHandshake(addr *net.UDPAddr, cfg Config, obf *obfs.Obfuscator) (wireConn, *link.Link, error) {
	tun, l, _, err := dialFirst([]*net.UDPAddr{addr}, cfg, obf)
	return tun, l, err
}

// dialFirst is dialHandshake with whichever of the places in to is the first to answer, and
// says which it was. More than one is for the plain handshake over UDP alone (askports.go).
func dialFirst(to []*net.UDPAddr, cfg Config, obf *obfs.Obfuscator) (wireConn, *link.Link, *net.UDPAddr, error) {
	addr := to[0]
	var wc wireConn
	var from *several
	var asked []askedFlow // as many of them as the session is to have paths
	defer func() {
		for _, f := range asked {
			_ = f.Close()
		}
	}()
	var err error
	if cfg.carry != nil {
		cc, derr := cfg.carry.dial() // a channel of the chain that carries the session
		if derr != nil {
			return nil, nil, nil, derr
		}
		wc = cc
	} else if cfg.door {
		wc, err = cfg.Mesh.fromDoor(addr, cfg.PSK)
	} else if len(to) > 1 {
		from, err = cfg.dialSeveral(to, obf)
	} else {
		wc, err = cfg.dialWire(addr)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if tcp, ok := wc.(interface{ MTU() int }); ok {
		cfg.mtu = tcp.MTU()
	}
	cfg = cfg.within(cfg.mtu).linkConfig()
	var tun wireConn
	var sess *crypto.Session
	var rtt time.Duration
	if from != nil {
		tun = from
		if sess, rtt, err = handshakeOver(from, cfg, handshakeRetry); err == nil {
			asked = from.keep(cfg.paths())
			tun, addr, asked = asked[0].wireConn, asked[0].to, asked[1:]
			if !addr.IP.Equal(to[0].IP) {
				_, cfg.mtu, _ = cfg.wayOut(addr)
				cfg = cfg.within(cfg.mtu)
			}
		}
	} else if cfg.lookSegments() {
		// Under TCP headers the look's handshake is a TLS one, in segments.
		sess, rtt, err = handshakeSegments(wc, cfg, nil, handshakeTimeout)
		tun = wrapWire(wc, cfg, obf, false)
	} else if cfg.lookQUIC() {
		// The handshake is a flight of its own on the bare socket; what wraps the
		// session's packets comes after it.
		sess, rtt, err = handshakeQUIC(wc, cfg)
		tun = wrapWire(wc, cfg, obf, false)
	} else {
		tun = wrapWire(wc, cfg, obf, false) // adds the obfuscation layer when Config.Obfs is set
		sess, rtt, err = handshakeOver(tun, cfg, dueAgain(wc, handshakeRetry))
	}
	if err != nil {
		tun.Close()
		return nil, nil, nil, err
	}
	if cfg.overIPv6(addr) {
		cfg.MaxWire -= ipv6More
	}
	short := sess.Has(crypto.Cap312)
	for _, f := range append(asked[:len(asked):len(asked)], askedFlow{tun, addr}) {
		if w, ok := f.wireConn.(*shapedWire); ok {
			w.s = cfg.shaper(obf, short)
		}
	}
	l, err := link.New(sess, cfg.Win, cfg.MaxWire, cfg.Policy)
	if err != nil {
		tun.Close()
		return nil, nil, nil, err
	}
	if cfg.wayRoom > 0 {
		l.BetweenNodes(cfg.wayRoom)
	}
	_, way := wayOf(addr)
	l.ByWay(0, way)
	if cfg.mtu > 0 {
		l.Fits(cfg.longest(cfg.mtu, cfg.overIPv6(addr)))
	}
	l.JudgeOn(cfg.judgeOn)
	// Before anything else crosses: the keys that do not rest on X25519 alone, if they did
	// not come with the handshake.
	answered, whole := time.Now(), sess.Upgraded()
	err = upgradeLink(pqIO{
		read:     tun.Read,
		write:    func(b []byte) error { _, err := tun.Write(b); return err },
		deadline: tun.SetReadDeadline,
	}, l, rtt)
	if err != nil {
		tun.Close()
		return nil, nil, nil, err
	}
	switch {
	case whole:
		cfg.logf("session %d: handshake %v, post-quantum keys with it", l.ID(), rtt.Round(time.Millisecond))
	case sess.Upgraded():
		took := time.Since(answered)
		cfg.logf("session %d: handshake round trip %v, post-quantum keys %v after it",
			l.ID(), rtt.Round(time.Millisecond), took.Round(time.Millisecond))
		rtt = min(rtt, took) // a second one, that nothing has held
	}
	l.SetHandshakeRTT(rtt) // what the first timers go by
	if cfg.FEC.Enabled {
		l.EnableFEC(cfg.FEC.maxGen(), cfg.FEC.minR())
		l.FlushEvery(cfg.FEC.flushInterval())
		if cfg.FEC.HARQ {
			l.EnableHARQ(link.HARQConfig{})
		}
	}
	ov := cfg.shaper(obf, short).Overhead()
	if cfg.auto { // a further path may be on the other wire, where it may be more
		for _, underTCP := range []bool{false, true} {
			on := cfg
			on.Transport = "auto"
			ov = max(ov, on.on(underTCP).shaper(obf, short).Overhead())
		}
	}
	l.EnableObfs(ov)
	if cfg.lookQUIC() {
		l.PadWords(lookSettings)
	}
	// Reports of what this end sends, whether or not it measures by them:
	// what tells it that the server hears it at all (link.Silent).
	l.WantReports(cfg.ackEvery())
	_ = tun.SetReadDeadline(time.Time{})
	if whole && !cfg.lookQUIC() && !cfg.lookSegments() {
		// By this the server has the round trip, and which of the ports it is; and by the
		// answer this end, for the first of a flow may be held on its way, by a
		// neighbour not yet resolved or a router making the flow's state.
		_, _ = tun.Write(l.Here(true))
	}
	if cfg.carry != nil {
		return tun, l, addr, nil
	}
	if cfg.lookQUIC() && l.PeerAnnounced(crypto.CapBack) {
		if tun, err = cfg.lookFlow(wc, addr, l, 0); err != nil {
			return nil, nil, nil, err
		}
	}
	mw := newMultiWire(tun, nil) // of one wire it is that one, and a place for further flows (openFurther, explore)
	if _, ok := tun.(*lookFlow); ok {
		l.FlowsEnd(mw.over)
	}
	mw.asked, asked = asked, nil
	return mw, l, addr, nil
}

// openFurther gives a session the rest of its paths (Config.Paths), flows of their own to
// the same server, which learns each from the first packet it authenticates on it: those that
// the handshake went out on beside the first, at once, and else new ones. The
// session goes on by its first meanwhile: under a look each begins with a handshake of its
// own. And they do not all begin at one moment, as no other program's do.
func (c *Client) openFurther(l *link.Link, mw *multiWire, addr *net.UDPAddr, underTCP bool) {
	if c.cfg.one(placeAt(addr)) {
		return
	}
	n := c.cfg.paths() - 1
	if c.cfg.Transport == "auto" && underTCP {
		n++ // the first is the one apart (undertcp.go), and the others UDP's
		underTCP = false
	}
	for _, f := range mw.takes() {
		path, ok := l.SparePath()
		if !ok {
			_ = f.Close()
			continue
		}
		if !mw.set(path, f.wireConn, f.to) {
			continue
		}
		l.OpenPath(path)
		_, _ = mw.Write(l.KeepaliveOn(path))
		n--
	}
	for range n {
		time.Sleep(mrand.N(furtherWithin))
		path, ok := l.SparePath()
		if !ok {
			return
		}
		if err := c.drawFlow(l, mw, path, placeAt(addr), underTCP); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			c.cfg.logf("session %d: a further path: %v", l.ID(), err)
		}
	}
}

const furtherWithin = 100 * time.Millisecond

// dialWire opens a flow to addr: a socket's, or one under TCP headers.
func (c Config) dialWire(addr *net.UDPAddr) (wireConn, error) {
	if by, ok := wayOf(addr); ok {
		return c.Mesh.openWay(c.node, by), nil
	}
	if c.meets(flowKey(addr)) {
		return c.Mesh.fromDoor(addr, c.PSK)
	}
	if c.Transport == "faketcp" {
		if _, _, err := c.wayOut(addr); err != nil {
			return nil, err
		}
		return dialFakeTCPWire(addr, 5*time.Second, c.synISN(time.Now()))
	}
	udp, err := c.dialUDP(addr)
	if err != nil {
		return nil, err
	}
	setUDPBuffers(udp) // high-BDP paths need a big socket buffer or bursts drop (inner TCP reads loss)
	readInTime(udp)
	uncut(udp, false) // over IPv6 nothing marks a packet, and a look's hello may be longer than a link there takes: see whole
	return sock{udp}, nil
}

// openFlow opens the flow of a further path of l's session. Under a look it
// opens with a handshake, as the connection it looks like would: a flow that
// began with data would not be one. To a server that knows a flow come back the
// path goes on behind it at once. To another it waits, for no longer than it takes
// to send that twice; a path whose handshake has no answer by then carries the
// session all the same.
func (c Config) openFlow(addr *net.UDPAddr, l *link.Link, path uint8, obf *obfs.Obfuscator) (wireConn, error) {
	if c.lookQUIC() && l.PeerAnnounced(crypto.CapBack) {
		return c.lookFlow(nil, addr, l, path)
	}
	c.oneKey = !l.PeerAnnounced(crypto.CapTwoKeys)
	wc, err := c.dialWire(addr)
	if err != nil {
		return nil, err
	}
	_, way := wayOf(addr)
	l.ByWay(path, way)
	if c.Look != "" {
		open := lookHandshake
		if c.lookSegments() {
			open = handshakeSegments
		}
		within := 2*l.HandshakeRTT() + lookResend
		if _, _, err := open(wc, c, &crypto.PathJoin{SID: l.ID(), Path: path}, within); err != nil {
			c.logf("session %d: path %d begins without its handshake answered: %v", l.ID(), path, err)
		}
		_ = wc.SetReadDeadline(time.Time{})
	}
	return wrapWire(wc, c, obf, l.Has(crypto.Cap312)), nil
}

func (c *Client) handshake() error {
	c.mu.Lock()
	idx := c.serverIdx
	c.mu.Unlock()
	d := c.dialServer(idx, nil)
	if d.err != nil {
		return d.err
	}
	c.install(d)
	return nil
}

// firstSession asks the server the client is set to for a session, and the
// next while none answers. SwitchTo may make it meanwhile, with the server that
// was chosen: nothing is waited for then, and what answers later goes unused.
func (c *Client) firstSession(ctx context.Context) error {
	made := make(chan struct{}) // closed by install
	c.mu.Lock()
	c.made = made
	c.mu.Unlock()
	got := make(chan dialed, 1)
	drop := func() {
		if d := <-got; d.err == nil {
			_ = d.tun.Close()
		}
	}
	take := func(d dialed) error {
		c.hsMu.Lock() // SwitchTo's, while it is at it
		defer c.hsMu.Unlock()
		select {
		case <-made:
			got <- d
			drop()
			return nil
		default:
		}
		if d.err != nil {
			c.cfg.logf("handshake: %v (retrying)", d.err)
			c.rotateServer() // try the next server (no-op with one)
			return d.err
		}
		c.install(d)
		return nil
	}
	for backoff := 200 * time.Millisecond; ; {
		go func(idx int) { got <- c.dialServer(idx, nil) }(c.ActiveServer())
		select {
		case <-ctx.Done():
			go drop()
			return ctx.Err()
		case <-made:
			go drop()
			return nil
		case d := <-got:
			if take(d) == nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-made:
			return nil
		case <-time.After(backoff):
			if backoff < 3*time.Second {
				backoff *= 2
			}
		}
	}
}

// dialed is a handshake made with server idx: a session, not yet the client's.
type dialed struct {
	idx      int
	addr     *net.UDPAddr
	underTCP bool
	door     bool   // its first path is from the door (door.go)
	from     net.IP // where this machine sent to it from as it began (watchWayOut),
	mtu      int    // and how long a packet might be on the way (Config.mtu)
	tun      wireConn
	link     *link.Link
	took     time.Duration // from the first handshake-init to the session's keys
	err      error
}

// dialServer makes a handshake with server idx, on the port and transport it is
// to be reached by. ask, if it is not nil, says how it is asked.
func (c *Client) dialServer(idx int, ask *ask) dialed {
	server := c.servers[idx]
	cfg := c.cfg
	cfg.ask = ask
	d := dialed{idx: idx}
	var under *net.UDPAddr
	if c.overTCP.Load() || cfg.Transport == "faketcp" {
		under = c.tcpAddr(server)
	}
	cfg = cfg.on(under != nil)
	d.underTCP = cfg.Transport == "faketcp"
	if d.addr = c.dialAddr(server); d.underTCP {
		d.addr = under
	}
	_, way := wayOf(d.addr)
	cfg.door = c.door.Load() && !way && !d.underTCP
	d.door = cfg.door
	c.mu.Lock()
	cfg.returns = c.been[server.String()]
	c.mu.Unlock()
	cfg.oneKey = !cfg.Hellos.Take(server.String(), cfg.TwoKeys)
	if !way {
		d.from, cfg.mtu, _ = cfg.wayOut(server)
		d.mtu = cfg.mtu
	}
	to := []*net.UDPAddr{d.addr}
	if cfg.Look == "" && cfg.carry == nil && !d.underTCP && !d.door && !way {
		to = c.asksAt(server, d.addr)
	}
	start := time.Now()
	var at *net.UDPAddr
	d.tun, d.link, at, d.err = dialFirst(to, cfg, c.obf)
	d.took = time.Since(start)
	if cfg.Look != "" && cfg.Hellos != nil {
		if d.err == nil {
			cfg.Hellos.answered(server.String(), d.link.PeerAnnounced(crypto.CapTwoKeys))
		} else if !cfg.oneKey {
			cfg.Hellos.unanswered(server.String())
		}
	}
	if d.err == nil {
		if !at.IP.Equal(d.addr.IP) {
			_, d.mtu, _ = cfg.wayOut(at)
		}
		d.addr = at
		c.dialOn(server, placeAt(at))
	} else {
		c.overTCP.Store(!d.underTCP) // transport=auto: the other wire's turn
		if next := c.dialFailed(server, d.addr); next.IsValid() {
			c.cfg.logf("no answer from %v: the next handshake goes to %v", d.addr, next)
		}
	}
	return d
}

// install makes d the client's session; the one it replaces drains
// (make-before-break).
func (c *Client) install(d dialed) {
	if c.shut {
		_ = d.tun.Close()
		return
	}
	server, addr, tun, l := c.servers[d.idx], d.addr, d.tun, d.link
	now := time.Now()
	c.mu.Lock()
	c.serverIdx = d.idx
	if c.madeIn == nil {
		c.madeIn = make(map[int]time.Duration)
	}
	c.madeIn[d.idx] = d.took
	if c.cfg.lookQUIC() && l.PeerAnnounced(crypto.CapBack) || c.cfg.lookSegments() {
		if c.been == nil {
			c.been = make(map[string]bool)
		}
		c.been[server.String()] = true
	}
	c.began = placeAt(addr)
	c.carryBits.Store(0)
	old, oldLink := c.tun, c.link
	sameServer := c.sessionOf == server.String()
	c.sessionOf = server.String()
	c.tun, c.link, c.lastHS = tun, l, now
	if d.from != nil {
		c.wayOut = d.from // as it was before the handshake: what changed in it is seen to have
	}
	if c.made != nil {
		close(c.made)
		c.made = nil
	}
	haveCalib := c.haveCalib
	c.shorter, c.mtu = c.cfg.overIPv6(addr), d.mtu
	shorter := c.shorter || c.cfg.within(c.mtu).MaxWire < c.cfg.MaxWire
	c.underTCP, c.atDoor = d.underTCP, d.door
	c.mu.Unlock()
	c.changed.Tell()
	c.awake.Tell()
	c.tell()
	if old != nil && oldLink != nil && sameServer {
		l.InheritFEC(oldLink) // what the server asked of the old session holds for this one: see asker
		l.InheritRate(oldLink)
		l.InheritReach(oldLink)
	}
	if f := c.cfg.OnSession; f != nil {
		streams := l.Has(crypto.CapStream)
		if now := fmt.Sprint(server, streams); now != c.told {
			c.told = now
			name := server.String()
			if c.cfg.carry != nil {
				name = "the chain's end"
			}
			f(name, streams)
		}
	}
	// What this session is told of itself goes with the keepalive below, or in one datagram
	// with what is asked of its repairs (tend).
	if len(c.cfg.Inner) > 0 {
		l.SayAddrs(c.cfg.Inner)
	}
	l.SayCarry(c.carryOf(tun))
	if old != nil {
		// A server goes on sending on the old session until it hears this
		// one, and a client with nothing to send says so with a keepalive; to
		// the same server the keepalive says, with proof, which session this
		// one takes the place of (Server.inPlaceOf). drainOld says it again
		// if that was lost.
		_, _ = tun.Write(c.arrival(l, oldLink, sameServer))
		// pumpWire may sit in a read of the old wire for up to its read
		// deadline (a second) while the new wire's datagrams wait unread: end
		// that read now, and let drainOld take the old wire over.
		_ = old.SetReadDeadline(time.Now())
		// Make-before-break: the new session is already serving, so instead of
		// slamming the old wire shut (and losing whatever replies were still in
		// flight on it), keep draining it to the app for a short grace period,
		// then close. For a same-exit re-handshake the egress IP is unchanged, so
		// this makes the switch genuinely lossless.
		go c.drainOld(old, oldLink)
	}
	// A watched UDP path can skip active calibration. Tell the server about
	// a smaller configured payload limit before it sends the first stream.
	smallUDP := !d.underTCP && l.Has(crypto.Cap312) && c.cfg.MaxWire > 0 && c.cfg.MaxWire < 1452
	if haveCalib || shorter || smallUDP {
		c.size(l, tun, d.underTCP)
	}
	if !haveCalib && c.cal != nil && !l.Has(crypto.Cap312) {
		c.cal.Look()
	}
	c.cfg.logf("tunnel up, session %d -> %v", l.ID(), addr)
	c.streamsAfterHandshake()
	if mw, ok := tun.(*multiWire); ok {
		go c.openFurther(l, mw, addr, d.underTCP)
	}
}

// arrival is the keepalive a client sends on l when it has moved there from
// old.
func (c *Client) arrival(l, old *link.Link, sameServer bool) []byte {
	if old == nil || !sameServer {
		return l.Keepalive()
	}
	return l.KeepaliveInPlaceOf(old)
}

// drainOld keeps a just-replaced wire/link alive for a short grace period after a
// (re)handshake, delivering any in-flight replies still arriving on the old
// session (including FEC-reconstructed ones) before closing it. The old link is
// no longer referenced by the client, so only this goroutine touches it.
func (c *Client) drainOld(w wireConn, l *link.Link) {
	const grace = 2 * time.Second
	// pumpWire may be inside a read of this old wire that began before
	// handshake swapped c.tun/c.link: Link.Decode has one receiver, so that
	// read is waited out. It ends at once (handshake moved its deadline to
	// now), and no other begins: pumpWire takes its wire and says what it
	// reads in one step, under c.mu, and the wire it takes from here on is the
	// new one. This waits for that one read and not, as a lock held across
	// pumpWire's reads did, for whatever next arrives on the new wire: what
	// the server still sends on the old one meanwhile would wait unread and
	// then reach the application behind what was sent after it.
	c.mu.Lock()
	for c.reading == l {
		c.readOn.Wait()
	}
	c.mu.Unlock()
	// The last generation sent on the old session is closed here: the flush
	// that would have closed it goes to the current session only. Its repairs
	// go out now, and the peer's requests for more are answered below.
	for _, r := range l.Flush() {
		_, _ = w.Write(r)
	}
	deadline := time.Now().Add(grace)
	buf := make([]byte, maxDatagram)
	var said time.Time
	// The word that the new session took this one's place went out when the
	// session was made. Nothing answers it, and it may be lost: it is said
	// twice more whatever comes, and again below for as long as the server
	// shows, by sending here, that it has not heard.
	again := []time.Time{time.Now().Add(150 * time.Millisecond), time.Now().Add(600 * time.Millisecond)}
	arrived := func() {
		said = time.Now()
		c.mu.Lock()
		tun, cur := c.tun, c.link
		c.mu.Unlock()
		if tun != nil && cur != nil && cur != l {
			_, _ = tun.Write(c.arrival(cur, l, true))
		}
	}
	again = append(again, deadline)
	for {
		if !time.Now().Before(again[0]) {
			if again = again[1:]; len(again) == 0 {
				break
			}
			arrived()
		}
		_ = w.SetReadDeadline(again[0])
		n, err := w.Read(buf)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			break
		}
		var room [1]link.Event
		evs, err := l.DecodeInto(room[:], buf[:n], time.Now())
		if err != nil {
			continue
		}
		for _, ev := range evs {
			switch ev.Type {
			case link.EventData:
				_ = c.handUp(ev.Data)
				// Data on the old session still: the server has not heard the
				// new one. The keepalive that said so was lost, or is on its way.
				if time.Since(said) > 100*time.Millisecond {
					arrived()
				}
			case link.EventNack:
				for _, r := range l.AnswerNack(ev.Nacks) {
					_, _ = w.Write(r)
				}
			case link.EventStream:
				if c.cfg.Mesh != nil {
					c.cfg.Mesh.said(c.cfg.node, ev, nil)
				} else {
					c.onStream(ev)
				}
			case link.EventMap, link.EventHave, link.EventFrom:
				if c.cfg.Mesh != nil {
					c.cfg.Mesh.heard(c.cfg.node, l, ev)
				}
			case link.EventVia:
				if c.cfg.Mesh != nil {
					c.cfg.Mesh.came(c.cfg.node, ev)
				}
			}
		}
	}
	w.Close()
}

// reconnect re-handshakes. It is serialized and skips if a handshake landed
// very recently, so that two that find the wire gone do not both connect.
func (c *Client) reconnect() {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	c.mu.Lock()
	fresh := time.Since(c.lastHS) < 1500*time.Millisecond
	c.mu.Unlock()
	if fresh {
		return
	}
	if err := c.handshake(); err != nil {
		c.cfg.logf("reconnect: %v", err)
	}
}

// failoverLoop answers a session found silent (answerSilence).
func (c *Client) failoverLoop(ctx context.Context) {
	if len(c.servers) == 0 {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case l := <-c.silence:
			// Every way to the server has left what was put to it unanswered
			// more times than chance would, less than once in a million
			// (link.Silent): the server no longer hears this session, or this
			// end no longer hears it -- it was started again, let the session
			// go, or the way is gone. Nothing but a new session brings back
			// what others send this client. With several servers, one that
			// carried traffic goes to the next; an idle client leaves the
			// server it was set to to no other.
			c.mu.Lock()
			cur, idx := c.link, c.serverIdx
			c.mu.Unlock()
			if l != cur || !l.Silent() {
				continue // a session already left, or that answered while the last silence was answered
			}
			asked, active := 0, l.Gone() && c.lastTX.since() < 2*time.Second // all of it may have been answered before
			for _, st := range l.Paths() {
				asked = max(asked, st.Asked)
				active = active || c.lastTX.since() < st.Unanswered // the application sent into the silence
			}
			next := -1
			if len(c.servers) > 1 && active {
				next = (idx + 1) % len(c.servers)
			}
			if l.Gone() {
				c.cfg.logf("%v has ended the session: asking for another", c.servers[idx])
			} else {
				c.cfg.logf("path %v silent: %d questions unanswered on every path, reconnecting", c.servers[idx], asked)
			}
			c.answerSilence(ctx, l, next)
		}
	}
}

// answerSilence asks the server of a session found silent for a new one,
// and server next as well (-1: none). The new session is taken only if the
// silent one has not answered meanwhile, and next's only if the silent
// server has not made one in as long as it took the last time, and an
// answer's time more: a line that carried nothing for a moment answers them
// all when it carries again, and the session that has the path measured,
// and the server whose exit the application's connections go out by, are
// kept.
//
// A server that has said that it ends the session to begin anew (link.Anew) is asked
// as one node asks another (asknode.go), and another server only once this one has had
// the time a handshake may take.
func (c *Client) answerSilence(ctx context.Context, l *link.Link, next int) {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	c.mu.Lock()
	fresh := time.Since(c.lastHS) < 1500*time.Millisecond
	cur, idx, tun := c.link, c.serverIdx, c.tun
	took := c.madeIn[idx]
	c.mu.Unlock()
	if fresh && !l.Gone() || cur != l {
		return
	}
	var again *ask
	alone := time.Duration(0) // for how long it is asked by itself
	if l.Anew() {
		ctx, stop := context.WithTimeout(ctx, 2*handshakeTimeout)
		defer stop()
		again = &ask{ctx: ctx, asks: &asks{least: askSoon(l.HandshakeRTT()), most: askInvited}}
		again.anew()
		alone = handshakeTimeout
	}
	by := time.Now().Add(alone + took + l.AnswerTime()) // when the silent server's answer is no longer waited for
	asked := askAll(l, tun)                             // beside the first handshake, that both have their answer at one time
	got := make(chan dialed, 2)
	pending := 1
	go func() { got <- c.dialServer(idx, again) }()
	var another <-chan time.Time
	if next >= 0 {
		another = time.After(alone)
	}
	var mine, theirs *dialed
	var grace <-chan time.Time
	var take *dialed
	for take == nil && (pending > 0 || another != nil) {
		select {
		case d := <-got:
			pending--
			if d.idx == idx {
				mine = &d
			} else {
				theirs = &d
			}
		case <-another:
			another = nil
			pending++
			go func() { got <- c.dialServer(next, nil) }()
			continue
		case <-grace:
			take = theirs
			continue
		}
		switch {
		case mine != nil && mine.err == nil:
			take = mine
		case theirs != nil && theirs.err == nil && mine != nil:
			take = theirs // this server did not answer at all
		case theirs != nil && theirs.err == nil && grace == nil:
			grace = time.After(time.Until(by))
		}
	}
	if pending > 0 {
		go func(n int) { // what answers later goes unused
			for ; n > 0; n-- {
				if d := <-got; d.err == nil {
					d.tun.Close()
				}
			}
		}(pending)
	}
	for _, d := range []*dialed{mine, theirs} {
		if d != nil && d != take && d.err == nil {
			d.tun.Close()
		}
	}
	if take == nil {
		if l.Gone() && ctx.Err() == nil {
			select {
			case c.silence <- l: // nobody asks on it any more
			default:
			}
		}
		return // nothing answered: the session stays, and is asked again
	}
	if c.answeredAgain(l, tun, asked) {
		take.tun.Close()
		c.cfg.logf("path %v answered again: the session goes on", c.servers[idx])
		return
	}
	if take.idx != idx {
		c.cfg.logf("failing over to %v: it answered and %v did not", c.servers[take.idx], c.servers[idx])
	}
	c.install(*take)
}

// askAll asks on every path of l whether anybody is there, and says when.
func askAll(l *link.Link, tun wireConn) time.Time {
	for _, q := range l.Ask() {
		_, _ = tun.Write(q)
	}
	return time.Now()
}

// answeredAgain reports whether the silent session l answers once a new one
// shows the way carries again: asked on every path, it has an answer's time. It
// was asked, too, when the first handshake went: if that is what was answered,
// the way carried then.
func (c *Client) answeredAgain(l *link.Link, tun wireConn, asked time.Time) bool {
	if l.Gone() {
		return false
	}
	if !l.Silent() {
		return true
	}
	wait := l.AnswerTime()
	if time.Since(asked) > wait {
		asked = askAll(l, tun)
	}
	for end := time.After(time.Until(asked.Add(wait))); ; {
		news := l.PathNews()
		if !l.Silent() {
			return true
		}
		select {
		case <-news:
		case <-end:
			return false
		}
	}
}

// pumpLocal relays application packets (from a local UDP socket or a TUN device)
// out over the tunnel.
func (c *Client) pumpLocal(ctx context.Context) {
	defer WakeAtEnd(ctx, c.app)()
	pacer := cc.NewPacer(0)
	bare, _ := c.app.(barePort) // an application that says what is to go bare (carry.go)
	for {
		if ctx.Err() != nil {
			return
		}
		var cl classed
		var err error
		if bare != nil {
			cl, err = bare.nextOut()
		} else {
			cl.b, err = c.app.ReadPacket()
		}
		if err != nil {
			if err == errUpTimeout {
				continue
			}
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if ctx.Err() != nil {
			return
		}
		c.up.Add(uint64(len(cl.b)))
		c.inPackets.Add(uint64(len(cl.b)))
		now := time.Now()
		c.packets.Store(now.UnixNano())
		c.lastTX.now()
		c.mu.Lock()
		l, tun := c.link, c.tun
		c.mu.Unlock()
		gated := 0
		if c.cfg.CC {
			// Before it is sealed (sendUp).
			l.Offer(time.Now())
			gated = len(cl.b)
			drop := pacer.Pace(l.PacingRate(), gated, maxPaceWait)
			if pacer.Held() {
				l.Held(time.Now())
			}
			if drop {
				continue // shed: over the paced rate
			}
		}
		var wires [][]byte
		if cl.bare {
			if w, ok := encodeBare(l, cl); ok {
				wires = [][]byte{w}
			} else {
				cl.b = cl.datagram() // this hop takes none bare: behind its channel, as a datagram
			}
		}
		if wires == nil {
			if wires, err = l.Encode(cl.b); err != nil {
				c.cfg.logf("encode: %v", err)
				continue
			}
		}
		for _, w := range wires {
			gated -= len(w)
		}
		if c.cfg.CC && gated < 0 {
			pacer.Spend(-gated)
		}
		for _, w := range wires {
			if _, err := tun.Write(w); err != nil {
				c.cfg.logf("tunnel write: %v", err)
				if ctx.Err() != nil {
					return
				}
				c.reconnect()
				break
			}
		}
	}
}

// pumpWire relays tunnel datagrams back to the local application. When Reorder
// is set it resequences the inner DATA stream (by the per-link send order) so
// path reordering doesn't make the inner TCP false-retransmit; in-order arrivals
// pass through immediately, and a real gap is skipped after ReorderHold.
func (c *Client) pumpWire(ctx context.Context) {
	buf := make([]byte, maxDatagram)
	var room [1]link.Event
	var rb *reorder.Buffer
	var rbLink uint32
	if c.cfg.Reorder || c.cfg.paths() > 1 { // packets that took different paths arrive out of order
		rb = reorder.New(0, c.cfg.reorderDepth(), c.cfg.reorderHold()) // tsubasa numbers each link's DATA from 0
		rb.AcceptLate(lateWindow)
	}
	deliver := func(p []byte) {
		if err := c.handUp(p); err != nil {
			c.cfg.logf("app write: %v", err)
		}
	}
	// The read waits for a datagram, or until the reorder buffer gives up the
	// packet it waits for. handshake ends it when another wire takes this
	// one's place, and closeWireOnDone with the client.
	var (
		armedOn wireConn
		armed   time.Time // the buffer's deadline, which the read's was set to; zero: none
	)
	done := func() {
		c.mu.Lock()
		c.reading = nil
		c.readOn.Broadcast()
		c.mu.Unlock()
	}
	defer done()
	for {
		// The wire and link are taken, and said to be read from, in one step,
		// which says that this loop is out of the ones before: drainOld takes
		// a replaced link over only then. Link.Decode deliberately has one
		// receiver.
		c.mu.Lock()
		tun, l := c.tun, c.link
		if c.reading != l {
			c.reading = l
			c.readOn.Broadcast()
		}
		c.mu.Unlock()
		if rb != nil && l != nil && l.ID() != rbLink {
			rb.Reset() // session changed: the peer's sequence space restarts at 0
			rbLink = l.ID()
		}
		var due time.Time
		if rb != nil {
			due = rb.Deadline()
		}
		if tun != armedOn || !due.Equal(armed) {
			_ = tun.SetReadDeadline(due)
			armedOn, armed = tun, due
			c.mu.Lock()
			replaced := c.tun != tun
			c.mu.Unlock()
			if replaced {
				// Between taking the wire and setting its deadline: the deadline
				// handshake set to end this read has just been overwritten.
				done()
				continue
			}
		}
		n, err := tun.Read(buf)
		now := time.Now()
		if err != nil {
			done()
			if isTimeout(err) {
				if rb != nil {
					rb.Release(now, deliver)
				}
				continue
			}
			if ctx.Err() != nil {
				return
			}
			c.cfg.logf("tunnel read: %v", err)
			if c.cfg.further != nil { // another is asked for at once (wants), and this one read on meanwhile
				c.refused.Store(true)
				c.changed.Tell()
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
			if c.cfg.further == nil {
				c.reconnect()
			}
			continue
		}
		evs, err := l.DecodeInto(room[:], buf[:n], now)
		if err != nil {
			if errors.Is(err, crypto.ErrAuth) || errors.Is(err, crypto.ErrWrongSession) {
				c.strays.note(c.cfg, "tunnel", now)
			}
			continue
		}
		c.tell()
		for _, ev := range evs {
			switch ev.Type {
			case link.EventData:
				if rb != nil {
					rb.Push(ev.Seq, ev.Data, now, deliver)
					rb.Release(now, deliver) // a packet given up while others kept arriving
				} else if err := c.handUp(ev.Data); err != nil {
					c.cfg.logf("app write: %v", err)
				}
			case link.EventAnswer:
				tellTo(tun, l.TellOn(ev.Path))
			case link.EventProbe:
				switch {
				case c.cal == nil:
				case ev.Gen == 0: // of no run: the server says that something does not arrive here (Vanished)
					c.cal.Look()
				default:
					c.cal.OnProbe(ev.Gen, ev.ProbeSize)
				}
			case link.EventProbeReq:
				c.respondProbeReq(tun, l, ev.Gen, ev.Specs)
			case link.EventShapeCfg:
				if err := l.SetWindow(ev.Win, ev.MaxWire); err != nil {
					c.cfg.logf("shapecfg rejected: %v", err)
				}
			case link.EventPorts:
				c.exp.heard(l, ev.Ports)
				c.learnPorts(c.currentServer(), ev.Ports)
			case link.EventFecCfg:
				l.SetRedundancy(ev.Redundancy) // server's loss feedback for our egress
				l.SetEgressLoss(ev.LossPPM)
			case link.EventNack:
				for _, w := range l.AnswerNack(ev.Nacks) {
					if _, err := tun.Write(w); err != nil {
						break
					}
				}
			case link.EventHops:
				c.setHops(ev.Hops)
			case link.EventStream:
				if c.cfg.Mesh != nil {
					c.cfg.Mesh.said(c.cfg.node, ev, nil)
				} else {
					c.onStream(ev)
				}
			case link.EventMap, link.EventHave, link.EventFrom:
				if c.cfg.Mesh != nil {
					c.cfg.Mesh.heard(c.cfg.node, l, ev)
				}
			case link.EventVia:
				if c.cfg.Mesh != nil {
					c.cfg.Mesh.came(c.cfg.node, ev)
				}
			}
		}
	}
}

// setHops takes what the relay this client is of said of the hops beyond it.
// Its own hop onward, which it calls hop 0, is one past this client's own.
func (c *Client) setHops(hops []link.HopStatus) {
	tbl := make(map[int]link.HopStatus, len(hops))
	for _, hs := range hops {
		hs.Hop++
		tbl[hs.Hop] = hs
	}
	c.mu.Lock()
	c.hops = tbl
	c.mu.Unlock()
}

// Hops returns the per-hop chain picture, ordered from the client outward. Hop 0
// is the client's own segment (measured directly); hops >= 1 are the segments
// beyond, as the relay this client is of last said them. Each call asks it
// again, so what one call returns is what the call before it asked for: a
// chain is looked at for as long as somebody looks, and no longer.
func (c *Client) Hops() []link.HopStatus {
	if c.chain != nil {
		return c.chain.Hops() // the hops are the chain's: the session inside sees one path, end to end
	}
	c.mu.Lock()
	l := c.link
	tbl := make(map[int]link.HopStatus, len(c.hops))
	maxHop := 0
	for k, v := range c.hops {
		tbl[k] = v
		if k > maxHop {
			maxHop = k
		}
	}
	c.mu.Unlock()
	if l != nil && l.PeerAnnounced(crypto.CapHops) {
		l.AskHops() // goes behind what next goes, or by itself
	}
	var out []link.HopStatus
	if l != nil && l.MinRTT() > 0 {
		own := l.SegmentStatus()
		own.Hop = 0
		out = append(out, own)
	}
	for h := 1; h <= maxHop; h++ {
		if hs, ok := tbl[h]; ok {
			out = append(out, hs)
		}
	}
	return out
}

// respondProbeReq answers a peer's calibration request by emitting sized probes
// back over the tunnel (symmetric: lets the server calibrate client->server too).
func (c *Client) respondProbeReq(tun wireConn, l *link.Link, gen uint32, specs []frame.ProbeSpec) {
	if tun == nil {
		return
	}
	for _, size := range probeSizes(specs) {
		wire, err := l.EncodeProbe(gen, size)
		if err != nil {
			continue
		}
		if _, err := tun.Write(wire); err != nil {
			return
		}
	}
}

func (c *Client) keepaliveLoop(ctx context.Context) {
	every := c.beat()
	t := time.NewTimer(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.mu.Lock()
			tun, l := c.tun, c.link
			c.mu.Unlock()
			awake := c.awake.Next()
			if c.mayRest(l) {
				left := c.restsIn()
				if left <= 0 {
					c.restStreams()
					select {
					case <-ctx.Done():
						return
					case <-awake:
					}
					left = every
				}
				t.Reset(left)
				continue
			}
			again := every
			if tun != nil && l != nil {
				var w []byte
				if w, again = l.KeepOpen(time.Now(), every); w != nil {
					tellTo(tun, w) // a question: unanswered, the link asks again (probes)
					every = c.beat()
				}
			}
			t.Reset(again)
		}
	}
}

// watchWayOut makes a new session as soon as this machine's way to the server
// leaves from another address, which it looks at when news comes of a change
// to the machine's network: the network it was on is gone, or another has
// become the way out. The sockets of the session are bound to the address they
// were made on, and what they send goes nowhere from then; found out only by
// the silence, that was five seconds of nothing and then the handshake. The
// server needs nothing new: it is a reconnection, and streams go on across
// it. (An address that changes on the far side of a translator the server
// follows by itself, packet by packet.)
func (c *Client) watchWayOut(ctx context.Context, news <-chan struct{}) {
	var again <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-news:
		case <-again:
		}
		again = nil
		c.mu.Lock()
		was, first := c.wayOut, c.link == nil
		c.mu.Unlock()
		if first {
			again = time.After(time.Second) // the first session is being made, from the address there was maybe
			continue
		}
		now, mtu, err := c.cfg.wayOut(c.currentServer())
		if err != nil || was == nil || now.Equal(was) {
			continue // no way out at all just now, or the same one
		}
		c.cfg.logf("the way to %v left from %v and leaves from %v now", c.currentServer(), was, now)
		if c.moveFlows() {
			c.mu.Lock()
			c.wayOut, c.mtu = now, mtu
			l, tun, six := c.link, c.tun, c.shorter
			c.mu.Unlock()
			if mtu > 0 {
				l.Fits(c.cfg.on(false).longest(mtu, six))
			}
			c.size(l, tun, false)
			continue
		}
		c.reconnect()
		again = time.After(time.Second) // to see that there is one: none is made right after another
	}
}

const (
	lookHop = 15 * time.Minute // Config.Hop under a look, unless said
	hopRest = 2 * time.Second  // nothing crossing for so long is a rest
)

// hop is how long a session is kept about, 0 for good.
func (c Config) hop() time.Duration {
	if c.Hop == 0 && c.Look != "" {
		return lookHop
	}
	return max(c.Hop, 0)
}

// hopLoop leaves the session for a new one every so often (Config.Hop), at drawn
// intervals, and then at a rest, unless none comes in as long again. A session
// that has carried nothing since it was made stays: a new one would be a
// handshake on the wire for nothing.
func (c *Client) hopLoop(ctx context.Context) {
	wait := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	for wait(jittered(c.cfg.hop())) {
		c.mu.Lock()
		used, made := c.lastTX.when().After(c.lastHS), c.lastHS
		c.mu.Unlock()
		if !used || time.Since(made) < keysFor && c.newFlow(c.cfg.hop()/2) {
			continue
		}
		rested := false
		for by, n := time.Now().Add(c.cfg.hop()), uint64(0); !rested && time.Now().Before(by); {
			was := n
			n = c.up.Load() + c.down.Load()
			if rested = n == was; !rested && !wait(min(hopRest, time.Until(by))) {
				return
			}
		}
		if !rested || !c.endFlows() {
			c.reconnect()
		}
	}
}
