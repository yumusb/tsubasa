// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"encoding/hex"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/things"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/netcfg"
	"github.com/AFK-in-RL/tsubasa/netstack"
	"github.com/AFK-in-RL/tsubasa/news"
)

// Mesh makes a server a node of a network (mesh). It has a session with
// each of the other nodes, made by the one of the two that has a way to the other with
// none between, or if both have by the one with the lower ID; on all of them the map of the network
// is kept the same at both ends; and what one opens to another goes as a stream on
// the session with it (talk.go), straight or by way of a third (via.go).
type Mesh struct {
	// Adapter is where this machine's programs are (adapter.go). Without one they
	// open nothing to the others, nor the others to them.
	Adapter Adapter
	// Keeper, if set, answers what a node that may see to this one's tsubasa asks of it
	// (asked.go).
	Keeper http.Handler
	// Outside, if set, is run on every socket opened for another node (as
	// net.Dialer.Control), for it to go by this machine's own line and by no tunnel.
	Outside func(network, address string, c syscall.RawConn) error
	// Runs is the program this is, and its version, for the others to see.
	Runs string
	// Things finds out what listens on this machine, for those that may open it.
	Things things.Finder
	// Out is where the server's clients go out to begin with (ClientsOut).
	Out string
	// Taken, if set, says whether an address inside is another machine's, by a network that
	// this machine is of as well.
	Taken func(a netip.Addr, by mesh.ID) bool
	// Nets, if set, is told what is to be sent to the adapter, when that is known and
	// when it changes: the others' addresses, and the networks behind them. exit: this
	// node takes the others' traffic out.
	Nets func(others []netip.Prefix, exit bool)
	// Find, if set, has the node look for others that have moved, where nobody is left to say
	// where to (find.go).
	Find *Finder

	cfg   Config // what the sessions it makes are made with
	keep  func(*mesh.Map) error
	news  news.News // something is due, or may be
	flaws eventLog

	// The server that runs it, and until when; both before there is a session.
	server *Server
	ctx    context.Context

	entered atomic.Bool                              // it has come into the network just now
	moves   atomic.Uint32                            // how often this machine's network has changed
	hands   atomic.Bool                              // this node may hand on what is for others,
	guests  atomic.Pointer[map[mesh.ID][]mesh.ID]    // but for a guest to and from these alone, and for one put out nothing
	handed  atomic.Uint64                            // the bytes it has
	direct  atomic.Pointer[map[mesh.ID]*nodeSession] // the nodes this one has a path to with none between
	heardOn atomic.Pointer[map[talkKey]*talk]        // talks and beside, for what arrives
	talking news.News                                // a talk has begun, or goes on again
	inside  atomic.Pointer[insideNets]               // what the adapter's packets may be for
	engine  atomic.Pointer[netstack.Engine]          // where the connections of this machine's programs end (adapter.go)
	clients atomic.Pointer[clientsWay]               // where the server's clients go out; nil: here (clientsout.go)

	table atomic.Pointer[table] // what it is looked in (Find)

	wmu   sync.Mutex
	wires map[wayTo][]*wayConn                           // by way of another: of the sessions this node makes
	doors atomic.Pointer[map[netip.AddrPort][]*doorConn] // and from its door, by where they go

	mu      sync.Mutex
	m       *mesh.Map
	near    map[mesh.ID]*neighbour
	talks   map[mesh.ID]*talk
	halves  map[mesh.ID]uint32
	may     map[mesh.ID]mesh.Cert // what the others may have here, as it last was (lessens)
	over    map[mesh.ID]uint32    // the other's half of a name that it has done with
	leaving bool                  // no talk begins any more
	beside  map[talkKey]*talk
	whole   map[mesh.ID]chan []byte // packets of no connection for a node (adapter.go)
	dials   map[mesh.ID]*dialing
	moved   time.Time                  // when its door was last opened where it goes out from now (places)
	out     bool                       // this node was put out
	keys    []Peer                     // the nodes' keys, as the server last had them
	at      []mesh.Place               // where this machine is reached, beside what its certificate says
	missed  map[mesh.ID]*missed        // those it looks for (find.go)
	good    int                        // the invitations that were good at the last plan
	seen    map[mesh.ID]netip.AddrPort // where the others see its door, at IPv4
	seenAt  netip.AddrPort             // and where the table does
	from    map[mesh.ID]netip.Addr     // and from which address there all else of it comes
	place   []mesh.Place               // what it says of all that
	sent    uint64                     // datagrams of the map
}

const (
	// A node's session that carries nothing is asked after this often by the
	// one that made it, and by the other when it has heard nothing for longer.
	nodeKeepalive = 10 * time.Second
	nodeQuiet     = 25 * time.Second
	// How the way to a node is, is looked at no more often than this.
	lookEvery = time.Second
	// The map is written down so long after it has changed.
	keepAfter = time.Minute
	// No datagram of the map holds more, which goes on any path: one too large
	// for it would be sent for ever.
	mapRoom = 1100
	// A node is waited for so long, if it is the one to make the session.
	waitForNode = 2 * time.Second
	// One that was put out looks so often whether it is in again.
	outAgain = 10 * time.Minute
)

// NewMesh is the node of m, whose map keep writes down. cfg is the server's own;
// its Users take the nodes' keys, and its Mesh is to be this one.
func NewMesh(m *mesh.Map, keep func(*mesh.Map) error, cfg Config) *Mesh {
	x := &Mesh{m: m, keep: keep, cfg: cfg, near: map[mesh.ID]*neighbour{}, dials: map[mesh.ID]*dialing{}, wires: map[wayTo][]*wayConn{},
		talks: map[mesh.ID]*talk{}, halves: map[mesh.ID]uint32{}, may: map[mesh.ID]mesh.Cert{}, missed: map[mesh.ID]*missed{}, over: map[mesh.ID]uint32{}, beside: map[talkKey]*talk{}, whole: map[mesh.ID]chan []byte{}}
	x.direct.Store(&map[mesh.ID]*nodeSession{})
	x.heardOn.Store(&map[talkKey]*talk{})
	x.inside.Store(&insideNets{})
	x.doors.Store(&map[netip.AddrPort][]*doorConn{})
	x.guests.Store(&map[mesh.ID][]mesh.ID{})
	x.seen, x.from = map[mesh.ID]netip.AddrPort{}, map[mesh.ID]netip.Addr{}
	return x
}

// neighbour is a node there is a session with.
type neighbour struct {
	on     []*nodeSession // those that answer, the one that last began to at the end
	at     *nodeSession   // the one of them that is spoken on (best)
	first  bool           // the sessions are this node's to make (makes)
	said   mesh.Digest    // on the one spoken on, if told
	told   bool
	since  time.Time
	asked  uint32    // the word of the node's after which it was asked whether the session is there
	opened time.Time // when this node's router was last had let it in (opens)

	rtts  [8]time.Duration // the last looks: a path that carries a packet in ten seconds trembles
	looks int
}

// spoken is the session the two ends speak on, both the same.
func (n *neighbour) spoken() *nodeSession { return n.at }

// best is the one that is to be: one that has a path with none between before any that has not,
// and of like ones the last made by the one of the two whose it is to make, or if there is none
// by the other.
func (n *neighbour) best() (best *nodeSession) {
	most := -1
	for _, s := range slices.Backward(n.on) {
		is := 0
		if _, straight := s.link.Direct(); straight {
			is = 2
		}
		if s.mine == n.first {
			is++
		}
		if is > most {
			best, most = s, is
		}
	}
	return best
}

// makes says whether one of the sessions is this node's.
func (n *neighbour) makes() bool {
	return slices.ContainsFunc(n.on, func(s *nodeSession) bool { return s.mine })
}

type nodeSession struct {
	mine   bool // made by this node
	door   bool // from its door
	link   *link.Link
	client *Client                                // whose it is, if it is this node's
	by     func(path uint8) (by mesh.ID, ok bool) // the node a path of it goes by way of
	send   func([]byte)                           // a sealed datagram
	// Stream packets, sealed and sent in one call; nil: one after another.
	batch func(path uint8, token uint32, pkts [][]byte, filler []bool) error
	// And a stream's datagrams.
	datagrams func(token uint32, stream uint64, ps [][]byte) bool
	looked    atomic.Int64 // when a report last had the way looked at
	look      atomic.Bool
}

func (s *nodeSession) ask() {
	for _, w := range s.link.Ask() {
		s.send(w)
	}
}

// begin has the node run until ctx ends. The others are told then that what they have
// open here is over, by the sessions, and those end after that: over waits for it.
func (x *Mesh) begin(ctx context.Context, s *Server) (over func(), err error) {
	own, stop := context.WithCancel(context.WithoutCancel(ctx))
	x.mu.Lock()
	x.server, x.ctx = s, own // the map may be changed already (plan)
	x.m.Runs(x.Runs, time.Now())
	x.m.Taken(x.Taken)
	x.inside.Store(x.netsInside(x.m.Nodes(), x.m.Node(x.m.Self()))) // plan comes later than the packets that wait in the adapter
	x.mu.Unlock()
	shut, err := x.opensAdapter()
	if err != nil {
		stop()
		return nil, err
	}
	if x.Out != "" {
		if err := x.ClientsOut(x.Out); err != nil {
			x.cfg.notef("nothing of the clients' goes out until there is a way by %s: %v", x.Out, err)
		}
	}
	s.takeUp(ctx) // before anything is said of what there is
	var finds sync.WaitGroup
	if x.Find != nil {
		finds.Go(func() { x.finds(own) })
	}
	ran := make(chan struct{})
	go func() {
		defer close(ran)
		x.run(ctx)
		x.closeTalks()
		shut()
		stop()
		finds.Wait() // it writes in the node's directory, and whoever ends this may put that aside
	}()
	return func() { <-ran }, nil
}

// run keeps the sessions and the map until ctx ends.
func (x *Mesh) run(ctx context.Context) {
	changes := netcfg.Changes(ctx)
	x.mu.Lock()
	x.places()
	x.mu.Unlock()
	kept, signed, keepAt := mesh.Digest{}, 0, time.Time{}
	write := func() {
		x.mu.Lock()
		defer x.mu.Unlock()
		kept, signed, keepAt = x.m.Digest(), x.m.Signed(), time.Time{}
		if err := x.keep(x.m); err != nil {
			x.cfg.notef("the map of the network was not written down: %v", err)
		}
	}
	defer write()
	var others []netip.Prefix
	var exit bool
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		told := x.news.Next()
		now := time.Now()
		next, digest, certs := x.round(now)
		if digest != kept && keepAt.IsZero() {
			keepAt = now.Add(keepAfter)
		}
		if x.entered.Swap(false) || certs != signed {
			keepAt = now // its invitation is good no longer; and who came in by this one alone is known nowhere else
		}
		if !keepAt.IsZero() && !now.Before(keepAt) {
			write()
		}
		if next.IsZero() || !keepAt.IsZero() && keepAt.Before(next) {
			next = keepAt
		}
		if in := x.inside.Load(); x.Nets != nil && !(slices.Equal(in.all, others) && in.exit == exit) {
			others, exit = in.all, in.exit
			x.Nets(others, exit)
		}
		timer.Stop()
		if !next.IsZero() {
			timer.Reset(time.Until(next))
		}
		select {
		case <-ctx.Done():
			return
		case <-told:
		case <-timer.C:
		case <-changes:
			x.mu.Lock()
			x.places()
			x.mu.Unlock()
		}
	}
}

// round sends what is due, and says when more is.
func (x *Mesh) round(now time.Time) (next time.Time, digest mesh.Digest, signed int) {
	x.mu.Lock()
	for id, n := range x.near {
		if s := n.best(); s != n.at { // a way with none between was found, or is gone
			n.at = s
			x.speakOn(id, n, now)
		}
	}
	if next = x.send(now); x.m.Good(now) != x.good { // one has ended, or was used
		x.plan()
	}
	redial := x.redial(now)
	knock, again := x.opens(now)
	digest, signed = x.m.Digest(), x.m.Signed()
	x.mu.Unlock()
	for _, a := range knock {
		x.knock(a)
	}
	for _, at := range []time.Time{redial, again} {
		if next.IsZero() || !at.IsZero() && at.Before(next) {
			next = at
		}
	}
	return next, digest, signed
}

// send sends what is due of the map, and says when more is.
func (x *Mesh) send(now time.Time) time.Time {
	for id, n := range x.near {
		if n.spoken().look.Swap(false) {
			x.m.Measured(n.way(id), now)
		}
	}
	out := x.m.Due(now, func(id mesh.ID) int { return min(x.near[id].spoken().link.MaxMap(), mapRoom) })
	for id, n := range x.near {
		if digest := x.m.DigestFor(id); !n.told || n.said != digest {
			n.spoken().link.SayHave(digest, x.half(id))
			n.said, n.told = digest, true
		}
	}
	for _, o := range out {
		s := x.near[o.To].spoken()
		if w, err := s.link.EncodeMap(o.Msgs); err != nil {
			x.flaw(o.To, err)
		} else {
			s.send(w)
			x.sent++
		}
	}
	return x.m.Next(now)
}

// way is how the way to a node is, straight if there is one. The rate is said once
// the path has been filled; the loss, once it rests on enough.
func (n *neighbour) way(id mesh.ID) mesh.Link {
	l := n.spoken().link
	e, straight := l.Direct() // others are to know what a datagram handed on takes
	if !straight {
		e = l.Steady()
	}
	w := mesh.Link{To: id, Via: !straight}
	rtt := e.MinRTT()
	if rtt == 0 {
		rtt = l.HandshakeRTT()
	}
	n.rtts[n.looks%len(n.rtts)] = rtt
	n.looks++
	for _, r := range n.rtts {
		if r > 0 && (w.RTT == 0 || r < w.RTT) {
			w.RTT = r
		}
	}
	if loss, of := e.OwnLoss(); of >= 200 {
		w.Loss = loss
	}
	if v := e.View(); v.Filled {
		w.Rate = v.Bandwidth
	}
	return w
}

// heard takes what came of the map on a session with a node.
func (x *Mesh) heard(id mesh.ID, l *link.Link, ev link.Event) {
	x.mu.Lock()
	defer x.mu.Unlock()
	defer x.news.Tell()
	now := time.Now()
	if ev.Type != link.EventMap {
		n := x.near[id]
		if n == nil {
			return // stands takes it
		}
		if i := slices.IndexFunc(n.on, func(s *nodeSession) bool { return s.link == l }); n.spoken().link == l {
			x.have(id, n.spoken(), now)
		} else if i >= 0 {
			n.other(n.on[i], now)
		}
		return
	}
	was := x.m.In()
	changed, err := x.m.Hear(id, ev.Data, now)
	if err != nil {
		x.flaw(id, err)
	}
	if changed {
		x.enters(was)
		x.send(now) // before a session it ends with
		x.plan()
		x.doubt(now)
	}
}

// have takes what a node last said it holds, and where it sees this one come from,
// on the session it is spoken to on.
func (x *Mesh) have(id mesh.ID, s *nodeSession, now time.Time) {
	if d, half, said := s.link.Had(); said {
		was := x.m.In()
		if x.m.Have(id, d, now); x.enters(was) {
			x.plan()
			return
		}
		if x.m.In() { // what is opened before waits: nothing is given to an invitation
			x.talksOn(id, half, s)
		}
	}
	if from := s.link.SeenFrom(); from.Addr().Is4() {
		if x.from[id] = from.Addr(); s.door && x.seen[id] != from {
			x.seen[id] = from
			x.reach(now)
		}
	}
}

// enters says whether this machine has come into the network just now, where it was not in: it is
// itself on the sessions it makes from here on.
func (x *Mesh) enters(was bool) bool {
	is := !was && x.m.In()
	if is {
		x.entered.Store(true)
	}
	return is
}

// Do has the network changed from here, as a person asks (mesh.Map.Do).
func (x *Mesh) Do(a mesh.Ask) (out mesh.Answer, err error) {
	err = x.change(func(now time.Time) (err error) {
		x.m.Finds(x.Find != nil)
		out, err = x.m.Do(a, now)
		return err
	})
	return out, err
}

func (x *Mesh) change(do func(now time.Time) error) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	now := time.Now()
	err := do(now)
	x.send(now) // before a session it ends with
	x.plan()
	x.news.Tell()
	return err
}

// MeshState is the map of the network as a node has it.
type MeshState struct {
	Self   mesh.ID
	Digest mesh.Digest
	Nodes  []mesh.Node         // by name
	Asked  []mesh.Node         // the invitations nobody has come by yet
	By     map[mesh.ID]mesh.ID // the nodes that this one goes to by way of another now, and which that is
	Sent   uint64              // datagrams of the map this node has sent
	Handed uint64              // bytes it has handed on for others
	In     bool                // it is known by its own key, and not on its way in by a line
	Inside []netip.Prefix      // what its system is to send to the adapter (Mesh.Nets)
	Late   bool                // it came by a line that is good no longer
}

func (x *Mesh) State() MeshState {
	x.mu.Lock()
	defer x.mu.Unlock()
	by := map[mesh.ID]mesh.ID{}
	for id, n := range x.near {
		s := n.spoken()
		if way, ok := s.by(s.link.SteadyPath()); ok {
			by[id] = way
		}
	}
	nodes := x.m.Nodes()
	for i := range nodes {
		if nodes[i].ID == x.m.Self() {
			nodes[i].Said.Links = x.m.Links()
		}
	}
	now := time.Now()
	return MeshState{x.m.Self(), x.m.Digest(), nodes, x.m.Invitations(now), by, x.sent, x.handed.Load(), x.m.In(), x.inside.Load().all, x.m.Late(now)}
}

// News is told whenever State may be another.
func (x *Mesh) News() *news.News { return &x.news }

// View is the state as the control interfaces give it.
func (st MeshState) View() map[string]any {
	names := map[mesh.ID]string{}
	for _, n := range st.Nodes {
		names[n.ID] = n.Cert.Name
	}
	nodes := []map[string]any{}
	only := func(c mesh.Cert) (all []map[string]string) {
		for _, g := range c.Only {
			all = append(all, map[string]string{"of": names[g.Of], "what": g.What})
		}
		return all
	}
	for _, n := range st.Nodes {
		inside, behind, signed, at, links := "", []string{}, []string{}, []string{}, []map[string]any{}
		if n.In.IsValid() {
			inside = n.In.String()
		}
		for _, p := range n.Cert.Behind {
			behind = append(behind, p.String())
		}
		for _, a := range n.Cert.At {
			signed, at = append(signed, a.String()), append(at, a.String())
		}
		for _, p := range n.Said.At {
			at = append(at, p.Addr.String())
		}
		for _, l := range n.Said.Links {
			link := map[string]any{"to": l.To.String(), "name": names[l.To],
				"rtt_ms": float64(l.RTT.Microseconds()) / 1000, "loss": l.Loss, "rate_mbps": l.Rate * 8 / 1e6, "via": l.Via}
			if by, ok := st.By[l.To]; ok && n.ID == st.Self {
				link["by"] = names[by]
			}
			links = append(links, link)
		}
		nodes = append(nodes, map[string]any{"id": n.ID.String(), "name": n.Cert.Name, "can": n.Cert.Can.String(), "rank": n.Cert.Rank, "by": names[n.Cert.By],
			"inside": inside, "behind": behind, "signed_at": signed, "at": at, "runs": n.Said.Runs, "said": n.Said.Version, "links": links, "guest": n.Cert.Guest(), "only": only(n.Cert)})
	}
	asked := []map[string]any{}
	for _, n := range st.Asked {
		asked = append(asked, map[string]any{"id": n.ID.String(), "can": n.Cert.Can.String(), "until": n.Cert.Until().UTC().Format(time.RFC3339), "guest": n.Cert.Guest(), "only": only(n.Cert)})
	}
	return map[string]any{"self": st.Self.String(), "digest": hex.EncodeToString(st.Digest[:]), "sent": st.Sent, "handed_on_bytes": st.Handed, "nodes": nodes, "invitations": asked}
}

// flaw says now and then what was wrong with something for a node.
func (x *Mesh) flaw(id mesh.ID, err error) {
	if n, due := x.flaws.count(time.Now()); due {
		x.cfg.logf("%d datagrams between nodes were not taken or not sent, the last with %v: %v", n, id, err)
	}
}

// doubt asks after the session with a node that has none with this one, by its
// own word: it has started anew, and would be missed at the next keepalive only.
func (x *Mesh) doubt(now time.Time) {
	for _, node := range x.m.Nodes() {
		n := x.near[node.ID]
		if n == nil || n.asked == node.Said.Version || now.Sub(n.since) < 3*time.Second ||
			slices.ContainsFunc(node.Said.Links, func(l mesh.Link) bool { return l.To == x.m.Self() }) {
			continue
		}
		n.asked = node.Said.Version
		n.spoken().ask()
	}
}

// stands says whether a session with a node answers.
func (x *Mesh) stands(id mesh.ID, s *nodeSession, answers bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	defer x.straight()
	n := x.near[id]
	if n == nil {
		n = &neighbour{first: x.makes(x.m.Node(id))}
	}
	i := slices.Index(n.on, s)
	if answers == (i >= 0) {
		return
	}
	was := n.spoken()
	if answers {
		n.on = append(n.on, s)
	} else {
		n.on = slices.Delete(n.on, i, i+1)
	}
	n.at = n.best()
	now := time.Now()
	defer x.news.Tell()
	switch {
	case len(n.on) == 0:
		delete(x.near, id)
		delete(x.seen, id)
		delete(x.from, id)
		if t := x.talks[id]; t != nil {
			t.goOn(nil)
		}
		x.m.Down(id, now)
		if d := x.dials[id]; d != nil && !x.out {
			if d.until = now; !d.first && now.Sub(x.moved) >= waitForNode { // else the other does not know where this machine is
				d.until = now.Add(waitForNode)
			}
		}
		x.cfg.logf("node %s: no session", x.m.Name(id))
		return
	case was == nil:
		x.near[id] = n
		x.cfg.logf("node %s: session %d", x.m.Name(id), s.link.ID())
	case n.spoken() == was:
		if answers && !n.other(s, now) {
			was.ask() // the node made one because it had none: is this one there?
		}
		return
	}
	x.speakOn(id, n, now)
}

// other has the session this end speaks on be over if the node speaks on s: of the same
// sessions both would take the same one (spoken), so it has none of that. It has begun anew,
// and did not get to say that it would. (Asked whether it was there it is not heard of until
// chance does not explain that, which of a session that had carried nothing took 16 s.) One made
// a moment ago it may have by now.
func (n *neighbour) other(s *nodeSession, now time.Time) bool {
	was := n.spoken()
	if _, _, said := s.link.Had(); !said || now.Sub(n.since) < max(was.link.AnswerTime(), s.link.AnswerTime()) {
		return false
	}
	was.link.Over()
	return true
}

// speakOn is called when the session spoken on with a node is another.
func (x *Mesh) speakOn(id mesh.ID, n *neighbour, now time.Time) {
	n.told, n.since = false, now
	if t := x.talks[id]; t != nil {
		t.goOn(n.spoken())
	}
	x.m.Up(id, now)
	x.m.Measured(n.way(id), now)
	x.have(id, n.spoken(), now)
}

// makes says whether the sessions with a node are this one's to make: of two the one
// that cannot be sent to, or else the one with the lower ID. Both ends have it so by
// the map, and speak on the same session of two: one on its way in goes by what is known
// of its invitation.
func (x *Mesh) makes(n mesh.Node) bool {
	me := x.m.Node(x.m.As())
	if mine := len(me.Cert.At) > 0 || x.m.In() && len(x.at) > 0; mine != (len(reachedAt(n)) > 0) {
		return !mine
	}
	return bytes.Compare(me.ID[:], n.ID[:]) < 0
}

// straight notes which nodes there is a path to with none between.
func (x *Mesh) straight() {
	to := map[mesh.ID]*nodeSession{}
	for id, n := range x.near {
		for _, s := range append([]*nodeSession{n.spoken()}, n.on...) {
			if _, ok := s.link.Direct(); ok {
				to[id] = s
				break
			}
		}
	}
	if !maps.Equal(to, *x.direct.Load()) {
		x.direct.Store(&to)
		x.news.Tell()
	}
}

// Straight says whether there is a path to a node with none between.
func (x *Mesh) Straight(id mesh.ID) bool { return (*x.direct.Load())[id] != nil }

// newNodeSession is a session as the map has it: looked at when its reports come.
func (x *Mesh) newNodeSession(l *link.Link, send func([]byte)) *nodeSession {
	s := &nodeSession{link: l, send: send}
	l.OnReport(func() {
		if now := time.Now().UnixNano(); now-s.looked.Load() >= int64(lookEvery) {
			s.looked.Store(now)
			x.lookAt(s)
		}
	})
	return s
}

func (x *Mesh) lookAt(s *nodeSession) {
	s.look.Store(true)
	x.news.Tell()
}

// attend has a session a node made with this server in the map for as long as it
// answers. The node's keepalives are to come: when they do not, it is asked.
func (x *Mesh) attend(s *Server, ss *serverSession) {
	ns := s.asNode(ss)
	x.stands(ss.key.node, ns, true)
	go x.watch(ss, ns)
}

// asNode is a session a node made with this server, for the node here.
func (s *Server) asNode(ss *serverSession) *nodeSession {
	if ns := ss.ofNode.Load(); ns != nil {
		return ns
	}
	ns := s.cfg.Mesh.newNodeSession(ss.link, func(w []byte) {
		peer, _ := ss.snapshot()
		_, _ = s.writeTo(ss, w, peer)
	})
	ns.by = func(path uint8) (mesh.ID, bool) {
		at, _ := ss.snapshot()
		if path != 0 {
			at = ss.pathAddr(path)
		}
		return wayOf(at)
	}
	ns.datagrams = func(token uint32, stream uint64, ps [][]byte) bool { return s.sendDatagrams(ss, token, stream, ps) }
	if st := (&serverStreams{batch: newBatchWriter(s.conn)}); st.batch != nil {
		st.cur.Store(ss)
		ns.batch = func(path uint8, token uint32, pkts [][]byte, filler []bool) error {
			return s.sendStreamBatch(st, path, token, pkts, filler)
		}
	}
	if !ss.ofNode.CompareAndSwap(nil, ns) {
		return ss.ofNode.Load()
	}
	return ns
}

func (x *Mesh) watch(ss *serverSession, ns *nodeSession) {
	id := ss.key.node
	quiet := time.NewTimer(nodeQuiet)
	defer quiet.Stop()
	defer x.stands(id, ns, false)
	for {
		told := ss.link.PathNews()
		x.stands(id, ns, !ss.link.Silent())
		select {
		case <-x.ctx.Done(): // and not when the server is to stop: the node is told so on this
			return
		case <-ss.done:
			return
		case <-told:
			x.lookAt(ns)
		case <-quiet.C:
			left := nodeQuiet - time.Since(ss.heardAt())
			if left <= 0 {
				ss.ask()
				left = nodeQuiet
			}
			quiet.Reset(left)
		}
	}
}

// follow is attend for a session this node makes, and for each that takes its
// place: stands is told when one answers, and when it does no longer.
func (x *Mesh) follow(ctx context.Context, c *Client, stands func(s *nodeSession, answers bool)) {
	var ns *nodeSession
	defer func() {
		if ns != nil {
			stands(ns, false)
		}
	}()
	for {
		changed := c.changed.Next()
		c.mu.Lock()
		l, tun, door := c.link, c.tun, c.atDoor
		c.mu.Unlock()
		var told <-chan struct{}
		if l != nil {
			told = l.PathNews()
			if was := ns; was == nil || was.link != l {
				ns = x.newNodeSession(l, func(w []byte) {
					c.lastTX.now()
					_, _ = tun.Write(w)
				})
				ns.mine, ns.door, ns.client = true, door, c
				ns.by = func(path uint8) (by mesh.ID, ok bool) {
					w := wireConn(tun)
					if m, many := tun.(*multiWire); many {
						if pw := m.paths[path].Load(); pw != nil {
							w = pw.w
						}
					}
					if way, is := w.(*wayConn); is {
						return way.by, true
					}
					return by, false
				}
				stands(ns, true)
				if was != nil {
					stands(was, false)
				}
			}
			stands(ns, !l.Silent())
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-told:
			x.lookAt(ns)
		}
	}
}

// dialing is another node, and how far making a session with it is. The one with
// the lower ID makes it, and the other waits for that: but not long, for it may be
// the only one of the two that knows there is none, or that can reach the other; and not
// at all if the one there is goes by way of others alone (redial).
type dialing struct {
	node  mesh.Node
	psk   []byte
	first bool // this node is to make the session

	stop  context.CancelFunc // of the client that asks for it (asknode.go), or has it; nil: this node waits
	c     *Client
	door  bool      // it goes from the door
	until time.Time // how long this node waits, while there is no session
}

// plan has the sessions made that are this node's to make, and the server take
// the nodes' keys.
func (x *Mesh) plan() {
	if x.ctx == nil || x.ctx.Err() != nil {
		return
	}
	nodes := x.m.Nodes()
	slices.SortFunc(nodes, func(a, b mesh.Node) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	me := nodes[slices.IndexFunc(nodes, func(n mesh.Node) bool { return n.ID == x.m.Self() })]
	reached := len(me.Cert.At)+len(x.at) > 0
	door := !reached && (!x.m.In() || slices.ContainsFunc(nodes, func(n mesh.Node) bool { // there is one to meet, or it cannot know yet
		return n.ID != me.ID && n.Cert.Can&mesh.Revoked == 0 && len(reachedAt(n)) == 0
	}))
	if d, ok := x.server.conn.(*lateDoor); ok && len(me.Cert.At) > 0 { // its router forwards that port to it
		if err := d.open(x.cfg, me.Cert.At[0], int(me.Cert.At[0].Port())); err != nil {
			if _, due := x.flaws.count(time.Now()); due {
				x.cfg.notef("this node is not reached where its owner says: %v", err)
			}
		}
	}
	out := me.Cert.Can&mesh.Revoked != 0
	x.hands.Store(me.Cert.Can&mesh.Relay != 0 && !out)
	now := time.Now()
	guests := map[mesh.ID][]mesh.ID{}
	for _, g := range append(slices.Clone(nodes), x.m.Invitations(now)...) {
		if g.Cert.Guest() {
			for _, n := range nodes {
				if x.m.Deal(g.ID, n.ID) {
					guests[g.ID] = append(guests[g.ID], n.ID)
				}
			}
		}
	}
	x.good = x.m.Good(now)
	var keys []Peer
	there := map[mesh.ID]bool{}
	for _, n := range append(slices.Clone(nodes), x.m.Invitations(now)...) {
		psk := x.m.Shared(n.ID)
		if n.ID == me.ID || psk == nil {
			x.forget(n.ID, all, true)
			delete(x.may, n.ID)
			continue
		}
		x.lessens(n.Cert, now)
		there[n.ID] = true
		keys = append(keys, Peer{Name: "node " + n.ID.String(), PSK: psk, StreamsOnly: true, node: n.ID})
		if n.Cert.Can&mesh.Invited != 0 && (n.Cert.By != me.ID || len(n.Cert.At) == 0) && len(x.foundAt(n.ID)) == 0 {
			continue // who comes by it calls; or another calls it
		}
		first := x.makes(n)
		if at := x.near[n.ID]; at != nil {
			at.first = first
		}
		d := x.dials[n.ID]
		if d != nil && bytes.Equal(d.psk, psk) {
			if first && !d.first {
				d.until = now // it was the other's before that had said where it is reached
			}
			elsewhere := !slices.Equal(d.node.Said.At, n.Said.At)
			if d.node, d.first = n, first; elsewhere || door && !d.door {
				if d.door = door || d.door; d.stop != nil {
					d.c.door.Store(d.door)
					d.c.changed.Tell()
				}
			}
			continue
		}
		if d != nil {
			d.end()
		}
		d = &dialing{node: n, psk: psk, first: first, door: door, until: now}
		if !first && !x.entered.Load() { // else nobody knows this machine yet
			d.until = now.Add(waitForNode)
		}
		x.dials[n.ID] = d
	}
	for id, d := range x.dials {
		if !there[id] {
			d.end()
			delete(x.dials, id)
		}
	}
	if !out {
		for id, psk := range x.m.Outs(now) {
			keys = append(keys, Peer{Name: "node " + id.String(), PSK: psk, StreamsOnly: true, node: id})
			if x.m.Node(id).Cert.Can&(mesh.Revoked|mesh.Invited) != 0 { // else others may have to do with it
				guests[id] = nil
			}
		}
		slices.SortFunc(keys, func(a, b Peer) int { return bytes.Compare(a.node[:], b.node[:]) })
	}
	x.guests.Store(&guests)
	x.inside.Store(x.netsInside(nodes, me))
	if out && !x.out { // it has no more to do with the others; but they are tried now and then: they may have it in again
		for id, d := range x.dials {
			d.end()
			d.until = now.Add(waitForNode)
			x.forget(id, all, false)
		}
		_, x.keys = x.cfg.Users.setNodes(nil), nil
	}
	if !slices.EqualFunc(keys, x.keys, func(a, b Peer) bool {
		return a.Name == b.Name && a.node == b.node && bytes.Equal(a.PSK, b.PSK)
	}) {
		x.keys = keys
		if err := x.cfg.Users.setNodes(keys); err != nil {
			x.cfg.notef("the nodes' keys were not taken: %v", err)
		}
	}
	if x.out = out; out {
		x.cfg.notef("this node is one of the network no longer, by the word of one that came before it")
	}
}

// reachedAt is where a node is reached from outside, as the owner says and as it
// does itself.
func reachedAt(n mesh.Node) []netip.AddrPort {
	to := slices.Clone(n.Cert.At)
	for _, p := range n.Said.At {
		if !p.Seen && !p.Near && !slices.Contains(to, p.Addr) {
			to = append(to, p.Addr)
		}
	}
	return to
}

// redial has this node make the sessions it waited for in vain, and look for a way with none
// between where the other's session has none: a firewall may let in nothing at the one end and
// everything out at the other. It ends the one of two with one node that is not spoken on, when
// that is this node's. It says when it has more to do.
func (x *Mesh) redial(now time.Time) (next time.Time) {
	for id, d := range x.dials {
		n := x.near[id]
		if x.out && n != nil && d.stop != nil {
			if has, _, said := n.spoken().link.Had(); said && has == x.m.DigestFor(id) { // the other has it out still
				d.end()
				d.until = now.Add(outAgain)
			}
		}
		switch {
		case n != nil && n.at.mine:
		case n != nil:
			if _, straight := n.at.link.Direct(); d.stop != nil {
				if straight || n.makes() {
					d.end()
				}
			} else if !straight && !n.makes() && len(reachedAt(d.node)) > 0 {
				x.dial(d)
			}
		case d.stop != nil:
		case !now.Before(d.until):
			x.dial(d)
		case next.IsZero() || d.until.Before(next):
			next = d.until
		}
	}
	return next
}

func (d *dialing) end() {
	if d.stop != nil {
		d.stop()
		d.stop = nil
	}
}

// dial has a client make the session with a node, and make it again when it is over.
func (x *Mesh) dial(d *dialing) {
	id := d.node.ID
	ctx, stop := context.WithCancel(x.ctx)
	cfg := x.with(id, d.psk, x.sessionConfig())
	if l := x.cfg.Logger; l != nil {
		cfg.Logger = log.New(l.Writer(), l.Prefix()+"to node "+d.node.Cert.Name+": ", l.Flags())
	}
	c := NewPacketClient(noPackets{ctx}, []*net.UDPAddr{net.UDPAddrFromAddrPort(byWay(id))}, cfg, nodeKeepalive) // the address stands for the node
	c.door.Store(d.door)
	d.stop, d.c = stop, c
	go x.follow(ctx, c, func(s *nodeSession, answers bool) { x.stands(id, s, answers) })
	go func() {
		if err := c.Start(ctx); err != nil && ctx.Err() == nil {
			x.cfg.notef("node %v: %v", id, err)
		}
	}()
}

// noPackets is the application of a session with another node: there are none.
type noPackets struct{ context.Context }

func (a noPackets) ReadPacket() ([]byte, error) { <-a.Done(); return nil, ErrNoPacket }
func (noPackets) WritePacket([]byte) error      { return nil }
func (noPackets) Close() error                  { return nil }

// places finds where this node is reached from outside, beside what its certificate
// says: at the addresses it goes out from, if the whole of the internet can send to
// them. It is called when the machine's network has changed, and the nodes that
// rested are tried at once.
func (x *Mesh) places() {
	x.at = nil
	if _, alone := x.server.conn.(*lateDoor); !alone { // of one that is no server, what such an address lets in is not known
		for _, six := range []bool{false, true} {
			if at, ok := x.atHome(six); ok {
				x.at = append(x.at, mesh.Place{Addr: at})
			}
		}
	}
	x.reach(time.Now())
	if d, is := x.server.conn.(*lateDoor); is && d.follows(x.cfg) {
		x.moved = time.Now()
		for _, n := range x.near {
			for _, s := range n.on {
				if !s.mine {
					s.link.Over()
				}
			}
		}
	}
	x.moves.Add(1)
	for _, d := range x.dials {
		if d.stop != nil {
			d.c.changed.Tell()
		}
	}
	x.plan()
	x.news.Tell()
}

// atHome is the address this machine goes out from, IPv4 or IPv6, with the port it
// listens at there. ok: anyone on the internet can send to it.
func (x *Mesh) atHome(six bool) (at netip.AddrPort, ok bool) {
	to := netip.MustParseAddrPort("192.0.2.1:9") // wherever that goes
	switch _, alone := x.server.conn.(*lateDoor); {
	case six:
		to = netip.MustParseAddrPort("[2001:db8::1]:9")
	case alone: // that may go into a tunnel: where the node's wires go
		for _, n := range x.m.Nodes() {
			for _, a := range reachedAt(n) {
				if a.Addr().Is4() {
					to = a
				}
			}
		}
	}
	ip, _, err := x.cfg.wayOut(net.UDPAddrFromAddrPort(to))
	door, _ := x.server.conn.LocalAddr().(*net.UDPAddr)
	if err != nil || door == nil || door.Port == 0 || !door.IP.Equal(ip) && (!door.IP.IsUnspecified() || six && door.IP.To4() != nil) {
		return at, false
	}
	a, _ := netip.AddrFromSlice(ip)
	return netip.AddrPortFrom(a.Unmap(), uint16(door.Port)), open(a)
}

// open reports whether anyone on the internet can send to a.
func open(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}
