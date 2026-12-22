// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"errors"
	"net"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Users is what a server program's local control acts on: every server of
// the process (Config.Users), each given the same clients, and what those
// clients send, receive and have opened. Clients are those of Config.Peers;
// the shared key, when there is one, is the client "".
type Users struct {
	mu      sync.Mutex
	servers []peerServer
}

// peerServer is a server that tells its clients by their keys.
type peerServer interface {
	ring() *keyring
	config() Config
	closeRemoved() int                                      // closes what the keys removed had open; the sessions closed
	liveBytes(sk *serverKey) (in, out uint64, sessions int) // of its open sessions under sk
	flowsOf(add func(FlowStat))
}

// NewUsers is a control for the servers made with it in Config.Users.
func NewUsers() *Users { return &Users{} }

func (u *Users) add(s peerServer) {
	u.mu.Lock()
	u.servers = append(u.servers, s)
	u.mu.Unlock()
}

// Reloaded is what a reload did: the clients added, changed (another
// password, other addresses, a refusal) and removed, by name; the sessions it
// closed; and each removed client's counts up to then.
type Reloaded struct {
	Added, Changed, Removed []string
	SessionsClosed          int
	Final                   []UserStat
}

// UserStat is a client's counts: the sessions and the connections it has
// open, and the bytes of the tunnel its sessions received from it and sent
// to it since Since -- what crossed the network, but for the few bytes a
// datagram's outer wrapping adds. They only grow.
type UserStat struct {
	Name                 string
	Sessions, Flows      int
	FromClient, ToClient uint64
	Since                time.Time
}

// FlowStat is a connection a server opened for a client: kind "tcp" for a
// stream, "udp" for datagrams carried on one; to as the client asked for it.
type FlowStat struct {
	User, Kind, To       string
	FromClient, ToClient uint64
	Opened               time.Time
}

// Reload gives every server peers for its clients. A client that stays as
// it was -- the same name, password, addresses and refusal -- keeps its
// sessions; one that does not has them closed, with all it had open, and
// what it makes from then on goes by what peers say of it. A client whose
// password changed goes on with its counts.
func (u *Users) Reload(peers []Peer) (Reloaded, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var res Reloaded
	if len(u.servers) == 0 {
		return res, errors.New("relay: no server to reload")
	}
	cfg := u.servers[0].config()
	cfg.Peers = peers
	if err := cfg.validatePeers(); err != nil {
		return res, err
	}
	if len(cfg.PSK) == 0 && len(peers) == 0 {
		return res, errors.New("relay: no shared password and no clients: nobody would be served")
	}
	added, removed := map[string][]*serverKey{}, map[string][]*serverKey{}
	for _, s := range u.servers {
		a, r := s.ring().update(s.config(), peers)
		res.SessionsClosed += s.closeRemoved()
		for _, sk := range a {
			added[sk.name] = append(added[sk.name], sk)
		}
		for _, sk := range r {
			removed[sk.name] = append(removed[sk.name], sk)
		}
	}
	for name, gone := range removed {
		if now := added[name]; len(now) > 0 {
			for _, sk := range gone { // the counts go on, on the client's new key
				now[0].in.Add(sk.in.Load())
				now[0].out.Add(sk.out.Load())
			}
			res.Changed = append(res.Changed, name)
			continue
		}
		st := UserStat{Name: name, Since: gone[0].since}
		for _, sk := range gone {
			st.FromClient += sk.in.Load()
			st.ToClient += sk.out.Load()
		}
		res.Removed = append(res.Removed, name)
		res.Final = append(res.Final, st)
	}
	for name := range added {
		if len(removed[name]) == 0 {
			res.Added = append(res.Added, name)
		}
	}
	sort.Strings(res.Added)
	sort.Strings(res.Changed)
	sort.Strings(res.Removed)
	sort.Slice(res.Final, func(i, j int) bool { return res.Final[i].Name < res.Final[j].Name })
	return res, nil
}

// Users is every client's counts, by name, across the servers.
func (u *Users) Users() []UserStat {
	u.mu.Lock()
	defer u.mu.Unlock()
	by := map[string]*UserStat{}
	for _, s := range u.servers {
		for _, sk := range s.ring().list() {
			if sk.removed.Load() {
				continue
			}
			st := by[sk.name]
			if st == nil {
				st = &UserStat{Name: sk.name, Since: sk.since}
				by[sk.name] = st
			}
			in, out, n := s.liveBytes(sk)
			st.FromClient += sk.in.Load() + in
			st.ToClient += sk.out.Load() + out
			st.Sessions += n
			if sk.since.Before(st.Since) {
				st.Since = sk.since
			}
		}
	}
	for _, s := range u.servers {
		s.flowsOf(func(f FlowStat) {
			if st := by[f.User]; st != nil {
				st.Flows++
			}
		})
	}
	out := make([]UserStat, 0, len(by))
	for _, st := range by {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Flows is every connection the servers have open for their clients.
func (u *Users) Flows() []FlowStat {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []FlowStat
	for _, s := range u.servers {
		s.flowsOf(func(f FlowStat) { out = append(out, f) })
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Opened.Before(out[j].Opened) })
	return out
}

// update makes the ring's clients those of peers; the shared key stays as
// it is. A key that stays as it was keeps its place; one that does not is
// removed (and keeps its place, empty, for the life of the ring), and one
// new comes after the rest -- so that a place the responder or a look names
// a key by is that key's for good. A client changed is both removed and
// added; its new key counts from when its old one did.
func (k *keyring) update(cfg Config, peers []Peer) (added, removed []*serverKey) {
	k.mu.Lock()
	defer k.mu.Unlock()
	keys := slices.Clone(k.list())
	kept := make([]bool, len(peers))
	since := map[string]time.Time{}
	for _, sk := range keys {
		if sk.removed.Load() || sk.name == "" {
			continue
		}
		i := slices.IndexFunc(peers, func(p Peer) bool {
			return p.Name == sk.name && bytes.Equal(p.PSK, sk.psk) && p.Refuse == sk.refuse && p.StreamsOnly == sk.streams && slices.Equal(p.AllowedIPs, sk.allowed)
		})
		if i >= 0 && !kept[i] {
			kept[i] = true
			continue
		}
		sk.removed.Store(true)
		removed = append(removed, sk)
		if t, ok := since[sk.name]; !ok || sk.since.Before(t) {
			since[sk.name] = sk.since
		}
	}
	for i, p := range peers {
		if kept[i] {
			continue
		}
		sk := newServerKey(cfg, p)
		if t, ok := since[p.Name]; ok {
			sk.since = t
		}
		keys = append(keys, sk)
		added = append(added, sk)
	}
	k.keys.Store(&keys) // before the responder can name the places added
	k.reserve(keys)
	psks := keyPSKs(keys)
	k.resp.SetKeys(psks)
	k.syn.setKeys(psks)
	if k.look != nil {
		k.look.SetKeys(psks)
	}
	return added, removed
}

// ---- Server ----

func (s *Server) ring() *keyring { return s.keys }
func (s *Server) config() Config { return s.cfg }

// closeRemoved closes the sessions of keys removed, and their streams.
func (s *Server) closeRemoved() int {
	s.mu.Lock()
	var gone []*serverSession
	for id, ss := range s.sessions {
		if ss.key.removed.Load() {
			delete(s.sessions, id)
			gone = append(gone, ss)
		}
	}
	s.mu.Unlock()
	for _, ss := range gone {
		s.closeSession(ss)
	}
	s.streamMu.Lock()
	var conns []*serverStreams
	for k, st := range s.streamConns {
		if k.key.removed.Load() {
			conns = append(conns, st)
		}
	}
	s.streamMu.Unlock()
	for _, st := range conns {
		st.conn.Close()
	}
	return len(gone)
}

func (s *Server) liveBytes(sk *serverKey) (in, out uint64, sessions int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ss := range s.sessions {
		if ss.key == sk {
			in, out, sessions = in+ss.in.Load(), out+ss.out.Load(), sessions+1
		}
	}
	return in, out, sessions
}

// flow is a connection the server opened for a client, counted.
type flow struct {
	user, kind, to string
	opened         time.Time
	up, down       atomic.Uint64 // bytes from the client to the far end, and back
}

func (s *Server) openFlow(user, kind, to string) *flow {
	f := &flow{user: user, kind: kind, to: to, opened: time.Now()}
	s.flowMu.Lock()
	if s.flows == nil {
		s.flows = make(map[*flow]struct{})
	}
	s.flows[f] = struct{}{}
	s.flowMu.Unlock()
	return f
}

func (s *Server) closeFlow(f *flow) {
	s.flowMu.Lock()
	delete(s.flows, f)
	s.flowMu.Unlock()
}

func (s *Server) flowsOf(add func(FlowStat)) {
	s.flowMu.Lock()
	fs := make([]*flow, 0, len(s.flows))
	for f := range s.flows {
		fs = append(fs, f)
	}
	s.flowMu.Unlock()
	for _, f := range fs {
		add(FlowStat{User: f.user, Kind: f.kind, To: f.to, FromClient: f.up.Load(), ToClient: f.down.Load(), Opened: f.opened})
	}
}

// counted is a writer that adds what it writes to n.
type counted struct {
	w interface{ Write([]byte) (int, error) }
	n *atomic.Uint64
}

func (c counted) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n.Add(uint64(n))
	return n, err
}

// ---- StreamServer ----

func (s *StreamServer) ring() *keyring { return s.keys }
func (s *StreamServer) config() Config { return s.cfg }

// countConn is a connection whose bytes each way are counted.
type countConn struct {
	net.Conn
	in, out atomic.Uint64
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.in.Add(uint64(n))
	return n, err
}

func (c *countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.out.Add(uint64(n))
	return n, err
}

// heldBy notes that conn is a session under key, until it ends; then its
// bytes are the key's.
func (s *StreamServer) heldBy(conn *countConn, key *serverKey) (done func()) {
	s.connMu.Lock()
	if s.conns == nil {
		s.conns = make(map[*countConn]*serverKey)
	}
	s.conns[conn] = key
	s.connMu.Unlock()
	return func() { s.ended(conn) }
}

// ended adds conn's bytes to its key, once: when it ends, or when its key is
// removed -- before the reload that removed it reads the key.
func (s *StreamServer) ended(conn *countConn) {
	s.connMu.Lock()
	key, ok := s.conns[conn]
	delete(s.conns, conn)
	s.connMu.Unlock()
	if ok {
		key.in.Add(conn.in.Load())
		key.out.Add(conn.out.Load())
	}
}

func (s *StreamServer) closeRemoved() int {
	s.connMu.Lock()
	var gone []*countConn
	for c, key := range s.conns {
		if key.removed.Load() {
			gone = append(gone, c)
		}
	}
	s.connMu.Unlock()
	for _, c := range gone {
		_ = c.Close()
		s.ended(c)
	}
	return len(gone)
}

func (s *StreamServer) liveBytes(sk *serverKey) (in, out uint64, sessions int) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	for c, key := range s.conns {
		if key == sk {
			in, out, sessions = in+c.in.Load(), out+c.out.Load(), sessions+1
		}
	}
	return in, out, sessions
}

func (s *StreamServer) flowsOf(func(FlowStat)) {} // it opens no connections for its clients
