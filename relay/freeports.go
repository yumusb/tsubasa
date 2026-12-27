// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
)

// A server that listens on one port is gone for a client whose way to that port is closed. Where
// the ports of its host that no program has lead to it too (Config.FreePorts) it has as many as
// it likes, with none to be opened, and tells each session of some, drawn for it: which they are
// says nothing to anybody else, and one that is closed is closed for few.
//
// Whether what is outside the host lets them in the host does not know: a provider's filter often
// has the one port open. A client that is told of ports which are not let in tries them in vain,
// and all of them in turn once its server has gone. So a session is told of one, until a client's
// flow has come by such a port, and then of the others.
type freePorts struct {
	came func(from netip.AddrPort) bool // Config.FreePorts
	draw func() uint16                  // one of them, 0 for none found (tests: another's)
	open atomic.Bool                    // a client's flow has come by one
	mu   sync.Mutex                     // held while came is asked
}

const (
	// Clear of where systems take the ports of their own flows from.
	freeFirst, freeLast = 10000, 32767
	freeTold            = 7 // how many a session is told of
)

// vacantPort is a port that no program has just now.
func vacantPort() uint16 {
	for range 20 {
		p := freeFirst + rand.IntN(freeLast-freeFirst+1)
		if c, err := net.ListenUDP("udp", &net.UDPAddr{Port: p}); err == nil {
			_ = c.Close()
			return uint16(p)
		}
	}
	return 0
}

// ports is the ports a client may make its further paths to. A server with one says so too:
// the client then knows not to look for others.
func (s *Server) ports(ss *serverSession) []uint16 {
	own := s.sayPorts
	if own == nil {
		if set, ok := s.conn.(interface{ ports() []uint16 }); ok {
			own = set.ports()
		} else if la, ok := s.conn.LocalAddr().(*net.UDPAddr); ok {
			own = []uint16{uint16(la.Port)}
		}
	}
	if s.free == nil || ss.as == looking { // a browser goes to one port of a site's
		return own
	}
	n := 1
	if s.free.open.Load() {
		n = freeTold
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for range n - len(ss.free) {
		if p := s.free.draw(); p != 0 && !slices.Contains(ss.free, p) {
			ss.free = append(ss.free, p)
		}
	}
	return append(slices.Clone(own), ss.free...)
}

// flowBegins looks where a flow that a client has begun came to, until one has come by a free
// port. The sessions that were told of one are then told of the others.
func (s *Server) flowBegins(from *net.UDPAddr) {
	f := s.free
	if f == nil || f.open.Load() || !f.mu.TryLock() {
		return
	}
	at := flowKey(from)
	go func() {
		defer f.mu.Unlock()
		if !f.came(at) {
			return
		}
		f.open.Store(true)
		s.cfg.logf("server: a client has come by a port that is not listened on: each is told of %d", freeTold)
		s.mu.Lock()
		all := slices.Collect(maps.Values(s.sessions))
		s.mu.Unlock()
		for _, ss := range all {
			ss.mu.Lock()
			told := len(ss.free) > 0
			ss.mu.Unlock()
			if told {
				ss.link.SayPorts(s.ports(ss))
			}
		}
	}()
}
