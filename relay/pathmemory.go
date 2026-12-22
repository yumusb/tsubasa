// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net/netip"
	"time"

	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
)

// What a server remembers of each client's path, for the next stream
// connection from there (Careful Resume, RFC 9959): a client that reconnects
// -- restarted, or on a new session -- starts near the rate it last got
// instead of finding it again from the initial window.
//
// Kept by the client's address alone, it was lost whenever the address
// changed: a phone, or a home behind a carrier's NAT, comes back from another
// address of the same network. As a TAGE branch predictor keeps histories of
// several lengths and goes by the longest that matches, each measure is kept
// under the address, its /24 (an IPv6 /48) and its /16 (/32), and a new
// connection takes the narrowest that holds. A wider match says less about
// this path: what it remembers is scaled down, by half for each step wider,
// before Careful Resume halves it again for its jump and checks it against
// the first round trips. And as such a predictor drops what mispredicted, a
// memory that led a connection to retreat is forgotten at the width it was
// found at.

type pathKey struct {
	key *serverKey
	pfx netip.Prefix
}

type pathMemory struct {
	r  cc.Resume
	at time.Time
}

const (
	pathMemoryLife = time.Hour // a path's rate is not trusted longer than this
	pathMemoryMax  = 4096 * 3  // three widths of up to 4096 clients
)

// pathMemoryEvery is how often a live connection's measures are kept (a
// variable for the tests).
var pathMemoryEvery = 5 * time.Second

// pathWidths are the prefix lengths a client's path is kept under, narrowest
// first.
func pathWidths(a netip.Addr) [3]int {
	if a.Is4() {
		return [3]int{32, 24, 16}
	}
	return [3]int{128, 48, 32}
}

// pathKeys are the keys a client at a is kept under, narrowest first; none
// for an address that is not one.
func pathKeys(key *serverKey, a netip.Addr) []pathKey {
	if !a.IsValid() {
		return nil
	}
	a = a.Unmap()
	var out []pathKey
	for _, bits := range pathWidths(a) {
		if p, err := a.Prefix(bits); err == nil {
			out = append(out, pathKey{key, p})
		}
	}
	return out
}

// recallPath returns what is remembered of the path a client of key at a is
// on, scaled for how wide a match it was; level says which (0: the address).
func (s *Server) recallPath(key *serverKey, a netip.Addr, now time.Time) (r *cc.Resume, level int) {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	for i, k := range pathKeys(key, a) {
		m, ok := s.pathMem[k]
		if !ok || now.Sub(m.at) > pathMemoryLife {
			continue
		}
		r := m.r
		r.Bandwidth /= float64(int(1) << i)
		return &r, i
	}
	return nil, -1
}

// rememberPath keeps what a stream connection has measured, once it has
// measured the path (startup has seen the pipe full), at every width.
func (s *Server) rememberPath(key *serverKey, a netip.Addr, st rstream.Stats, now time.Time) {
	if !st.Filled || st.Bandwidth <= 0 || st.MinRTT <= 0 {
		return
	}
	keys := pathKeys(key, a)
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if s.pathMem == nil {
		s.pathMem = make(map[pathKey]pathMemory)
	}
	for _, k := range keys {
		if _, ok := s.pathMem[k]; !ok && len(s.pathMem) >= pathMemoryMax {
			for old, m := range s.pathMem { // full: drop what is past trusting, or one at random
				if now.Sub(m.at) > pathMemoryLife || len(s.pathMem) >= pathMemoryMax {
					delete(s.pathMem, old)
				}
				if len(s.pathMem) < pathMemoryMax {
					break
				}
			}
		}
		s.pathMem[k] = pathMemory{cc.Resume{Bandwidth: st.Bandwidth, MinRTT: st.MinRTT, Loss: max(st.Loss, 0), Seen: st.PacketLoss}, now}
	}
}

// forgetPath drops the memory found at level for a client of key at a: it
// overstated the path the connection was on.
func (s *Server) forgetPath(key *serverKey, a netip.Addr, level int) {
	keys := pathKeys(key, a)
	if level < 0 || level >= len(keys) {
		return
	}
	s.streamMu.Lock()
	delete(s.pathMem, keys[level])
	s.streamMu.Unlock()
}

// watchPath keeps a stream connection's measures of its path while it lives,
// and the last of them when it ends; a connection that retreated from what
// it was told forgets that, at the width it came from, first.
func (s *Server) watchPath(key *serverKey, a netip.Addr, level int, conn *rstream.Conn) {
	if !a.IsValid() {
		return
	}
	t := time.NewTicker(pathMemoryEvery)
	defer t.Stop()
	for {
		st := conn.Stats()
		if level >= 0 && st.Resume != "" && st.Resume != "waiting" && st.Resume != "jumped" {
			if st.Resume == "retreated" {
				s.forgetPath(key, a, level)
			}
			level = -1 // decided
		}
		select {
		case <-conn.Done():
			s.rememberPath(key, a, conn.Stats(), time.Now())
			return
		case <-t.C:
			// As it is now, not as it was when the wait began: a client gone
			// without a word leaves its connection to time out two minutes
			// on, and one that came back within them found measures a tick
			// old -- of a download that had ended since, none.
			s.rememberPath(key, a, conn.Stats(), time.Now())
		}
	}
}
