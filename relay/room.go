// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"math"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync/atomic"
	"time"
)

// keepRoom gives up, after each collection of garbage until stop, sessions that are at rest,
// and with none left the stream connection whose client has answered nothing for the longest,
// while more than half of the memory the process may have is in use. Past that half garbage has less room than it
// takes, and the collector runs the more often, at the cost of everyone who is there.
// Where there is room the client is waited for (streamIdle): it may be back, and what it
// had under way goes on, 40 MB of a download on a path of 240 ms.
func (s *Server) keepRoom() (stop func()) {
	if debug.SetMemoryLimit(-1) == math.MaxInt64 {
		return func() {}
	}
	var over atomic.Bool
	var next func()
	next = func() {
		runtime.SetFinalizer(&struct{ _ *int }{}, func(any) {
			if !over.Load() {
				s.makeRoom()
				next()
			}
		})
	}
	next()
	return func() { over.Store(true) }
}

func (s *Server) makeRoom() {
	used := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(used)
	almostFull := uint64(debug.SetMemoryLimit(-1)) / 2
	if used[0].Value.Uint64() <= almostFull {
		return
	}
	if n := s.forgetResting(); n > 0 {
		s.cfg.logf("memory is short (%d MB in use): %d session(s) at rest are given up, those that have been for the longest", used[0].Value.Uint64()>>20, n)
		return
	}
	if st := s.longestGone(); st != nil {
		s.cfg.logf("memory is short (%d MB in use): the streams of session %d, whose client answers nothing, are given up", used[0].Value.Uint64()>>20, st.cur.Load().link.ID())
		st.conn.Close()
	}
}

// longestGone is the stream connection whose client was heard from the longest ago, of
// those that answer nothing; nil while one is ending, whose memory is still in the count.
func (s *Server) longestGone() (longest *serverStreams) {
	var heard time.Time
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	for _, st := range s.streamConns {
		select {
		case <-st.conn.Done():
			return nil
		default:
		}
		ss := st.cur.Load()
		if at := ss.heardAt(); (longest == nil || at.Before(heard)) && ss.gone() {
			longest, heard = st, at
		}
	}
	return longest
}
