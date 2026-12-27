// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ParseRate reads a rate in bits a second: a number and k, M or G (powers of
// 1000), as "100M" or "1.5G". "", "0" and "none" are no bound.
func ParseRate(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" || s == "none" {
		return 0, nil
	}
	mult := map[byte]float64{'k': 1e3, 'K': 1e3, 'm': 1e6, 'M': 1e6, 'g': 1e9, 'G': 1e9}[s[len(s)-1]]
	v, err := strconv.ParseFloat(s[:len(s)-1], 64)
	if mult == 0 || err != nil || v <= 0 || math.IsInf(v, 0) || v*mult > math.MaxInt64/2 {
		return 0, fmt.Errorf("rate %q: want a number and k, M or G (bits a second), as 100M", s)
	}
	return int64(v * mult), nil
}

// rateLine holds the stream connections that share a MaxRate to it: each
// packet takes its time on the line, and its connection's next waits for
// the end of it. Connections that always have a packet ready take turns; one
// that sends little leaves the rest to the others.
type rateLine struct {
	mu   sync.Mutex
	rate float64 // bytes a second
	next time.Time
}

// take puts a datagram of n bytes on the line and returns when it is through.
func (l *rateLine) take(n int) time.Time {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if floor := now.Add(-2 * time.Millisecond); l.next.Before(floor) {
		l.next = floor // as a connection's own pacing has it
	}
	l.next = l.next.Add(time.Duration(float64(n+ipUDPHeader) / l.rate * float64(time.Second)))
	return l.next
}

// streamReserve holds a server's stream connection to its MaxRate, on the
// line its other connections share.
func (s *Server) streamReserve(st *serverStreams) func(int) time.Time {
	if s.cfg.MaxRate <= 0 {
		return nil
	}
	return func(n int) time.Time {
		_, over := st.cur.Load().link.StreamOverhead()
		return s.line().take(n + over)
	}
}

// line is the one that all a server's stream connections share.
func (s *Server) line() *rateLine {
	s.rateOnce.Do(func() { s.rateLine = &rateLine{rate: float64(s.cfg.MaxRate) / 8} })
	return s.rateLine
}

// streamReserve holds a client's stream connection to its MaxRate.
func (c *Client) streamReserve() func(int) time.Time {
	if c.cfg.MaxRate <= 0 {
		return nil
	}
	line := &rateLine{rate: float64(c.cfg.MaxRate) / 8}
	return func(n int) time.Time {
		c.mu.Lock()
		l := c.link
		c.mu.Unlock()
		if l != nil {
			_, over := l.StreamOverhead()
			n += over
		}
		return line.take(n)
	}
}
