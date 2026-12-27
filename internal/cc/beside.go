// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import "time"

// beside is what goes beside a connection's own packets: datagrams nobody holds to the rate, a
// call's or a game's. They wait in whatever queue a start makes, so one beside them sends twice as
// much each round trip and not three times, and ends with the first queue it makes. (It would go
// on until it is sure of the path, and what it has put in the queue by then, on a line of
// 200 Mbit/s and 60 ms, had a call wait for 160 ms.)
type beside struct {
	often float64 // how many in about the last second
	last  time.Time

	queue time.Duration // the last a report showed
	other time.Duration // what others make of it, at most
	at    time.Time
	grown int // reports in which it has gone on growing past that
}

const (
	besideOften = 15 // so many a second are a call's; a few names asked for are fewer
	besideGain  = 2
	besideGrown = 4
)

func (s *beside) lately(now time.Time) float64 {
	return s.often * max(0, 1-now.Sub(s.last).Seconds())
}

func (s *beside) goes(now time.Time) { s.often, s.last = s.lately(now)+1, now }

// full says that the queue has grown by what is sent. That is by up to a second a second:
// others' grows slower, and what a radio's pause makes is there at once and shrinks.
func (s *beside) full() bool { return s.grown >= besideGrown }

func (s *beside) reported(queue, trip time.Duration, now time.Time) {
	s.other = min(queue, s.other+now.Sub(s.at)/8)
	switch {
	case queue-s.other <= trip/50+2*time.Millisecond:
		s.grown = 0
	case queue >= s.queue:
		s.grown++
	}
	s.queue, s.at = queue, now
}

func (b *Rate) startBeside(now time.Time, rs rateSample) {
	if rs.out > 0 {
		b.beside.reported(rs.queue, b.minRTT, now)
	}
	if b.mode != bbrStartup || b.filled || b.hold {
		return
	}
	b.pacingGain, b.cwndGain = bbrHighGain, bbrHighGain
	if b.beside.lately(now) >= besideOften {
		b.pacingGain, b.cwndGain, b.filled = besideGain, besideGain, b.beside.full()
	}
}
