// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
)

// way is one direction of a tunnel as a test has it, doing what the tunnel
// does for a connection: the sending end's account of the path, every
// packet entered in it, and the receiving end's count of what arrived, which
// goes back as a report with the next packet the other way once the
// receiving end says its own report goes (Config.Reporting).
type way struct {
	mu                      sync.Mutex
	est                     *cc.Estimator
	ctr                     uint64 // packets sent
	high, pkts, bytes, told uint64 // the receiving end's count
	highAt                  time.Time
	owed, last              bool // a report is owed; the last time one was asked for, there was something to say
	mute                    bool // each report that goes back is lost, and by itself
}

var wayEpoch = time.Now()

func newWay() *way { return &way{est: cc.New()} }

// sent enters a packet in the account and gives it its number.
func (w *way) sent(n int, now time.Time, filler bool) uint64 {
	w.mu.Lock()
	w.ctr++
	ctr := w.ctr
	w.mu.Unlock()
	w.est.OnSend(ctr, n, now, kindOf(filler), !filler)
	return ctr
}

func kindOf(filler bool) cc.Kind {
	if filler {
		return cc.Filler
	}
	return cc.Offered
}

func (w *way) arrived(ctr uint64, n int, now time.Time) {
	w.mu.Lock()
	if ctr > w.high {
		w.high, w.highAt = ctr, now
	}
	w.pkts++
	w.bytes += uint64(n)
	w.mu.Unlock()
}

// owe has a report go back with the next packet the other way, if anything
// has arrived since the last; or, when the connection's report repeats its
// last, if that one took a report with it (link.ReportNow).
func (w *way) owe(_ uint8, again bool) {
	w.mu.Lock()
	news := w.pkts != w.told
	if !again {
		w.last = news
	}
	w.owed = w.owed || news || (again && w.last)
	w.mu.Unlock()
}

// report is the report that goes back now, if one is owed. The receiving
// end's clock is not the sender's.
func (w *way) report(now time.Time) *cc.Ack {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.owed {
		return nil
	}
	w.owed, w.told = false, w.pkts
	if w.mute {
		return nil
	}
	return &cc.Ack{Ctr: w.high, Number: w.high, Packets: w.pkts, Bytes: w.bytes,
		RecvAt: w.highAt.Sub(wayEpoch) + 7*time.Hour, Hold: now.Sub(w.highAt)}
}

// config has a connection that sends on w and receives on back go by them.
func (w *way) config(c *Config, back *way) {
	c.Paths = OnePath(w.est)
	c.Reporting = back.owe
}
