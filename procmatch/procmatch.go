// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package procmatch maps a network flow to the OS process that owns it. It is
// the foundation of per-app routing: when the policy router sees a new flow it
// asks "which app is this?" to pick a bucket (direct / smart / proxy).
//
// A flow is identified by its LOCAL endpoint (local IP + local port) and the
// transport protocol — that is what the OS connection table is keyed on.
// Windows uses GetExtendedTcpTable / GetExtendedUdpTable (iphlpapi); Linux uses
// /proc/net socket tables joined to /proc/<pid>/fd socket inodes.
//
// Matching is best-effort: connection tables are a snapshot, so a brand-new
// flow may not appear until the next Refresh. The router treats a miss as
// "unknown app" and falls back to the default bucket.
//
// A Lookup that misses re-reads the table, since the flow's socket may be newer
// than the snapshot -- but Lookup runs on the TUN read path, ahead of every
// packet, and a read is not cheap: about a third of a millisecond on Windows and
// seven on a small Linux host, more with more processes. So misses may spend at
// most a fifth of the caller's time re-reading (refreshGate); a miss that comes
// sooner than that is answered from the snapshot as it stands.
package procmatch

import (
	"net/netip"
	"sync"
	"time"
)

// Proto is the transport protocol of a flow.
type Proto uint8

const (
	TCP Proto = iota
	UDP
)

func (p Proto) String() string {
	if p == UDP {
		return "udp"
	}
	return "tcp"
}

// Process identifies the owner of a flow.
type Process struct {
	PID  uint32 // OS process id (0 if unknown)
	Exe  string // full executable path, "" if it could not be resolved
	Name string // lower-cased base name, e.g. "chrome.exe" (the routing key)
}

// Flow is one row of the OS connection table, with its owning process.
type Flow struct {
	Proto      Proto
	LocalIP    netip.Addr
	LocalPort  uint16
	RemoteIP   netip.Addr // zero for UDP (the table has no peer)
	RemotePort uint16
	Opening    bool // a TCP connection that has not been answered yet
	Listening  bool // no connection: it takes them in
	Process    Process
}

// Matcher resolves flows to processes off a cached connection table.
type Matcher interface {
	// Lookup returns the process owning the local endpoint, refreshing the
	// table once on a miss before giving up. ok is false if still not found.
	Lookup(localIP netip.Addr, localPort uint16, proto Proto) (p Process, ok bool)
	// All returns every flow in the current table (for diagnostics / a future
	// connections view). It does not refresh.
	All() []Flow
	// Refresh re-reads the OS connection table.
	Refresh() error
}

// refreshDuty bounds table re-reads on a miss to one part in refreshDuty of the
// caller's time: after a read that took d, the next four d of misses do without.
// A storm of new sockets -- a scan, a crawler -- then slows classification of the
// flows it starts, not every packet of every flow behind them in the queue.
const refreshDuty = 5

// refreshGate decides whether a miss may re-read the table now.
type refreshGate struct {
	mu    sync.Mutex
	next  time.Time        // no re-read on a miss before this
	now   func() time.Time // clock; tests replace it
	count int              // re-reads run
	spent time.Duration    // and the time they took
}

func (g *refreshGate) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

// refresh runs fn unless a re-read is not yet due, and reports whether it ran and
// succeeded.
func (g *refreshGate) refresh(fn func() error) bool {
	start := g.clock()
	g.mu.Lock()
	early := start.Before(g.next)
	g.mu.Unlock()
	if early {
		return false
	}
	err := fn()
	end := g.clock()
	took := end.Sub(start)
	g.mu.Lock()
	g.next = end.Add((refreshDuty - 1) * took)
	g.count++
	g.spent += took
	g.mu.Unlock()
	return err == nil
}
