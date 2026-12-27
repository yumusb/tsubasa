// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// HostRoutes makes routes for single IPv4 addresses, each either through the
// tunnel or outside it by the physical gateway, and takes them out again. It is
// what lets a name go the other way than its address would by the split
// routes.
//
// It only ever removes routes it made. A route for an address that is there
// already is not taken over: Set says so and leaves it.
//
// The routes through the tunnel go with the tunnel's interface if the process
// dies. The ones outside it would stay, and so they are written to a journal
// before they are made; the next run removes what a run that did not exit
// cleanly left.
type HostRoutes struct {
	mu      sync.Mutex
	t       *routeTable
	out     routeSpec                // the way outside: prefix left empty
	journal *hostJournal             // nil: no journal
	mine    map[netip.Addr]routeSpec // nil once closed
}

// ErrHostRouteTaken is Set's of an address that has a route which is not this run's.
var ErrHostRouteTaken = errors.New("a route for the address is there already and is not this run's")

func newHostRoutes(t *routeTable, out routeSpec) *HostRoutes {
	h := &HostRoutes{t: t, out: out, mine: map[netip.Addr]routeSpec{}}
	if t.dir != "" {
		h.journal = openHostJournal(filepath.Join(t.dir, "hosts-"+journalName(t.name)+".log"), t.boot, t.snapshot, t.del)
	}
	return h
}

func hostPrefix(a netip.Addr) (string, error) {
	if !a.Is4() {
		return "", fmt.Errorf("netcfg: %v is not an IPv4 address", a)
	}
	return netip.PrefixFrom(a, 32).String(), nil
}

// Set routes a through the tunnel, or outside it.
func (h *HostRoutes) Set(a netip.Addr, viaTunnel bool) error {
	prefix, err := hostPrefix(a)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	spec := h.out
	if viaTunnel {
		spec = routeSpec{iface: h.t.tun}
	}
	if spec.iface == "" || h.mine == nil {
		return fmt.Errorf("netcfg: route %s: there is no way out of this machine, or the tunnel is being taken down", prefix)
	}
	spec.prefix = prefix
	if old, ok := h.mine[a]; ok {
		if old == spec {
			return nil
		}
		if err := h.remove(a, old); err != nil {
			return err
		}
	}
	journaled := !viaTunnel && h.journal != nil
	if journaled {
		h.journal.note('+', spec)
	}
	existed, err := h.t.add(spec)
	if err != nil || existed {
		if journaled {
			h.journal.note('-', spec) // not made by this run: not this run's to remove
		}
		if err == nil {
			err = ErrHostRouteTaken
		}
		return fmt.Errorf("netcfg: route %s: %w", prefix, err)
	}
	h.mine[a] = spec
	return nil
}

// Clear takes out the route Set made for a, if there is one.
func (h *HostRoutes) Clear(a netip.Addr) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	spec, ok := h.mine[a]
	if !ok {
		return nil
	}
	return h.remove(a, spec)
}

func (h *HostRoutes) remove(a netip.Addr, spec routeSpec) error {
	if err := h.t.del(spec); err != nil {
		return fmt.Errorf("netcfg: remove route %s: %w", spec.prefix, err)
	}
	delete(h.mine, a)
	if spec.iface != h.t.tun {
		h.journal.note('-', spec)
	}
	return nil
}

// lay has those that lead outside do it by out from now on.
func (h *HostRoutes) lay(out routeSpec) (taken []routeSpec, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.out = out
	now, err := h.t.snapshot()
	if err != nil {
		return nil, fmt.Errorf("netcfg: read the routes: %w", err)
	}
	var changes []routeChange
	for a, was := range h.mine {
		if was.iface == h.t.tun {
			continue
		}
		r := out
		r.prefix = was.prefix
		if now[was] && was != r {
			changes = append(changes, routeChange{was, true})
		}
		if !now[r] {
			changes = append(changes, routeChange{r, false})
		}
		h.mine[a] = r
		h.journal.note('+', r)
		if was != r {
			h.journal.note('-', was)
		}
	}
	if len(changes) == 0 {
		return nil, nil
	}
	return nil, h.t.write(changes)
}

// Len is how many routes it holds.
func (h *HostRoutes) Len() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.mine)
}

// Close takes out every route it made.
func (h *HostRoutes) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.mine == nil {
		return
	}
	failed := 0
	for a, spec := range h.mine {
		if h.remove(a, spec) != nil {
			failed++
		}
	}
	if failed > 0 {
		log.Printf("netcfg: %d single-address routes could not be taken out", failed)
	}
	if h.journal != nil && failed == 0 {
		h.journal.close()
	}
	h.mine = nil
}

// hostJournal is the journal of routes outside the tunnel: a line naming the
// boot, then a line for each route made ("+") and each taken out ("-"). The
// routes it holds are those made and not taken out. Lines are appended, not the
// file rewritten, so that each change costs one short write; it is cut back
// when it has grown to many times what it holds.
type hostJournal struct {
	path  string
	boot  int64
	f     *os.File
	lines int
	live  map[routeSpec]bool
}

func (j *hostJournal) note(op byte, r routeSpec) {
	if j == nil || j.f == nil {
		return
	}
	if op == '+' {
		j.live[r] = true
	} else {
		delete(j.live, r)
	}
	if _, err := fmt.Fprintf(j.f, "%c%s %s %s\n", op, r.prefix, r.iface, r.gateway); err != nil {
		log.Printf("netcfg: the journal of single-address routes cannot be written (%v); if this run is killed they will be left behind", err)
		_ = j.f.Close()
		j.f = nil
		return
	}
	if j.lines++; j.lines > 1024 && j.lines > 8*len(j.live) {
		j.rewrite()
	}
}

// rewrite replaces the file with the routes it holds now.
func (j *hostJournal) rewrite() {
	_ = j.f.Close()
	j.f = nil
	tmp := j.path + ".tmp"
	var b strings.Builder
	fmt.Fprintf(&b, "boot %d\n", j.boot)
	for r := range j.live {
		fmt.Fprintf(&b, "+%s %s %s\n", r.prefix, r.iface, r.gateway)
	}
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		log.Printf("netcfg: the journal of single-address routes cannot be written (%v)", err)
		return
	}
	if err := os.Rename(tmp, j.path); err != nil {
		log.Printf("netcfg: the journal of single-address routes cannot be written (%v)", err)
		return
	}
	f, err := os.OpenFile(j.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		log.Printf("netcfg: the journal of single-address routes cannot be written (%v)", err)
		return
	}
	j.f, j.lines = f, len(j.live)
}

func (j *hostJournal) close() {
	if j.f != nil {
		_ = j.f.Close()
		j.f = nil
	}
	_ = os.Remove(j.path)
}

// readHostJournal returns the routes a journal at path holds, if it was
// written under this boot.
func readHostJournal(path string, boot int64) []routeSpec {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return nil
	}
	head, ok := strings.CutPrefix(sc.Text(), "boot ")
	if !ok {
		return nil
	}
	b, err := strconv.ParseInt(head, 10, 64)
	if err != nil || b-boot > bootSlack || boot-b > bootSlack {
		return nil
	}
	live := map[routeSpec]bool{}
	var order []routeSpec
	for sc.Scan() {
		line := sc.Text()
		if len(line) < 2 {
			continue
		}
		f := strings.Fields(line[1:])
		if len(f) != 3 { // the last line of a run cut off mid-write
			continue
		}
		r := routeSpec{f[0], f[1], f[2]}
		switch line[0] {
		case '+':
			if !live[r] {
				order = append(order, r)
			}
			live[r] = true
		case '-':
			delete(live, r)
		}
	}
	var out []routeSpec
	for _, r := range order {
		if live[r] {
			out = append(out, r)
		}
	}
	return out
}

// openHostJournal removes the routes a run that did not exit cleanly left, as
// far as they are still there, and starts a journal for this run. j is nil if
// there can be no journal; the routes then work the same, and only the
// recovery after a kill is lost.
func openHostJournal(path string, boot int64, snapshot func() (map[routeSpec]bool, error), del func(routeSpec) error) *hostJournal {
	if left := readHostJournal(path, boot); len(left) > 0 {
		now, err := snapshot()
		removed := 0
		for _, r := range left {
			if err == nil && now[r] {
				if del(r) == nil {
					removed++
				}
			}
		}
		if removed > 0 {
			log.Printf("netcfg: removed %d single-address routes left by a run that did not exit cleanly", removed)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		log.Printf("netcfg: no journal of single-address routes (%v); if this run is killed they will be left behind", err)
		return nil
	}
	if err := os.WriteFile(path, []byte(fmt.Sprintf("boot %d\n", boot)), 0o600); err != nil {
		log.Printf("netcfg: no journal of single-address routes (%v); if this run is killed they will be left behind", err)
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		log.Printf("netcfg: no journal of single-address routes (%v); if this run is killed they will be left behind", err)
		return nil
	}
	return &hostJournal{path: path, boot: boot, f: f, lines: 1, live: map[routeSpec]bool{}}
}

// Near says whether no gateway leads to a: it is of this machine, or on a network that
// one of its interfaces but tunName is on. The route there is narrower than any of a
// tunnel's, and one of its own by the gateway would only be a detour.
func Near(tunName string, a netip.Addr) bool {
	if a.IsLoopback() {
		return true
	}
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Name == tunName || ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, on := range addrs {
			if p, err := netip.ParsePrefix(on.String()); err == nil && p.Contains(a) {
				return true
			}
		}
	}
	return false
}
