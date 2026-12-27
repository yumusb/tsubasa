// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"fmt"
	"log"
	"net/netip"
	"slices"
	"sync"
)

// A routeSet is routes in the table that are replaced as a whole. It takes out only what it made,
// and a network that has a route already keeps that (unless beside). What it makes is in its journal first, by
// which the next run takes out what one that was killed has left.
type routeSet struct {
	t       *routeTable
	journal *routeJournal                   // nil: none
	want    func(out routeSpec) []routeSpec // in the order they are made; they go in the other
	beside  bool                            // a route by another interface is no reason not to make one
	mine    []routeSpec
}

func newRouteSet(t *routeTable, kind string, want func(out routeSpec) []routeSpec) *routeSet {
	s := &routeSet{t: t, journal: t.journal(kind), want: want}
	if s.journal == nil {
		return s
	}
	if left, ok := s.journal.load(); ok {
		if now, err := t.snapshot(); err == nil {
			var stale []routeChange
			for _, r := range left {
				if now[r] {
					stale = append(stale, routeChange{r, true})
				}
			}
			if len(stale) > 0 && t.write(stale) == nil {
				log.Printf("netcfg: removed %d routes left by a run that did not exit cleanly", len(stale))
			}
		}
	}
	s.journal.clear() // also one from another boot, or one that does not parse
	return s
}

// lay makes the table hold what is wanted, the way outside being out. It returns the routes in
// whose place there is somebody else's.
func (s *routeSet) lay(out routeSpec) (taken []routeSpec, err error) {
	now, err := s.t.snapshot()
	if err != nil {
		return nil, fmt.Errorf("netcfg: read the routes: %w", err)
	}
	stand, theirs := map[string]routeSpec{}, map[string]bool{} // by network: ours that are there, and others'
	for _, r := range s.mine {
		if now[r] {
			stand[r.prefix] = r
		}
	}
	for r := range now {
		if stand[r.prefix] != r {
			theirs[r.prefix] = true
		}
	}
	var next, may []routeSpec // what is to be there, and what else may be until it is
	var changes []routeChange
	made, seen := 0, map[string]bool{}
	for _, r := range s.want(out) {
		if seen[r.prefix] {
			continue
		}
		seen[r.prefix] = true
		old, ours := stand[r.prefix]
		if !ours && (now[r] || theirs[r.prefix] && !s.beside) {
			if !now[r] || r.iface != s.t.tun { // that is where it is to go
				taken = append(taken, r)
			}
			continue
		}
		if next = append(next, r); old == r {
			continue
		}
		if made++; ours { // one after the other: the network is without a route for no longer than that takes
			may, changes = append(may, old), append(changes, routeChange{old, true})
		}
		changes = append(changes, routeChange{r, false})
	}
	var gone []routeChange
	for _, r := range slices.Backward(s.mine) {
		if stand[r.prefix] == r && !seen[r.prefix] {
			may, gone = append(may, r), append(gone, routeChange{r, true})
		}
	}
	if changes = append(gone, changes...); len(changes) == 0 {
		s.mine = next
		return taken, nil
	}
	s.record(slices.Concat(may, next))
	werr := s.t.write(changes)
	after, err := s.t.snapshot()
	if err != nil {
		s.mine = slices.Concat(may, next)
		return taken, fmt.Errorf("netcfg: read the routes: %w", err)
	}
	there := func(r routeSpec) bool { return after[r] }
	s.mine = slices.Concat(filter(may, there), filter(next, there))
	if missing := len(next) - len(filter(next, there)); missing > 0 {
		err = fmt.Errorf("netcfg: %d of %d routes were not made: %v", missing, made, werr)
	}
	if err != nil || len(may) > 0 {
		s.record(s.mine)
	}
	return taken, err
}

func filter(list []routeSpec, keep func(routeSpec) bool) (out []routeSpec) {
	for _, r := range list {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

func (s *routeSet) record(routes []routeSpec) {
	switch {
	case s.journal == nil:
	case len(routes) == 0:
		s.journal.clear()
	default:
		if err := s.journal.save(routes); err != nil {
			log.Printf("netcfg: cannot record the routes in %s (%v); if this run is killed they will be left behind", s.journal.Path, err)
		}
	}
}

// Close takes them out.
func (s *routeSet) Close() {
	if len(s.mine) == 0 {
		return
	}
	s.want = func(routeSpec) []routeSpec { return nil }
	if _, err := s.lay(routeSpec{}); err != nil {
		log.Print(err)
	}
}

// RangeRoutes keeps routes for IPv4 networks beside a tunnel's split routes, each through the
// tunnel or outside it. The narrowest route that holds an address has it, so a network set here
// goes its way inside a wider one that goes the other.
type RangeRoutes struct {
	mu              sync.Mutex
	set             *routeSet
	out             routeSpec
	outside, inside []netip.Prefix
}

func newRangeRoutes(t *routeTable, out routeSpec) *RangeRoutes {
	r := &RangeRoutes{out: out}
	r.set = newRouteSet(t, "ranges", func(out routeSpec) (want []routeSpec) {
		for _, p := range r.inside {
			want = append(want, routeSpec{prefix: p.Masked().String(), iface: t.tun})
		}
		if out.iface == "" {
			return want
		}
		for _, p := range r.outside {
			want = append(want, routeSpec{p.Masked().String(), out.iface, out.gateway})
		}
		return want
	})
	return r
}

// Set makes the set these. It returns how many of the networks have no route of its making: one
// was there already.
func (r *RangeRoutes) Set(outside, inside []netip.Prefix) (kept int, err error) {
	for _, p := range slices.Concat(outside, inside) {
		if !p.Addr().Is4() {
			return 0, fmt.Errorf("netcfg: %v is not an IPv4 network", p)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.outside, r.inside = outside, inside
	taken, err := r.set.lay(r.out)
	return len(taken), err
}

// takes has the routes into the tunnel for these networks be its own: it made them, in another
// run.
func (r *RangeRoutes) takes(inside []netip.Prefix) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range inside {
		if p.Addr().Is4() {
			r.set.mine = append(r.set.mine, routeSpec{prefix: p.Masked().String(), iface: r.set.t.tun})
		}
	}
}

func (r *RangeRoutes) lay(out routeSpec) ([]routeSpec, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.out = out
	return r.set.lay(out)
}

// Len is how many routes it holds.
func (r *RangeRoutes) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.set.mine)
}

// Close takes out every route it made.
func (r *RangeRoutes) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.set.Close()
}
