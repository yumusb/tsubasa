// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"maps"
	"sync"
)

// Hellos is which servers take a look's hello as a browser makes it (crypto.CapTwoKeys), for the
// clients and probes that share it. What a server takes is known from its answer. Before there is
// one it gets what its link says it takes (Config.TwoKeys), or else a hello that every server
// takes and answers at once: so one that no browser makes goes to a server of this build once,
// and with a link of its own never.
type Hellos struct {
	// Save, if set before the first client starts, is given the servers, by address and port,
	// and whether each takes a browser's hello, when that has changed.
	Save func(takes map[string]bool)

	mu    sync.Mutex
	known map[string]hello
	save  sync.Mutex
}

type hello struct {
	takes bool
	left  int // how many of a browser's in a row it has left unanswered
}

// hellosUnanswered is how many hellos in a row a server that takes a browser's leaves unanswered
// before it is taken for one put back to an older release: some two minutes. Until then it is
// away, and whoever watches its address sees nothing else than a browser that asks in vain.
const hellosUnanswered = 20

// Know adds servers, and what each takes.
func (h *Hellos) Know(takes map[string]bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for server, t := range takes {
		h.set(server, hello{takes: t})
	}
}

func (h *Hellos) set(server string, k hello) {
	if h.known == nil {
		h.known = make(map[string]hello)
	}
	h.known[server] = k
}

// Take says whether server takes a browser's hello; link is what its link says.
func (h *Hellos) Take(server string, link bool) bool {
	if h == nil {
		return link
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if k, ok := h.known[server]; ok {
		return k.takes
	}
	return link
}

// answered notes that server answered a hello, and whether it takes a browser's.
func (h *Hellos) answered(server string, takes bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	was, ok := h.known[server]
	if h.set(server, hello{takes: takes}); !ok || takes != was.takes {
		h.changed()
	}
}

// unanswered notes that server left a browser's hello unanswered.
func (h *Hellos) unanswered(server string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := hello{true, h.known[server].left + 1}
	if h.set(server, k); k.left >= hellosUnanswered {
		h.set(server, hello{})
		h.changed()
	}
}

// changed saves the servers, beside whoever is at a handshake. h.mu is held.
func (h *Hellos) changed() {
	if h.Save == nil {
		return
	}
	go func() {
		h.save.Lock()
		defer h.save.Unlock()
		h.mu.Lock()
		known := maps.Clone(h.known)
		h.mu.Unlock()
		takes := make(map[string]bool, len(known))
		for server, k := range known {
			takes[server] = k.takes
		}
		h.Save(takes)
	}()
}
