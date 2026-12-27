// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package logs keeps the last lines of a program's log, for who asks for them.
package logs

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/news"
)

// Line is one line that was logged, numbered from 1 in the order written.
type Line struct {
	N    uint64 `json:"n"`
	Text string `json:"text"`
}

// Ring keeps the last lines written to it. It is an io.Writer for the log package,
// beside stderr.
type Ring struct {
	mu    sync.Mutex
	max   int
	lines []Line    // oldest first
	last  uint64    // number of the newest line; 0 before any
	part  []byte    // a line not ended yet
	news  news.News // a line was added
}

// maxLine bounds one kept line; a longer one is cut.
const maxLine = 4096

// New is a ring of so many lines.
func New(max int) *Ring { return &Ring{max: max} }

func (r *Ring) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rest := p
	for {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			break
		}
		r.add(append(r.part, rest[:i]...))
		r.part = r.part[:0]
		rest = rest[i+1:]
	}
	if room := maxLine - len(r.part); room > 0 {
		if len(rest) > room {
			rest = rest[:room]
		}
		r.part = append(r.part, rest...)
	}
	return len(p), nil
}

func (r *Ring) add(line []byte) {
	line = bytes.TrimRight(line, "\r")
	if len(line) > maxLine {
		line = line[:maxLine]
	}
	r.last++
	r.lines = append(r.lines, Line{N: r.last, Text: string(line)})
	r.news.Tell()
	if over := len(r.lines) - r.max; over > 0 {
		r.lines = append(r.lines[:0], r.lines[over:]...)
	}
}

// After returns the kept lines numbered above n, and the number of the newest
// line there is. A caller that passes back what it was last given reads on
// from there. An n beyond the newest line is from another run of the program,
// whose numbers mean nothing here: it gets everything.
func (r *Ring) After(n uint64) (lines []Line, last uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n > r.last {
		n = 0
	}
	lines = []Line{}
	for _, l := range r.lines {
		if l.N > n {
			lines = append(lines, l)
		}
	}
	return lines, r.last
}

// ServeHTTP answers GET ?after=N with {"last": M, "lines": [{"n", "text"}]}. Asked with
// wait= as well, it answers once there are lines after N.
func (ring *Ring) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var after uint64
	if v := r.URL.Query().Get("after"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			http.Error(w, "after must be a line number", http.StatusBadRequest)
			return
		}
		after = n
	}
	next := ring.news.Next()
	lines, last := ring.After(after)
	if last == after && r.URL.Query().Has("wait") {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{}) // it may be long
		select {
		case <-r.Context().Done():
			return
		case <-next:
		}
		lines, last = ring.After(after)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{"last": last, "lines": lines})
}
