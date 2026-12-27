// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// routeJournal is a file that names the routes a run has added, written before
// they are added and removed when they have been taken out again. A run that is
// killed, crashes or loses power takes nothing out: the routes through its tunnel
// interface go with the interface, but the ones that keep traffic off the tunnel
// -- some 8800 of them for a split tunnel -- point at the physical gateway and
// stay, and the next run, finding them there, would take them for someone else's
// and leave them for good. With the journal the next run knows them for its own
// and removes them first.
//
// The routes are in the active store and do not outlive a boot, so neither does
// a journal: one written under another boot is ignored.
type routeJournal struct {
	Path string
	Boot int64 // when this system booted, Unix seconds
}

type journalFile struct {
	Boot   int64       `json:"boot"`
	Routes [][3]string `json:"routes"` // prefix, interface, gateway
}

// bootSlack is how far two readings of the same boot's time may differ: on
// Windows it is computed from the uptime.
const bootSlack = 90

// load returns the routes of a journal left under this boot, if there is one.
func (j *routeJournal) load() ([]routeSpec, bool) {
	b, err := os.ReadFile(j.Path)
	if err != nil {
		return nil, false
	}
	var f journalFile
	if json.Unmarshal(b, &f) != nil {
		return nil, false
	}
	if d := f.Boot - j.Boot; d > bootSlack || d < -bootSlack {
		return nil, false
	}
	routes := make([]routeSpec, 0, len(f.Routes))
	for _, r := range f.Routes {
		routes = append(routes, routeSpec{r[0], r[1], r[2]})
	}
	return routes, true
}

// save records routes as this run's, replacing the file in one step.
func (j *routeJournal) save(routes []routeSpec) error {
	f := journalFile{Boot: j.Boot, Routes: make([][3]string, 0, len(routes))}
	for _, r := range routes {
		f.Routes = append(f.Routes, [3]string{r.prefix, r.iface, r.gateway})
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(j.Path), 0o700); err != nil {
		return err
	}
	tmp := j.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, j.Path)
}

func (j *routeJournal) clear() { _ = os.Remove(j.Path) }

// journal is the journal of one kind of the tunnel's routes, nil where there can be none.
func (t *routeTable) journal(kind string) *routeJournal {
	if t.dir == "" {
		return nil
	}
	return &routeJournal{Path: filepath.Join(t.dir, kind+"-"+journalName(t.name)+".json"), Boot: t.boot}
}

// journalName is tun as a file name: the characters an interface name may hold
// that a file name may not become underscores.
func journalName(tun string) string {
	b := []byte(tun)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.':
		default:
			b[i] = '_'
		}
	}
	return string(b)
}
