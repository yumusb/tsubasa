// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/relay"
)

// controlListen opens what -control names: a loopback address and port, or
// unix:PATH, whose file mode says who may use it. Nothing else: the interface
// changes whom the server serves.
func controlListen(addr string) (net.Listener, error) {
	if err := controlAt(addr); err != nil {
		return nil, err
	}
	path, ok := strings.CutPrefix(addr, "unix:")
	if !ok {
		return net.Listen("tcp", addr)
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path) // left by a server that did not get to remove it
	}
	return net.Listen("unix", path)
}

func controlAt(addr string) error {
	if strings.HasPrefix(addr, "unix:") {
		return nil
	}
	if a, err := netip.ParseAddrPort(addr); err != nil || !a.Addr().IsLoopback() {
		return fmt.Errorf("-control %q: a loopback address (127.0.0.1:PORT, [::1]:PORT) or unix:PATH only", addr)
	}
	return nil
}

// control is the server's local control interface (docs/how-it-works.md,
// "Changing clients while the server runs").
type control struct {
	users *relay.Users
	peers func() ([]relay.Peer, error) // the -peers file, read again
	mesh  *relay.Mesh                  // -mesh; nil without
	set   *settings
}

// reload reads the -peers file again and gives the servers its clients.
func (c control) reload() (any, error) {
	peers, err := c.peers()
	if err != nil {
		return nil, err
	}
	res, err := c.users.Reload(peers)
	if err != nil {
		return nil, err
	}
	final := []map[string]any{}
	for _, u := range res.Final {
		final = append(final, map[string]any{"name": u.Name, "bytes_from_client": u.FromClient, "bytes_to_client": u.ToClient})
	}
	return map[string]any{
		"added": orEmpty(res.Added), "changed": orEmpty(res.Changed), "removed": orEmpty(res.Removed),
		"sessions_closed": res.SessionsClosed, "final": final,
	}, nil
}

func (c control) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/reload", func(w http.ResponseWriter, r *http.Request) {
		res, err := c.reload()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("GET /v1/users", func(w http.ResponseWriter, r *http.Request) {
		out := []map[string]any{}
		for _, u := range c.users.Users() {
			out = append(out, map[string]any{"name": u.Name, "sessions": u.Sessions, "flows": u.Flows,
				"bytes_from_client": u.FromClient, "bytes_to_client": u.ToClient, "since": u.Since.UTC().Format(time.RFC3339)})
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("GET /v1/flows", func(w http.ResponseWriter, r *http.Request) {
		out := []map[string]any{}
		for _, f := range c.users.Flows() {
			out = append(out, map[string]any{"user": f.User, "kind": f.Kind, "to": f.To,
				"bytes_from_client": f.FromClient, "bytes_to_client": f.ToClient, "opened": f.Opened.UTC().Format(time.RFC3339)})
		}
		writeJSON(w, http.StatusOK, out)
	})
	if c.set != nil {
		c.set.handle(mux)
	}
	if c.mesh == nil {
		return mux
	}
	mux.HandleFunc("GET /v1/map", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, c.mesh.State().View())
	})
	mux.HandleFunc("POST /v1/map", func(w http.ResponseWriter, r *http.Request) {
		var a mesh.Ask
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&a)
		var out mesh.Answer
		if err == nil {
			out, err = c.mesh.Do(a)
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	return mux
}

// serve answers on ln until ctx ends.
func (c control) serve(ctx context.Context, ln net.Listener) {
	srv := &http.Server{Handler: c.handler(), ReadHeaderTimeout: 5 * time.Second}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("tsubasa-tun: -control: %v", err)
	}
}

// logReload is a reload asked for by a signal, said in the log. If the program or its
// configuration is another by now the server begins anew with that, and what its clients
// have open goes on.
func (c control) logReload() {
	if what := c.set.Changed(); what != "" {
		if err := c.set.Begins(); err != nil {
			log.Printf("tsubasa-tun: %s, and it would not start: this one goes on as it is: %v", what, err)
			return
		}
		c.set.Now(what)
		return
	}
	res, err := c.reload()
	if err != nil {
		log.Printf("tsubasa-tun: the -peers file was not taken: %v", err)
		return
	}
	b, _ := json.Marshal(res)
	log.Printf("tsubasa-tun: the -peers file read again: %s", b)
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
