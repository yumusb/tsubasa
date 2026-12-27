// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/anew"
	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/logs"
	"github.com/AFK-in-RL/tsubasa/relay"
)

// The server seen to from its control interface: what it is set to, the log, and its own
// commands. Another machine of its owner's network asks the same there (relay.Mesh.Keeper).
//
// Set to something else, the server begins anew, in its own place, with the new settings
// on trial (conf.Try). Whoever set them is to reach it again and say that they stay, and
// if nobody has in trialFor it goes back to those before: settings that shut out the one
// who gave them do not last.

// secret are the flags whose value is not said.
var secret = []string{"password", "carry-password", "via-password"}

// notFromAfar are those that make no sense to set on a server that runs.
var notFromAfar = append([]string{"config", "mode", "check", "link", "version", "update", "out"}, secret...)

// theLog is the last of what the program logged.
var theLog = logs.New(1000)

type settings struct {
	*anew.Run
	flags *flag.FlagSet   // as the server has them
	given map[string]bool // those of the command line, which go before the file
	mesh  *relay.Mesh     // nil: the server is no node
}

// setting is one, as GET /v1/settings has it.
type setting struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Default string `json:"default"`
	Usage   string `json:"usage"`
	Bool    bool   `json:"bool,omitempty"`
	// Fixed says why it cannot be set from here, if it cannot.
	Fixed string `json:"fixed,omitempty"`
}

func (s *settings) view() map[string]any {
	all := []setting{}
	s.flags.VisitAll(func(f *flag.Flag) {
		if slices.Contains(notFromAfar, f.Name) || slices.Contains(clientOnlyFlags, f.Name) || slices.Contains(retiredFlags, f.Name) {
			return
		}
		b, _ := f.Value.(interface{ IsBoolFlag() bool })
		v := setting{Name: f.Name, Value: f.Value.String(), Default: f.DefValue, Usage: f.Usage, Bool: b != nil && b.IsBoolFlag()}
		if s.given[f.Name] {
			v.Fixed = "it is given on the command line, which goes before the configuration file"
		}
		all = append(all, v)
	})
	out := map[string]any{"settings": all}
	if s.Path() == "" {
		out["fixed"] = "the server was started without a configuration file (-config)"
	}
	if left, on := s.Trial(); on {
		out["trial_ms"] = left.Milliseconds()
	}
	return out
}

// change tries the settings as the file has them but for these: null, as if it had none.
func (s *settings) change(set map[string]*string) (trial time.Duration, err error) {
	if s.Path() == "" {
		return 0, errors.New("the server was started without a configuration file (-config)")
	}
	b, err := os.ReadFile(s.Path())
	if err != nil {
		return 0, err
	}
	text := string(b)
	for _, name := range slices.Sorted(maps.Keys(set)) {
		value := set[name]
		switch {
		case s.flags.Lookup(name) == nil:
			return 0, fmt.Errorf("there is no setting %q", name)
		case slices.Contains(notFromAfar, name):
			return 0, fmt.Errorf("%q is not set from here", name)
		case s.given[name]:
			return 0, fmt.Errorf("%q is given on the command line, which goes before the configuration file", name)
		case value == nil:
			text = conf.Set(text, name, "", true)
		default:
			text = conf.Set(text, name, *value, false)
		}
	}
	if text == string(b) {
		return 0, errors.New("that is what it is set to")
	}
	// A run of the program itself says whether it would begin with them.
	f, err := os.CreateTemp(filepath.Dir(s.Path()), ".check.*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(text)
	if err = errors.Join(err, f.Close()); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, s.Self(), append(slices.Clone(s.Args()[1:]), "-config", f.Name(), "-check")...).CombinedOutput(); err != nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return 0, fmt.Errorf("the server would not begin with that: %s", strings.ReplaceAll(lines[len(lines)-1], f.Name(), s.Path()))
	}
	return s.Try(text)
}

// goesOut has the clients go out at another machine, now and in the runs to come. It
// shuts nobody out who sees to this one, and needs no trial.
func (s *settings) goesOut(name string) error {
	if s.mesh == nil {
		return errors.New("this server is of no network (-mesh)")
	}
	if name != "" {
		if _, _, err := s.mesh.ByName(name); err != nil {
			return err
		}
	}
	if err := s.mesh.ClientsOut(name); err != nil {
		return errors.Join(err, s.mesh.ClientsOut(s.flags.Lookup("out").Value.String()))
	}
	if err := s.flags.Set("out", name); err != nil || s.Path() == "" || s.given["out"] {
		return err
	}
	b, err := os.ReadFile(s.Path())
	if err != nil {
		return err
	}
	return conf.Replace(s.Path(), []byte(conf.Set(string(b), "out", name, name == "")), 0o600)
}

func (s *settings) handle(mux *http.ServeMux) {
	s.Handle(mux, func(v map[string]any) {
		if s.mesh != nil {
			v["out"], v["out_is_there"] = s.mesh.ClientsWay()
		}
	})
	mux.HandleFunc("GET /v1/settings", func(w http.ResponseWriter, r *http.Request) { anew.Say(w, s.view(), nil) })
	mux.HandleFunc("POST /v1/settings", func(w http.ResponseWriter, r *http.Request) {
		var set map[string]*string
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&set)
		trial := time.Duration(0)
		if err == nil {
			trial, err = s.change(set)
		}
		anew.Say(w, map[string]any{"trial_ms": trial.Milliseconds()}, err)
	})
	mux.HandleFunc("POST /v1/out", func(w http.ResponseWriter, r *http.Request) {
		var ask struct {
			Out string `json:"out"`
		}
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&ask)
		if err == nil {
			err = s.goesOut(ask.Out)
		}
		anew.Say(w, map[string]any{}, err)
	})
	mux.Handle("GET /v1/logs", theLog)
	mux.HandleFunc("POST /v1/run", func(w http.ResponseWriter, r *http.Request) {
		var ask struct {
			Args []string `json:"args"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&ask); err != nil {
			anew.Say(w, nil, err)
			return
		}
		runSelf(w, r, s.Self(), s.withOwn(ask.Args))
	})
}

// withOwn is a command as it is run: a link is of this server, unless another's
// configuration is named, and so is made with what this one was started with.
func (s *settings) withOwn(args []string) []string {
	names := func(flag string) bool {
		return slices.ContainsFunc(args, func(a string) bool {
			name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
			return strings.HasPrefix(a, "-") && name == flag
		})
	}
	if names("link") && !names("config") {
		return append(slices.Clone(s.Args()[1:]), args...)
	}
	return args
}

// runSelf runs this very program with the arguments given, and no other program and no
// shell, for as long as whoever asked is there. What it says goes as it says it, and at
// the end how it ended.
func runSelf(w http.ResponseWriter, r *http.Request, self string, args []string) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	out := flushed{w, http.NewResponseController(w)}
	log.Printf("tsubasa-tun: a command from afar: %s", strings.Join(hidden(args), " "))
	cmd := exec.CommandContext(r.Context(), self, args...)
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, out, 2*time.Second
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	err := cmd.Run()
	if err == nil {
		err = errors.New("exit status 0")
	}
	fmt.Fprintf(out, "[%v]\n", err)
}

// hidden is a command line without its passwords.
func hidden(args []string) []string {
	args = slices.Clone(args)
	for i, a := range args {
		name, _, with := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "-") || !slices.Contains(secret, name) {
			continue
		}
		if with {
			args[i] = "-" + name + "=..."
		} else if i+1 < len(args) {
			args[i+1] = "..."
		}
	}
	return args
}

type flushed struct {
	io.Writer
	c *http.ResponseController
}

func (f flushed) Write(p []byte) (int, error) {
	n, err := f.Writer.Write(p)
	return n, errors.Join(err, f.c.Flush())
}
