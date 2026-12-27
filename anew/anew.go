// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package anew has a program begin again in its own place, so that whoever started it
// does not see it end; and try settings so, that nobody is shut out by (conf.Try), and a
// newer release of itself (Update).
//
// What a program is given from afar is on trial. It begins again with that, and whoever
// gave it is to reach the program once more and say that it stays. If nobody has in the
// time there is for that, or the program does not get as far as to be reached, it begins
// again with what it had.
package anew

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/internal/update"
	"github.com/AFK-in-RL/tsubasa/version"
)

// trialFor is how long that is.
const trialFor = time.Minute

// Trial, in its environment, tells a run that it is begun to try what it finds, and until
// when, as a time in seconds. One begun without it goes back to what was before.
const Trial = "TSUBASA_TRIAL"

// Starts, where it is set, starts the program at path with env, once this run has ended:
// that is for what looks after the program, as Windows does after its services.
var Starts func(path string, env []string) error

// Run is this run of the program.
type Run struct {
	// Check are the flags that have the program say whether it would begin with its
	// configuration as it is, and end; nil if it has none.
	Check []string

	program string
	path    string // its configuration's; "" without
	self    string // the program's own file, whatever has taken its place since
	files   update.Files
	args    []string
	began   time.Time

	mu     sync.Mutex
	ctx    context.Context // ends with the run
	stop   func()          // has it end
	until  time.Time       // it is on trial until then; zero: it is not
	timer  *time.Timer
	again  bool   // begin again at the end (Over)
	trying string // Trial's value then

	getting sync.Mutex // held while a release is got (Update)

	left *left // what this run has of the one before (Left), or leaves the next (Leave)
	keep []*os.File

	file os.FileInfo // its own, and
	text []byte      // its configuration, as they were when it began (Changed)
}

// this is the run, for Fatalf.
var this *Run

// Begin is at the start of a program, before it reads its configuration, at path.
func Begin(program, path string) *Run {
	r := &Run{program: program, path: path, args: os.Args, began: time.Now(), ctx: context.Background(), stop: func() {}}
	r.self, _ = os.Executable()
	r.file, _ = os.Stat(r.self)
	r.files = update.Of(r.self)
	r.finds()
	n, err := strconv.ParseInt(os.Getenv(Trial), 10, 64)
	_ = os.Unsetenv(Trial) // what this run starts is not on trial
	switch {
	case err == nil && r.tried():
		r.until = time.Unix(n, 0)
		log.Printf("%s: on trial for %v", program, time.Until(r.until).Round(time.Second))
		r.timer = time.AfterFunc(time.Until(r.until), func() {
			if _, on := r.Trial(); on {
				r.back()
				r.Now("nobody has said that it stays as it is")
			}
		})
	case r.back():
		r.replace()
		os.Exit(1)
	default:
		r.files.Clean()
	}
	if path != "" {
		r.text, _ = os.ReadFile(path)
	}
	this = r
	return r
}

// tried says whether what was before is still there, for something to be on trial.
func (r *Run) tried() bool { return r.path != "" && conf.Trying(r.path) || r.files.Trying() }

// back puts back what was before, where something is on trial. It says whether the program
// at Self is another than this then.
func (r *Run) back() (program bool) {
	settings, err := false, error(nil)
	if r.path != "" {
		settings, err = conf.Back(r.path)
	}
	program, failed := r.files.Back()
	if err = errors.Join(err, failed); settings || program || err != nil {
		log.Printf("%s: it was on trial, and goes back to what was before (%v)", r.program, err)
	}
	return program && failed == nil
}

// Changed says what there is another of by now than this run began with, "" if nothing: its
// program, or its configuration.
func (r *Run) Changed() string {
	if is, err := os.Stat(r.self); err == nil && r.file != nil && !(os.SameFile(is, r.file) && is.ModTime().Equal(r.file.ModTime()) && is.Size() == r.file.Size()) {
		return "there is another " + r.self
	}
	if text, err := os.ReadFile(r.path); err == nil && r.path != "" && !bytes.Equal(text, r.text) {
		return r.path + " is another"
	}
	return ""
}

// Begins says whether the program would begin now: nil, or what it says of that (Check).
func (r *Run) Begins() error { return r.begins(r.self) }

func (r *Run) begins(program string) error {
	if r.Check == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, program, append(slices.Clone(r.args[1:]), r.Check...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// Stops says what ends the run, which may be to end already: ctx, by stop, or by a signal
// (signal.NotifyContext).
func (r *Run) Stops(ctx context.Context, stop func()) {
	r.mu.Lock()
	r.ctx, r.stop = ctx, stop
	again := r.again
	r.mu.Unlock()
	if again {
		stop()
	}
}

// Path is the configuration's, "" without; Self the program's own file.
func (r *Run) Path() string   { return r.path }
func (r *Run) Self() string   { return r.self }
func (r *Run) Args() []string { return r.args }

// Trial is how long it is still on trial, if it is.
func (r *Run) Trial() (left time.Duration, on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return max(time.Until(r.until), 0), !r.until.IsZero()
}

// Try has the program begin again, soon, with text for its configuration, on trial. It
// says for how long.
func (r *Run) Try(text string) (time.Duration, error) {
	return r.tries("the settings are others", func() error { return conf.Try(r.path, text) })
}

// tries has the program begin again, soon, with what put puts there, on trial.
func (r *Run) tries(why string, put func() error) (time.Duration, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.until.IsZero() || r.trying != "" {
		return 0, errors.New("what was set last is still on trial")
	}
	if err := put(); err != nil {
		return 0, err
	}
	r.trying = strconv.FormatInt(time.Now().Add(trialFor).Unix(), 10)
	r.Soon(why)
	return trialFor, nil
}

// Keep has what is on trial stay.
func (r *Run) Keep() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.until.IsZero() {
		return nil
	}
	if !r.tried() {
		return errors.New("it has gone back to what was before")
	}
	if r.path != "" {
		if err := conf.Keep(r.path); err != nil {
			return err
		}
	}
	if err := r.files.Keep(); err != nil {
		return err
	}
	r.until = time.Time{}
	r.timer.Stop()
	log.Printf("%s: it stays as it is", r.program)
	return nil
}

// Soon has the program begin again, once the answer to who asked is on its way.
func (r *Run) Soon(why string) { time.AfterFunc(500*time.Millisecond, func() { r.Now(why) }) }

// Now has it do so at once: what it is stopped by leaves what is to go on (Leave).
func (r *Run) Now(why string) {
	r.mu.Lock()
	already, stop := r.again, r.stop
	r.again = true
	r.mu.Unlock()
	if already {
		return
	}
	log.Printf("%s: beginning anew: %s", r.program, why)
	stop()
}

// Over is at the end, when all that the program had is let go: if it is to begin again it
// does so here, and does not return, unless something else starts it (Starts). If a signal
// came meanwhile it is not to.
func (r *Run) Over() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if why := context.Cause(r.ctx); r.again && (why == nil || why == context.Canceled) {
		r.replace()
	}
}

func (r *Run) replace() {
	with := os.Environ()
	if r.trying != "" {
		with = append(with, Trial+"="+r.trying)
	}
	if l := r.left; l != nil {
		l.passes(true)
		with = append(with, leaves+"="+strconv.Itoa(int(l.file.Fd())))
	}
	start := func() error { return replaceSelf(r.self, r.args, with) }
	if Starts != nil {
		start = func() error { return Starts(r.self, with) }
	}
	if err := start(); err != nil {
		log.Fatalf("%s: beginning anew: %v", r.program, err)
	}
}

// Fatalf is log.Fatalf, but for a run that is on trial: that begins again with what was
// before.
func Fatalf(format string, a ...any) {
	if r := this; r != nil {
		if _, on := r.Trial(); on {
			log.Printf(format, a...)
			r.back()
			r.trying = ""
			r.replace()
		}
	}
	log.Fatalf(format, a...)
}

// Handle has a control interface answer what is asked of a program that is somewhere
// else: what it is (GET /v1/about, with what more adds), which its newest release is and
// that it is to become that (GET and POST /v1/update), that it stays as it is on trial
// (POST /v1/settings/keep), and that it is to begin again (POST /v1/restart).
func (r *Run) Handle(mux *http.ServeMux, more func(about map[string]any)) {
	mux.HandleFunc("GET /v1/about", func(w http.ResponseWriter, _ *http.Request) {
		_, on := r.Trial()
		v := map[string]any{"program": r.program, "version": version.Version, "system": runtime.GOOS + "/" + runtime.GOARCH,
			"began": r.began.UTC().Format(time.RFC3339Nano), "on_trial": on}
		if more != nil {
			more(v)
		}
		Say(w, v, nil)
	})
	mux.HandleFunc("GET /v1/update", func(w http.ResponseWriter, q *http.Request) {
		release, err := update.Newest(q.Context(), r.program)
		Say(w, map[string]any{"release": release, "newer": update.Newer(release, version.Version)}, err)
	})
	mux.HandleFunc("POST /v1/update", func(w http.ResponseWriter, q *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{}) // it may be long
		release, trial, err := r.Update(q.Context())
		Say(w, map[string]any{"release": release, "trial_ms": trial.Milliseconds()}, err)
	})
	mux.HandleFunc("POST /v1/settings/keep", func(w http.ResponseWriter, _ *http.Request) { Say(w, map[string]any{}, r.Keep()) })
	mux.HandleFunc("POST /v1/restart", func(w http.ResponseWriter, _ *http.Request) {
		err := r.Begins()
		if err == nil {
			r.Soon("asked to")
		}
		Say(w, map[string]any{}, err)
	})
}

// Say answers with v, or with what is wrong.
func Say(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		v = map[string]string{"error": fmt.Sprint(err)}
	}
	_ = json.NewEncoder(w).Encode(v)
}
