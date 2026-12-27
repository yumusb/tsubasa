// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package anew

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/update"
	"github.com/AFK-in-RL/tsubasa/version"
)

// newer gets the newest release of a program, if it is newer than this one.
func newer(ctx context.Context, program string, f update.Files) (release string, err error) {
	if release, err = update.Newest(ctx, program); err != nil || !update.Newer(release, version.Version) {
		return "", err
	}
	return release, f.Get(ctx, program, release)
}

// Update has the program begin again, soon, as its newest release, on trial. It says which
// that is, and for how long; "" if this is the newest.
func (r *Run) Update(ctx context.Context) (release string, trial time.Duration, err error) {
	if !r.getting.TryLock() {
		return "", 0, errors.New("it is being updated")
	}
	defer r.getting.Unlock()
	if release, err = newer(ctx, r.program, r.files); err != nil || release == "" {
		return "", 0, err
	}
	if err := r.begins(r.files.Next()); err != nil {
		return "", 0, err
	}
	trial, err = r.tries("it is release "+release+" now", r.files.Take)
	return release, trial, err
}

// Updated is what a program does that is started with -update: it puts its newest release in
// its own place, and says so. What runs goes on until it begins again.
func Updated(program string) {
	self, err := os.Executable()
	f, release := update.Of(self), ""
	if err == nil {
		release, err = newer(context.Background(), program, f)
	}
	switch {
	case err == nil && release == "":
		fmt.Printf("%s %s is the newest\n", program, version.Version)
		return
	case err == nil:
		err = f.Take()
	}
	if err == nil {
		err = f.Keep()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: -update: %v\n", program, err)
		os.Exit(1)
	}
	fmt.Printf("%s is now %s %s, and was %s; what runs goes on as it was until it begins again\n", self, program, release, version.Version)
}
