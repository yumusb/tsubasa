// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package update

import (
	"cmp"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// Files are a program and, where its panel is there, that.
//
// Those of a newer release are put into the folder NAME.new, and then in the place of those
// that stand there, which go into NAME.before (Take). While the old program is there
// nothing is settled: they stay (Keep), or those before come back (Back). So the program is
// the first to go there, the last to come back, and the first to be done away with: what
// ends in the middle is made good by the next run.
type Files struct {
	root string // the folder they are in, as in the archive of a release
	own  string // the program, from there
	name string
	kind kind
}

type kind int

const (
	alone       kind = iota
	beside           // its panel is beside it, on Windows
	application      // it is in one with its panel, on a Mac
)

// Of are those of the program at self.
func Of(self string) Files {
	if app, own, is := strings.Cut(filepath.ToSlash(self), ".app/Contents/"); is {
		app = filepath.FromSlash(app + ".app")
		return Files{app, filepath.Join("Contents", filepath.FromSlash(own)), app, application}
	}
	f := Files{filepath.Dir(self), filepath.Base(self), self, alone}
	if _, err := os.Stat(filepath.Join(f.root, "yamabiko_gui.exe")); err == nil {
		f.kind = beside
	}
	return f
}

func (f Files) next() string   { return f.name + ".new" }
func (f Files) before() string { return f.name + ".before" }

// Next is the program that is to take the place of this one.
func (f Files) Next() string { return filepath.Join(f.next(), f.own) }

// Trying says whether they are on trial.
func (f Files) Trying() bool {
	_, err := os.Stat(filepath.Join(f.before(), f.own))
	return err == nil
}

// Take puts those that Get has got where the program is.
func (f Files) Take() error {
	if err := os.RemoveAll(f.before()); err != nil {
		return err
	}
	err := f.move(f.next(), f.before(), -1)
	if err != nil {
		_, back := f.Back()
		err = errors.Join(err, back)
	}
	return err
}

// Back puts those before back, if these are on trial.
func (f Files) Back() (was bool, err error) {
	if !f.Trying() {
		return false, nil
	}
	return true, f.move(f.before(), f.next(), 1)
}

// Keep has them stay. The old program may run still, and be who says so (-update): Windows
// has such a one moved, and not done away with.
func (f Files) Keep() error {
	old := filepath.Join(f.before(), f.own)
	if err := os.Rename(old, old+".was"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f.Clean()
	return nil
}

// Clean takes away what is left of those that are settled. What a panel that still runs has
// open stays until the next time.
func (f Files) Clean() {
	_ = os.RemoveAll(f.next())
	_ = os.RemoveAll(f.before())
}

// move puts the files of one folder in the place of those that stand there, and those into
// the other: the program as the first of them (-1), or the last (1).
func (f Files) move(from, to string, own int) error {
	var files []string
	if err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			p, err = filepath.Rel(from, p)
			files = append(files, p)
		}
		return err
	}); err != nil {
		return err
	}
	order := func(name string) int {
		if name == f.own {
			return own
		}
		return 0
	}
	slices.SortStableFunc(files, func(a, b string) int { return cmp.Compare(order(a), order(b)) })
	for _, name := range files {
		stands, away := filepath.Join(f.root, name), filepath.Join(to, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(stands), 0o755), os.MkdirAll(filepath.Dir(away), 0o755)); err != nil {
			return err
		}
		// By a link there is a program at every moment. Windows does not replace one that
		// runs, and lets it be moved.
		if runtime.GOOS == "windows" || os.Link(stands, away) != nil {
			if err := os.Rename(stands, away); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		if err := os.Rename(filepath.Join(from, name), stands); err != nil {
			return err
		}
	}
	return os.RemoveAll(from)
}
