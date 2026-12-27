// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package conf

import (
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

// Set returns text, a configuration, with a root key of one value set to value, in its
// place if it is there, and the rest as it stands, comments and all; without is it
// without the key.
func Set(text, key, value string, without bool) string {
	line := key + " = " + strconv.Quote(value)
	if _, err := strconv.ParseFloat(value, 64); err == nil || value == "true" || value == "false" {
		line = key + " = " + value
	}
	lines := strings.Split(text, "\n")
	at := len(lines) // where the first table begins
	for i, l := range lines {
		bare := strings.TrimSpace(stripComment(l))
		if strings.HasPrefix(bare, "[") {
			at = i
			break
		}
		name, _, is := strings.Cut(bare, "=")
		if !is || strings.TrimSpace(name) != key {
			continue
		}
		if without {
			return strings.Join(append(lines[:i:i], lines[i+1:]...), "\n")
		}
		if said := l[len(strings.TrimRight(stripComment(l), " \t")):]; strings.TrimSpace(said) != "" {
			line += "  " + strings.TrimSpace(said)
		}
		lines[i] = line
		return strings.Join(lines, "\n")
	}
	if without {
		return text
	}
	for at > 0 && strings.TrimSpace(lines[at-1]) == "" {
		at--
	}
	rest := lines[at:]
	if len(rest) == 0 || strings.TrimSpace(rest[0]) != "" {
		rest = append([]string{""}, rest...)
	}
	return strings.Join(append(append(lines[:at:at], line), rest...), "\n")
}

// Settings on trial.
//
// A program that takes its settings from afar may be given some with which nobody
// reaches it any more. So what is given is tried: the file it takes the place of stays
// beside it until somebody has reached the program with the new one, and says that it is
// to stay (Keep). While the old one is there nothing is settled, and nothing else says
// so. A run that finds it, and was not begun to try the new one, puts it back (Back):
// one that ended for whatever reason, a wrong setting or the power gone, begins again
// with what it had.

const before = ".before"

// Try puts text in the place of the file at path, which stays beside it.
func Try(path, text string) error {
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path + before); err == nil {
		return errors.New("what was set last is still on trial")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	return errors.Join(Replace(path+before, old, fi.Mode().Perm()), Replace(path, []byte(text), fi.Mode().Perm()))
}

// Trying says whether the file at path is on trial.
func Trying(path string) bool {
	_, err := os.Stat(path + before)
	return err == nil
}

// Keep has the file at path stay.
func Keep(path string) error {
	if err := os.Remove(path + before); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Back puts back the file that the one at path took the place of, if that is on trial.
func Back(path string) (was bool, err error) {
	switch err := os.Rename(path+before, path); {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return err == nil, err
	}
}
