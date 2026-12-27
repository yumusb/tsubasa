// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package update gets the newest release of a program, to take the place of the one that
// runs (anew.Run.Update).
//
// A release is what the author has signed: the list of its archives' sums, with the key
// whose public half is in here. Where it was got from and who asked for it make no
// difference.
package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// from is where the releases are, those of a program under the name of what it is of.
var from = "https://github.com/AFK-in-RL/"

// author is the public half of the key that releases are signed with, in base64.
var author = "7tXwC482GPdghpxmsA3+QikhSb1YNlTJG3cONZZF/pc="

const (
	mostOfList    = 64 << 10
	mostOfArchive = 256 << 20
	mostOfTime    = 15 * time.Minute
)

// set is what a program comes in: tsubasa-tun is of tsubasa.
func set(program string) string {
	of, _, _ := strings.Cut(program, "-")
	return of
}

var numbered = regexp.MustCompile(`^(\d+)\.(\d+)`)

// Newer says whether a release is newer than a version, and the two can speak with one
// another, as those of ten generations do. Nothing is newer than a build with no number.
func Newer(release, than string) bool {
	a, b := numbered.FindStringSubmatch(release), numbered.FindStringSubmatch(than)
	if a == nil || b == nil {
		return false
	}
	n := func(s string) int { v, _ := strconv.Atoi(s); return v }
	return n(a[1])/10 == n(b[1])/10 && (n(a[1]) > n(b[1]) || n(a[1]) == n(b[1]) && n(a[2]) > n(b[2]))
}

// Newest is the number of a program's newest release.
func Newest(ctx context.Context, program string) (string, error) {
	c := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	at := from + set(program) + "/releases/latest" // which leads on to that of the release
	q, err := http.NewRequestWithContext(ctx, http.MethodHead, at, nil)
	if err != nil {
		return "", err
	}
	got, err := c.Do(q)
	if err != nil {
		return "", err
	}
	_ = got.Body.Close()
	release, _ := strings.CutPrefix(path.Base(got.Header.Get("Location")), "v")
	if !numbered.MatchString(release) {
		return "", fmt.Errorf("%s names no release (%s)", at, got.Status)
	}
	return release, nil
}

func open(ctx context.Context, address string) (io.ReadCloser, error) {
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	got, err := http.DefaultClient.Do(q)
	if err != nil {
		return nil, err
	}
	switch got.StatusCode {
	case http.StatusOK:
		return got.Body, nil
	case http.StatusNotFound:
		err = fmt.Errorf("%s: %w", address, fs.ErrNotExist)
	default:
		err = fmt.Errorf("%s: %s", address, got.Status)
	}
	_ = got.Body.Close()
	return nil, err
}

func read(ctx context.Context, address string) ([]byte, error) {
	r, err := open(ctx, address)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, mostOfList))
}

// Signed says whether the author has signed text.
func Signed(text, signature []byte) error {
	key, err := base64.StdEncoding.DecodeString(author)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("this build has no key to know the author's releases by")
	}
	s, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(signature)))
	if err != nil || !ed25519.Verify(key, text, s) {
		return errors.New("it is not signed by the author")
	}
	return nil
}

// Get gets those files of a release of a program that are to take the place of these.
func (f Files) Get(ctx context.Context, program, release string) (err error) {
	ctx, cancel := context.WithTimeout(ctx, mostOfTime)
	defer cancel()
	at := from + set(program) + "/releases/download/v" + release + "/"
	sums := at + "SHA256SUMS-" + release
	list, err := read(ctx, sums)
	if err != nil {
		return err
	}
	signature, err := read(ctx, sums+".sig")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := Signed(list, signature); err != nil {
		return fmt.Errorf("release %s: %w", release, err)
	}
	system := runtime.GOOS + "-" + runtime.GOARCH + "."
	if f.kind == application {
		system = "macos-panel."
	}
	archive, sum := "", ""
	for line := range strings.Lines(string(list)) {
		if l := strings.Fields(line); len(l) == 2 && strings.HasPrefix(l[1], "*"+set(program)+"-"+release+"-"+system) {
			archive, sum = l[1][1:], l[0]
		}
	}
	if archive == "" { // the names have the release's number: a list of another has none of them
		return fmt.Errorf("release %s has nothing for %s/%s", release, runtime.GOOS, runtime.GOARCH)
	}
	if err := errors.Join(os.RemoveAll(f.next()), os.Mkdir(f.next(), 0o755)); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(f.next())
		}
	}()
	file := filepath.Join(f.next(), ".archive")
	if err := fetch(ctx, at+archive, file, sum); err != nil {
		return err
	}
	if err := unpack(file, func(name string, mode fs.FileMode, r io.Reader) error { return f.takes(program, name, mode, r) }); err != nil {
		return fmt.Errorf("%s: %w", archive, err)
	}
	if err := os.Remove(file); err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, f.Next(), "-version").CombinedOutput()
	if err != nil || !strings.HasPrefix(string(out), program+" "+release+" ") {
		return fmt.Errorf("the %s of release %s says of itself %q (%v)", program, release, bytes.TrimSpace(out), err)
	}
	return nil
}

// takes puts a file of the archive into the folder of the next, if it is one that is wanted
// here and is not here as it is.
func (f Files) takes(program, name string, mode fs.FileMode, r io.Reader) error {
	_, name, _ = strings.Cut(name, "/") // all of them are in one folder
	local := filepath.FromSlash(name)
	if !filepath.IsLocal(local) {
		return nil
	}
	if name == program || name == program+".exe" {
		return write(f.Next(), r) // which may have another name here
	}
	stands, err := os.ReadFile(filepath.Join(f.root, local))
	is, library := err == nil, path.Ext(name) == ".dll"
	if f.kind == alone && !(is && library) || f.kind == beside && !(is || library || strings.HasPrefix(name, "data/")) {
		return nil
	}
	b, err := io.ReadAll(r)
	switch {
	case err != nil || bytes.Equal(b, stands) && stands != nil:
		return err
	case mode&fs.ModeSymlink != 0:
		if _, err := os.Lstat(filepath.Join(f.root, local)); err == nil {
			return nil
		}
		return errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(f.next(), local)), 0o755), os.Symlink(string(b), filepath.Join(f.next(), local)))
	}
	return write(filepath.Join(f.next(), local), bytes.NewReader(b))
}

// fetch gets what is at an address into a file, if it has this sum.
func fetch(ctx context.Context, address, file, sum string) error {
	r, err := open(ctx, address)
	if err != nil {
		return err
	}
	defer r.Close()
	h := sha256.New()
	if err := write(file, io.TeeReader(io.LimitReader(r, mostOfArchive), h)); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		return fmt.Errorf("%s has the sum %s, and the author has signed %s", address, got, sum)
	}
	return nil
}

func write(file string, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	return errors.Join(err, f.Sync(), f.Close())
}

// unpack gives each file of an archive to take, by its name there.
func unpack(archive string, take func(name string, mode fs.FileMode, r io.Reader) error) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	if z, err := gzip.NewReader(f); err == nil {
		for t := tar.NewReader(z); ; {
			h, err := t.Next()
			if err == io.EOF {
				return nil
			}
			if err == nil && h.Typeflag == tar.TypeReg {
				err = take(h.Name, h.FileInfo().Mode(), t)
			}
			if err != nil {
				return err
			}
		}
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	z, err := zip.NewReader(f, fi.Size())
	if err != nil {
		return err
	}
	for _, e := range z.File {
		if e.Mode().IsDir() {
			continue
		}
		r, err := e.Open()
		if err != nil {
			return err
		}
		if err := errors.Join(take(e.Name, e.Mode(), r), r.Close()); err != nil {
			return err
		}
	}
	return nil
}
