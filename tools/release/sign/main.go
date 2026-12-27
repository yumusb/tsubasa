// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command sign puts the author's signature beside the lists of a release's sums, as
// FILE.sig: a program that is to become that release looks for it (internal/update).
//
//	go run ./tools/release/sign FILE...
//	go run ./tools/release/sign -new
//
// The key is in the file that -key names, which is not kept with the source. -new makes
// one, where there is none, and prints its public half, for internal/update to have.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/AFK-in-RL/tsubasa/internal/update"
)

func main() {
	home, _ := os.UserHomeDir()
	path := flag.String("key", filepath.Join(home, ".tsubasa", "release.key"), "the file with the private key")
	first := flag.Bool("new", false, "make the key")
	flag.Parse()
	err := errors.New("name the files to sign, or -new")
	switch {
	case *first && flag.NArg() == 0:
		err = generate(*path)
	case !*first && flag.NArg() > 0:
		err = sign(*path, flag.Args())
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "sign: %v\n", err)
		os.Exit(1)
	}
}

func generate(path string) error {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(f, base64.StdEncoding.EncodeToString(key.Seed()))
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(public))
	return nil
}

func sign(path string, files []string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("%s holds no key", path)
	}
	key := ed25519.NewKeyFromSeed(seed)
	for _, name := range files {
		text, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		signature := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, text)) + "\n")
		if err := update.Signed(text, signature); err != nil { // by the key that the programs have
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := os.WriteFile(name+".sig", signature, 0o644); err != nil {
			return err
		}
	}
	return nil
}
