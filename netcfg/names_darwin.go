// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build darwin

package netcfg

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
)

// resolverDir is where resolver(5) has a file for each domain with resolvers of its
// own.
const resolverDir = "/etc/resolver"

// SetNames has the system ask server for the names under suffix, and for no others, and
// try a name without a dot with it; the zero server undoes it. The second is a file of
// its own, for a domain that nobody asks for.
func SetNames(_, suffix string, server netip.Addr) error {
	said, search := "", ""
	if server.IsValid() {
		said, search = "nameserver "+server.String()+"\n", "search "+suffix+"\n"
	}
	return errors.Join(resolverFile(suffix, said), resolverFile("search."+suffix, search))
}

// resolverFile writes one of them, or with nothing to say takes it out. It outlives a run
// that is killed, and the next takes it for its own by its first line.
func resolverFile(name, said string) error {
	const ours = "# yamabiko\n"
	path := filepath.Join(resolverDir, name)
	had, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if said == "" {
			return nil
		}
	} else if err != nil {
		return err
	} else if !bytes.HasPrefix(had, []byte(ours)) {
		if said == "" {
			return nil
		}
		return fmt.Errorf("netcfg: %s is somebody else's", path)
	}
	if said == "" {
		return os.Remove(path)
	}
	if err := os.MkdirAll(resolverDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(ours+said), 0o644)
}
