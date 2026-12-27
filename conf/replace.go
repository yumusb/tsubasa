// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package conf

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Replace replaces path with data without exposing a truncated or
// partially-written configuration to a concurrent reader or a process crash.
// The temporary file is created in the destination directory so Rename remains
// an atomic same-filesystem operation.
func Replace(path string, data []byte, perm fs.FileMode) (err error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	f, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary config: %w", err)
	}
	tmp := f.Name()
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(perm); err != nil {
		return fmt.Errorf("secure temporary config: %w", err)
	}
	keepOwner(f, path)
	if _, err = f.Write(data); err != nil {
		return fmt.Errorf("write temporary config: %w", err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("sync temporary config: %w", err)
	}
	if err = f.Close(); err != nil {
		closed = true
		return fmt.Errorf("close temporary config: %w", err)
	}
	closed = true
	if err = os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace config: %w", err)
	}
	if err = syncDir(dir); err != nil {
		return fmt.Errorf("sync config directory: %w", err)
	}
	return nil
}
