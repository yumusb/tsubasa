// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build unix

package anew

import "syscall"

// replaceSelf has the program at path take this process's place: to whoever started it,
// it has not ended.
func replaceSelf(path string, args, env []string) error { return syscall.Exec(path, args, env) }
