// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !unix

package anew

import (
	"os"
	"os/exec"
)

// replaceSelf starts the program at path, and ends this one.
func replaceSelf(path string, args, env []string) error {
	cmd := exec.Command(path, args[1:]...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}
