// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package command runs the system's own tools, by which routes, rules and resolvers are set.
package command

import (
	"errors"
	"os/exec"
	"time"
)

// Run runs a tool and returns what it says.
//
// One that is told to end before it is done is run again. A service manager that stops this
// program tells every process of the service to end, and looks for new ones until there are none:
// so it met the tools too by which the program, told to end, takes away what it has set. (Of 40
// stops by systemd 5 left a firewall rule behind.)
func Run(name string, args ...string) ([]byte, error) {
	return Do(func() *exec.Cmd { return exec.Command(name, args...) })
}

// Do is Run of the command that make makes, anew each time.
func Do(make func() *exec.Cmd) (out []byte, err error) {
	for range 5 {
		if out, err = make().CombinedOutput(); !toldToEnd(err) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return out, err
}

// toldToEnd says whether a signal ended the command, or the shell that ran it says so.
func toldToEnd(err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && (exit.ExitCode() == -1 || exit.ExitCode() == 128+15)
}
