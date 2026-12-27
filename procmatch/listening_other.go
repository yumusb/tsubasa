// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !windows && !linux && !darwin

package procmatch

import "errors"

// Listening is what takes in TCP connections on this machine, and whose each is.
func Listening() ([]Flow, error) {
	return nil, errors.New("what listens on this machine is not known on this system")
}
