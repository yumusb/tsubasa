// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows && !darwin

package netcfg

import (
	"errors"
	"net/netip"
)

// SetNames: here the system asks the same resolvers for every name.
func SetNames(_, _ string, server netip.Addr) error {
	if server.IsValid() {
		return errors.New("netcfg: this system has no resolver for some names alone")
	}
	return nil
}
