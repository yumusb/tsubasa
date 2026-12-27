// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !windows && !linux

package netstack

import "syscall"

// BindControl is nil where sockets cannot be bound to an interface yet: they
// go by the routing table.
func BindControl(int, string) func(network, address string, c syscall.RawConn) error { return nil }
