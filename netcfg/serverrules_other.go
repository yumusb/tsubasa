// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package netcfg

import "net/netip"

// SetupServer is Linux's.
func SetupServer([]uint16, bool) *ServerRules { return &ServerRules{} }

func (*ServerRules) Undo() {}

func (*ServerRules) ByFreePort() func(netip.AddrPort) bool { return nil }
