// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package netcfg

import "net/netip"

// OnlyLANGateway is Linux's alone, as the LAN gateway is.
func OnlyLANGateway([]string, netip.Addr) (end func()) { return func() {} }
