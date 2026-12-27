// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows

package faketcp

import (
	"net/netip"
	"time"
)

// Dial is unsupported where there is no raw socket to send fake TCP by.
func Dial(localIP netip.Addr, localPort uint16, server netip.AddrPort, mtu func() int, isn uint32, timeout time.Duration) (WireConn, error) {
	return nil, ErrUnsupported
}

// ListenPorts is unsupported where there is no raw socket to send fake TCP by.
func ListenPorts(at netip.Addr, first, last uint16) (WirePacketConn, error) {
	return nil, ErrUnsupported
}
