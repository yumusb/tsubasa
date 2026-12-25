// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows

package faketcp

import (
	"net/netip"
	"time"
)

// Dial is unsupported where there is no raw socket to send fake TCP by.
func Dial(localIP netip.Addr, localPort uint16, server netip.AddrPort, isn uint32, timeout time.Duration) (WireConn, error) {
	return nil, ErrUnsupported
}

// ListenPorts is unsupported where there is no raw socket to send fake TCP by.
func ListenPorts(first, last uint16, baseISN uint32, six bool) (WirePacketConn, error) {
	return nil, ErrUnsupported
}
