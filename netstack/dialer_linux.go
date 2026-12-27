// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package netstack

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// BindControl is the net.Dialer.Control that binds a socket to the interface
// ifaceName, or where that is not said the one of index ifaceIndex (SO_BINDTODEVICE),
// whatever the routing table says of its destination. It needs CAP_NET_RAW.
func BindControl(ifaceIndex int, ifaceName string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		if ifaceName == "" {
			ifc, err := net.InterfaceByIndex(ifaceIndex)
			if err != nil {
				return err
			}
			ifaceName = ifc.Name
		}
		var soErr error
		if err := c.Control(func(fd uintptr) {
			soErr = unix.BindToDevice(int(fd), ifaceName)
		}); err != nil {
			return err
		}
		return soErr
	}
}
