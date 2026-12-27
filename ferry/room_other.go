// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package ferry

import "net"

func forceRoom(*net.UDPConn) bool { return false }
