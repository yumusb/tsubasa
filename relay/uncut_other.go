// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows && !darwin && !freebsd

package relay

import "net"

const marksItself = false

func uncut(*net.UDPConn, bool) {}
