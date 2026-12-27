// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package relay

// coalesced is Linux's UDP_GRO; elsewhere datagrams are read one at a time.
func coalesced(c sock) wireConn { return c }
