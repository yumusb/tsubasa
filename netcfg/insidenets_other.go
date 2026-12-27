// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package netcfg

func nodesOut(string, []string) (undo func(), err error) { return func() {}, nil }
