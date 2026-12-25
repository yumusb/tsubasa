// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !windows

package relay

// GoFirst is Windows's. (On Linux neither nice nor shorter slices did away with the wait.)
func GoFirst() {}
