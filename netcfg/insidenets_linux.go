// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

// nodesOut has the system send on what the nodes at these addresses send out by this one and is
// of no connection.
func nodesOut(tun string, nodes []string) (undo func(), err error) {
	return passOn(tun, nodes, nil, func([]opening) {})
}
