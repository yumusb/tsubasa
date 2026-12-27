// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"errors"
	"net/netip"
	"slices"
)

// InsideNets returns what has the system send to the adapter dev, whose address is own,
// what is for the other machines of a network, and for the networks behind them; and let
// in what comes from them. exit: this machine takes the others' traffic out. What of
// that is of no connection, a ping, the system sends on as a gateway does (SetupGateway),
// on Linux; the rest this program opens itself. It is called again whenever the networks
// are others, and with none at the end. had are the networks that a run before this one
// left its routes for, with the adapter.
func InsideNets(dev string, own netip.Addr, had []netip.Prefix) func(nets []netip.Prefix, exit bool) error {
	var routes *RangeRoutes
	var out []string // whose way out there is, and what undoes it
	undo := func() {}
	return func(nets []netip.Prefix, exit bool) (err error) {
		if routes == nil {
			if len(nets) == 0 && len(had) == 0 {
				return nil
			}
			t, terr := tableOf(dev) // without journals: the routes go with the adapter
			if terr != nil {
				return terr
			}
			routes = newRangeRoutes(t, routeSpec{})
			routes.takes(had)
		}
		four := slices.DeleteFunc(slices.Clone(nets), func(p netip.Prefix) bool { return !p.Addr().Is4() }) // the routes are IPv4's so far
		_, err = routes.Set(nil, four)
		err = errors.Join(err, LetIn(own, four))
		var nodes []string
		for _, p := range four {
			if exit && p.IsSingleIP() {
				nodes = append(nodes, p.String())
			}
		}
		if slices.Sort(nodes); !slices.Equal(nodes, out) {
			undo()
			var oerr error
			if undo, oerr = nodesOut(dev, nodes); oerr != nil {
				undo, nodes, err = func() {}, nil, errors.Join(err, oerr) // for the next time to try
			}
			out = nodes
		}
		return err
	}
}
