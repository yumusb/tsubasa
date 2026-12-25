// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package netcfg

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/AFK-in-RL/tsubasa/internal/command"
)

// NewHostRoutes makes single-address routes beside the split routes of
// tunName: through it, or by the gateway of the default route.
func NewHostRoutes(tunName string) (*HostRoutes, error) {
	if err := validateInterfaceName(tunName); err != nil {
		return nil, err
	}
	gw, wan, err := DefaultRoute()
	if err != nil || gw == "" {
		return nil, fmt.Errorf("netcfg: single-address routes need a default gateway: %v", err)
	}
	var j *hostJournal
	if rj := newRouteJournal(tunName); rj != nil {
		j = openHostJournal(filepath.Join(filepath.Dir(rj.Path), "hosts-"+journalName(tunName)+".log"), rj.Boot, linuxRouteSnapshot, linuxDelRoute)
	}
	return newHostRoutes(routeSpec{iface: tunName}, routeSpec{iface: wan, gateway: gw}, linuxAddRoute, linuxDelRoute, j), nil
}

func linuxRouteArgs(verb string, r routeSpec) []string {
	args := []string{"route", verb, r.prefix}
	if r.gateway != "" {
		args = append(args, "via", r.gateway)
	}
	return append(args, "dev", r.iface)
}

func linuxAddRoute(r routeSpec) (existed bool, err error) {
	out, err := command.Run("ip", linuxRouteArgs("add", r)...)
	if err != nil {
		if strings.Contains(string(out), "File exists") {
			return true, nil
		}
		return false, fmt.Errorf("ip %s: %v (%s)", strings.Join(linuxRouteArgs("add", r), " "), err, strings.TrimSpace(string(out)))
	}
	return false, nil
}

func linuxDelRoute(r routeSpec) error {
	out, err := command.Run("ip", linuxRouteArgs("del", r)...)
	if err != nil && !strings.Contains(string(out), "No such process") {
		return fmt.Errorf("ip %s: %v (%s)", strings.Join(linuxRouteArgs("del", r), " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
