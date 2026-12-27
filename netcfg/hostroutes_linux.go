// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package netcfg

import (
	"fmt"
	"strings"

	"github.com/AFK-in-RL/tsubasa/internal/command"
)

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
