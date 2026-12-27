// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"reflect"
	"strings"
	"sync"

	"github.com/AFK-in-RL/tsubasa/internal/command"
)

// linkDNS is what systemd-resolved was told of the adapter.
var linkDNS struct {
	sync.Mutex
	linkNames
}

// tellResolved tells it what change makes of that.
func tellResolved(tunName string, change func(*linkNames)) error {
	linkDNS.Lock()
	defer linkDNS.Unlock()
	was, now := linkDNS.linkNames, linkDNS.linkNames
	if change(&now); reflect.DeepEqual(was, now) {
		return nil
	}
	if err := resolvectl(linuxDNSCommands(tunName, now)...); err != nil {
		_ = resolvectl(linuxDNSCommands(tunName, was)...)
		return err
	}
	linkDNS.linkNames = now
	return nil
}

var errNoResolved = errors.New("netcfg: no resolvectl here (DNS is not managed by systemd-resolved)")

func resolvectl(all ...[]string) error {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return errNoResolved
	}
	for _, args := range all {
		if out, err := command.Run("resolvectl", args...); err != nil {
			return fmt.Errorf("resolvectl %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// SetNames has the system ask server, by way of the adapter tunName, for the names under
// suffix and for no others, and look there for a name without a dot; the zero server
// undoes it. Where SetupDNS has every name asked for through the adapter, those are among
// them.
func SetNames(tunName, suffix string, server netip.Addr) error {
	if !server.IsValid() {
		suffix = ""
	}
	return tellResolved(tunName, func(n *linkNames) { n.suffix, n.at = suffix, server })
}
