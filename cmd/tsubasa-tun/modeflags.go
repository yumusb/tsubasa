// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"flag"
	"fmt"
	"slices"
	"sort"
)

// The flags that only one mode reads. Each was checked against this command:
// nothing on the other mode's path consults it. Flags whose help names a mode
// but which the other mode also reads (-reorder: both ends resequence what they
// receive; -report and -autotune: they also turn on the delivery reports the
// peer measures by) are not here, so they draw no warning.
var (
	clientOnlyFlags = []string{"server", "calibrate", "pmtu", "paths", "keepalive", "hop", "metrics", "routes", "look-name", "via", "via-password"}
	serverOnlyFlags = []string{"listen", "streams", "tail-repair", "gateway", "multi", "idle", "look-site", "carry-listen", "carry-password", "max-rate", "client-to-client", "mesh", "out", "link", "firewall"}

	// Flags of the TCP channel that releases before 312 had: passed over, and the log says so.
	retiredFlags = []string{"tcp-listen", "tcp-cert", "tcp-key"}
)

// wrongModeFlags lists a warning for each flag set (on the command line or by
// -config) that the chosen mode does not read, so that a setting that does
// nothing does not pass for one that took effect.
func wrongModeFlags(fs *flag.FlagSet, mode string) []string {
	other, unread := "", map[string]bool{}
	switch mode {
	case "server":
		other = "client"
		for _, f := range clientOnlyFlags {
			unread[f] = true
		}
	case "client":
		other = "server"
		for _, f := range serverOnlyFlags {
			unread[f] = true
		}
	default:
		return nil
	}
	var out []string
	fs.Visit(func(f *flag.Flag) {
		if slices.Contains(retiredFlags, f.Name) {
			out = append(out, fmt.Sprintf("warning: -%s is passed over: the TCP channel is gone. Where UDP does not get through, -transport auto on the server and faketcp-auto in yamabiko do", f.Name))
		}
		if unread[f.Name] {
			out = append(out, fmt.Sprintf("warning: -%s is read only with -mode %s; with -mode %s it does nothing", f.Name, other, mode))
		}
	})
	sort.Strings(out)
	return out
}

// usageByMode is the help: the flags in three lists, those both modes read,
// those only the client reads and those only the server reads, where the
// flag package prints them as one list in the order of the alphabet. It is
// made before the command line is read, so that the defaults it prints are
// the defaults.
func usageByMode(fs *flag.FlagSet) func() {
	const both, client, server = 0, 1, 2
	which := map[string]int{"peers": server} // -peers with -mode client is refused outright
	for _, n := range clientOnlyFlags {
		which[n] = client
	}
	for _, n := range serverOnlyFlags {
		which[n] = server
	}
	var lists [3]*flag.FlagSet
	for i := range lists {
		lists[i] = flag.NewFlagSet("", flag.ContinueOnError)
		lists[i].SetOutput(fs.Output())
	}
	fs.VisitAll(func(f *flag.Flag) {
		if !slices.Contains(retiredFlags, f.Name) {
			lists[which[f.Name]].Var(f.Value, f.Name, f.Usage)
		}
	})
	return func() {
		w := fs.Output()
		fmt.Fprintln(w, "Usage: tsubasa-tun -mode client|server [options]")
		fmt.Fprintln(w, "\nRead in both modes:")
		lists[both].PrintDefaults()
		fmt.Fprintln(w, "\nRead with -mode client only (set with -mode server they do nothing, and a warning says so):")
		lists[client].PrintDefaults()
		fmt.Fprintln(w, "\nRead with -mode server only (set with -mode client they do nothing, and a warning says so):")
		lists[server].PrintDefaults()
	}
}
