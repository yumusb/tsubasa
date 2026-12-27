// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/relay"
)

const meshUsage = `usage: tsubasa-tun mesh COMMAND DIR ...

DIR is the directory that -mesh names, whether the server runs or not.

  new DIR NAME [-can RIGHTS]
        make a network, with this machine, called NAME, as its first. Prints the network's
        key. It is kept nowhere: put it away. Whoever has it has the network, and it is
        what helps when no machine is left that may say who is in it.
  invite DIR [-can RIGHTS] [-at ADDR:PORT] [-key KEY]
        prints a line that brings one machine in, today: pasted into yamabiko on it, or
        given to join on a server. The new one calls the others; if none of them can be
        reached from outside and it can, say where with -at, and this one calls it.
  share DIR THING,... [-key KEY]
        prints a line that gives somebody else's machine a thing on one of yours, and no
        more of the network than it takes to get there. A THING is MACHINE:PORT,
        MACHINE:udp:PORT, MACHINE:ADDRESS:PORT behind it, or MACHINE:* to go out by it.
  join DIR LINE [-name NAME]
        come into a network by such a line, when the server next starts with -mesh DIR.
  change DIR MACHINE [-name NAME] [-can RIGHTS] [-only THING,...] [-behind NETWORK,...] [-at ADDR:PORT,...] [-key KEY]
        have a machine called, able to, reached and reaching what is said here. What is
        not said stays as it was.
  out DIR MACHINE [-stay MACHINE,...] [-key KEY]
        put a machine out. Those that only it brought in go with it, but for -stay.
  show DIR
        the machines of the network.

A machine may say so of those that came after it, if it may admit, and of itself what
it is called and where it is reached; with -key, the network's own, of any. RIGHTS is own, for a machine you sit at, or server, which is the
default, or of these, comma-separated:
  relay   it carries the others' sessions to one another
  exit    it takes their traffic out
  leave   it may go out by those that do
  open    it may have what is on the others, and behind them
  manage  it may see to their tsubasa
  admit   it may bring machines in, change them and put them out
`

func meshSocket(dir string) string { return filepath.Join(dir, "control.sock") }

// meshMain is what is done to a network by hand on one of its machines.
func meshMain(args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New(meshUsage)
	}
	cmd, dir := args[0], mesh.Dir(args[1])
	rest, who := args[2:], ""
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		who, rest = rest[0], rest[1:]
	}
	f := flag.NewFlagSet("mesh "+cmd, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	a := mesh.Ask{Do: cmd, Who: who}
	list := func(to *[]string) func(string) error {
		return func(s string) error {
			*to = append([]string{}, strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })...)
			return nil
		}
	}
	if cmd == "new" || cmd == "invite" || cmd == "change" {
		f.StringVar(&a.Can, "can", "", "")
	}
	if cmd == "invite" || cmd == "share" || cmd == "change" || cmd == "out" {
		f.StringVar(&a.Key, "key", "", "")
	}
	if cmd == "join" || cmd == "change" {
		f.StringVar(&a.Name, "name", "", "")
	}
	if cmd == "invite" || cmd == "change" {
		f.Func("at", "", list(&a.At))
	}
	switch cmd {
	case "share":
		a.Only, a.Who = things(who), ""
	case "change":
		f.Func("behind", "", list(&a.Behind))
		f.Func("only", "", func(s string) error { a.Only = things(s); return nil })
	case "out":
		f.Func("stay", "", list(&a.Stay))
	}
	if err := f.Parse(rest); err != nil || f.NArg() > 0 || (who == "") != (cmd == "invite" || cmd == "show") {
		return errors.New(meshUsage)
	}
	switch cmd {
	case "new":
		can, err := mesh.ParseRights(a.Can)
		if err != nil {
			return err
		}
		if a.Can == "" {
			can = mesh.Serves
		}
		o, err := dir.Found(who, can, time.Now())
		if err == nil {
			_, err = fmt.Fprintln(out, o)
		}
		return err
	case "join":
		return dir.Join(who, a.Name)
	case "show":
		var st struct {
			Nodes []struct {
				Name, Can, Inside, Runs string
				Behind, At              []string
				Only                    []struct{ Of, What string }
			}
		}
		if err := meshAsk(dir, "GET", nil, &st, func(m *mesh.Map) (any, error) {
			return relay.MeshState{Self: m.Self(), Nodes: m.Nodes()}.View(), nil
		}); err != nil {
			return err
		}
		for _, n := range st.Nodes {
			fmt.Fprintf(out, "%-16s %-16s %s", n.Name, n.Inside, n.Can)
			var only []string
			for _, g := range n.Only {
				only = append(only, g.Of+":"+strings.Replace(strings.TrimPrefix(g.What, ":"), "udp::", "udp:", 1))
			}
			for _, x := range []struct{ what, is string }{{"has", strings.Join(only, " ")}, {"behind it", strings.Join(n.Behind, " ")}, {"at", strings.Join(n.At, " ")}, {"runs", n.Runs}} {
				if x.is != "" {
					fmt.Fprintf(out, ", %s %s", x.what, x.is)
				}
			}
			fmt.Fprintln(out)
		}
		return nil
	case "invite", "share", "change", "out":
		var got mesh.Answer
		if err := meshAsk(dir, "POST", a, &got, func(m *mesh.Map) (any, error) {
			got, err := m.Do(a, time.Now())
			if err == nil {
				err = dir.Keep(m)
			}
			return got, err
		}); err != nil {
			return err
		}
		if got.Line != "" {
			fmt.Fprintln(out, got.Line)
		}
		for _, m := range got.With {
			fmt.Fprintln(out, "gone with it:", m.Name)
		}
		return nil
	}
	return errors.New(meshUsage)
}

// things reads what is given to somebody: MACHINE:WHAT, as meshUsage has it.
func things(s string) []mesh.Given {
	all := []mesh.Given{}
	for _, t := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		of, what, _ := strings.Cut(t, ":")
		port, udp := strings.CutPrefix(what, "udp:")
		switch _, err := strconv.ParseUint(port, 10, 16); {
		case err == nil && udp:
			what = "udp::" + port
		case err == nil:
			what = ":" + port
		}
		all = append(all, mesh.Given{Of: of, What: what})
	}
	return all
}

// meshAsk asks the server that runs on dir, or if there is none has here done what it would.
func meshAsk(dir mesh.Dir, method string, body, to any, here func(*mesh.Map) (any, error)) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", meshSocket(string(dir)))
	}}}
	r, _ := http.NewRequest(method, "http://server/v1/map", bytes.NewReader(b))
	if resp, err := c.Do(r); err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			var said struct{ Error string }
			_ = json.NewDecoder(resp.Body).Decode(&said)
			return errors.New(said.Error)
		}
		return json.NewDecoder(resp.Body).Decode(to)
	}
	m, err := dir.Open(time.Now())
	if err != nil {
		return err
	}
	got, err := here(m)
	if err != nil {
		return err
	}
	b, err = json.Marshal(got)
	if err == nil {
		err = json.Unmarshal(b, to)
	}
	return err
}
