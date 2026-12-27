// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// An opening is what a server needs of its host's firewall: that what its clients send is
// forwarded, and what they are sent, and that its own port is let in. No table of the server's
// own can give it, since a refusal in any of them is final: a rule has to go into each chain that
// refuses it, ahead of the one that refuses whatever comes to it. What the host refuses by name
// stays ahead of both.
type opening struct {
	hook string   // forward, or input
	fam  string   // ip or ip6, or inet for both
	ipt  []string // what it is for, in iptables' words
	nft  string   // and in nft's
	tag  string   // the comment on its rules
	port string   // an input's: 4430, or 4430-4437
}

// forwarded are the openings for what a tunnel's network of the family fam sends and is sent.
func forwarded(fam, subnet string) []opening {
	return []opening{
		{hook: "forward", fam: fam, ipt: []string{"-s", subnet}, nft: fam + " saddr " + subnet, tag: gatewayIptTag},
		{hook: "forward", fam: fam, ipt: []string{"-d", subnet}, nft: fam + " daddr " + subnet, tag: gatewayIptTag},
	}
}

// letIn are the openings for a server's UDP ports.
func letIn(ports []uint16) (list []opening) {
	ports = slices.Sorted(slices.Values(ports))
	for i := 0; i < len(ports); {
		n := i + 1
		for n < len(ports) && ports[n] == ports[n-1]+1 {
			n++
		}
		port := strconv.Itoa(int(ports[i]))
		if n > i+1 {
			port += "-" + strconv.Itoa(int(ports[n-1]))
		}
		list = append(list, opening{hook: "input", fam: "inet", port: port, tag: "tsubasa",
			ipt: []string{"-p", "udp", "--dport", strings.Replace(port, "-", ":", 1)}, nft: "udp dport " + port})
		i = n
	}
	return list
}

// of is whether o is for a table or a command of the family fam.
func (o opening) of(fam string) bool {
	return o.fam == fam || fam == "inet" || o.fam == "inet" && (fam == "ip" || fam == "ip6")
}

// A firewall is the chains of one, by table and name.
type firewall map[string]*fwChain

type fwChain struct {
	table   string // nft's, its family before it
	name    string
	hook    string // where the network calls it; empty for a chain that others go on in
	refuses bool   // what none of its rules has taken
	rules   []fwRule
}

type fwRule struct {
	at   string // what a command calls it: iptables' number, nft's handle
	all  bool   // it is for whatever comes to it
	does string // accept, drop, reject, return, or the chain it goes on in; empty for anything else
	tag  string // its comment
}

// shut is whether c, which the network calls, refuses what is not named in it, and ahead of
// which rule one of ours lets that through; empty for its end.
func (f firewall) shut(c *fwChain) (ahead string, shut bool) {
	for _, r := range c.rules {
		if r.all && r.does == "accept" {
			return "", false
		}
		if r.all && f.refuse(c.table, r.does, 0) {
			return r.at, true
		}
	}
	return "", c.refuses
}

// refuse is whether what a rule does is to refuse, or to go on in a chain that does. One that
// some come back from refuses by name.
func (f firewall) refuse(table, does string, deep int) bool {
	if does == "drop" || does == "reject" {
		return true
	}
	c := f[table+" "+does]
	if c == nil || deep > 15 {
		return false
	}
	for _, r := range c.rules {
		if r.does == "return" || r.all && r.does == "accept" {
			return false
		}
		if r.all && f.refuse(table, r.does, deep+1) {
			return true
		}
	}
	return false
}

var (
	iptForAll = regexp.MustCompile(`^-A \S+ (?:-m comment --comment (?:"(?:[^"\\]|\\.)*"|\S+) )?-[jg] `)
	iptDoes   = regexp.MustCompile(` -[jg] (\S+)`)

	nftTable = regexp.MustCompile(`^table (\S+ \S+) \{`)
	nftChain = regexp.MustCompile(`^\tchain (\S+) \{`)
	nftHook  = regexp.MustCompile(`^\t\ttype filter hook (\S+) .*?;(?: policy (\w+);)?`)
	nftRule  = regexp.MustCompile(`^\t\t(.*) # handle (\d+)$`)
	nftForAl = regexp.MustCompile(`^(?:counter |log (?:prefix "[^"]*" |level \w+ |flags [a-z ]+? |group \d+ )*)*(?:(accept|drop|reject|return)\b|(?:jump|goto) (\S+))`)
	nftBack  = regexp.MustCompile(`\breturn\b`)
	nftTag   = regexp.MustCompile(` comment "([^"]*)"$`)
)

// readIptables reads what `iptables -S` says of a table.
func readIptables(list string) firewall {
	f := firewall{}
	at := func(name string) *fwChain {
		c := f[" "+name]
		if c == nil {
			c = &fwChain{name: name, hook: strings.ToLower(name)}
			f[" "+name] = c
		}
		return c
	}
	for _, line := range strings.Split(list, "\n") {
		words := strings.Fields(line)
		if len(words) < 3 {
			continue
		}
		switch c := at(words[1]); words[0] {
		case "-P":
			c.refuses = words[2] == "DROP"
		case "-A":
			r := fwRule{at: strconv.Itoa(len(c.rules) + 1), all: iptForAll.MatchString(line)}
			if m := iptDoes.FindStringSubmatch(line); m != nil {
				switch r.does = m[1]; r.does {
				case "ACCEPT", "DROP", "REJECT", "RETURN":
					r.does = strings.ToLower(r.does)
				}
			}
			c.rules = append(c.rules, r)
		}
	}
	return f
}

// readNft reads what `nft -s -a list ruleset` says.
func readNft(list string) firewall {
	f := firewall{}
	table, c := "", (*fwChain)(nil)
	for _, line := range strings.Split(list, "\n") {
		if m := nftTable.FindStringSubmatch(line); m != nil {
			table, c = m[1], nil
		} else if m := nftChain.FindStringSubmatch(line); m != nil {
			c = &fwChain{table: table, name: m[1]}
			f[table+" "+c.name] = c
		} else if c == nil {
			continue
		} else if m := nftHook.FindStringSubmatch(line); m != nil {
			c.hook, c.refuses = m[1], m[2] == "drop"
		} else if m := nftRule.FindStringSubmatch(line); m != nil {
			r := fwRule{at: m[2]}
			if t := nftTag.FindStringSubmatch(m[1]); t != nil {
				r.tag = t[1]
			}
			if d := nftForAl.FindStringSubmatch(m[1]); d != nil {
				r.all, r.does = true, d[1]+d[2]
			} else if nftBack.MatchString(m[1]) {
				r.does = "return"
			}
			c.rules = append(c.rules, r)
		} else if line == "\t}" {
			c = nil
		}
	}
	return f
}

// speaksOf is whether a firewall's rules name an opening's port, by itself or in a range: who has
// written them has decided who may come to it.
func speaksOf(rules, port string) bool {
	bounds := func(s string) (lo, hi int, ok bool) {
		from, to, two := strings.Cut(strings.Replace(s, ":", "-", 1), "-")
		if !two {
			to = from
		}
		lo, err := strconv.Atoi(from)
		hi, err2 := strconv.Atoi(to)
		return lo, hi, err == nil && err2 == nil
	}
	first, last, _ := bounds(port)
	for _, line := range strings.Split(rules, "\n") {
		line, _, _ = strings.Cut(line, " # handle ")
		for _, word := range strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(" \t,{}", r) }) {
			if lo, hi, ok := bounds(word); ok && lo <= last && first <= hi {
				return true
			}
		}
	}
	return false
}
