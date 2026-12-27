// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/netcfg"
	"github.com/AFK-in-RL/tsubasa/subscribe"
)

// served is what a server's settings say to its clients.
type served struct {
	listen, transport string
	look, lookSite    string // "": its clients obfuscate, which it knows them by
	tunAddr           string
	multi             bool
	password          string
	peers             *conf.Doc // the -peers file; nil without one
}

// links are what the server's clients paste into yamabiko, one for each client
// of the -peers file, after its name, or the one that all have. at is where
// they reach it: a host, and a port where that is not the one it listens on.
func (s served) links(at string) ([]string, error) {
	host, port, err := net.SplitHostPort(at)
	if err != nil {
		host = strings.Trim(at, "[]")
		if _, port, err = net.SplitHostPort(s.listen); err != nil {
			return nil, err
		}
		port, _, _ = strings.Cut(port, "-") // of a range, the first: the server tells its clients the others
	}
	v4, v6, err := netcfg.TunAddrs(s.tunAddr)
	if err != nil {
		return nil, err
	}
	node := subscribe.Node{Name: host, Server: net.JoinHostPort(host, port), Transport: s.transport, Password: s.password}
	if s.transport == "auto" {
		node.Transport = "faketcp-auto"
	}
	if s.look != "" {
		node.Look, node.Hello = s.look, "browser"
		node.SNI, _, _ = net.SplitHostPort(s.lookSite)
	} else {
		node.Obfs, node.ObfsPrefix = true, "tls"
	}
	link := func(n subscribe.Node) (string, error) {
		_, err := subscribe.ParseURI(n.URI())
		return n.URI(), err
	}
	if s.peers == nil {
		if s.password == "" {
			return nil, errors.New("there is no password to put in a link")
		}
		if v4.IsValid() {
			// The one client's address; of several, their network, in which each
			// yamabiko picks itself one.
			node.IP = netip.PrefixFrom(v4.Addr().Next(), v4.Bits()).String()
			if s.multi {
				node.IP = v4.Masked().String()
			}
		}
		l, err := link(node)
		return []string{l}, err
	}
	peers, err := peersFromDoc(s.peers, func(string) []byte { return nil })
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range peers {
		n := node
		n.Password = s.peers.Str(p.Name+".password", "")
		var ips [2]string // IPv4, IPv6
		for _, allowed := range p.AllowedIPs {
			own, i := v4, 0
			if allowed.Addr().Is6() {
				own, i = v6, 1
			}
			if a := allowed.Addr(); own.IsValid() && ips[i] == "" {
				if !allowed.IsSingleIP() {
					a = a.Next() // of a network, its first address
				}
				ips[i] = netip.PrefixFrom(a, own.Bits()).String()
			}
		}
		n.IP = strings.Join(slices.DeleteFunc(ips[:], func(ip string) bool { return ip == "" }), ",")
		l, err := link(n)
		if err != nil {
			return nil, fmt.Errorf("[%s]: %w", p.Name, err)
		}
		out = append(out, p.Name+"  "+l)
	}
	return out, nil
}
