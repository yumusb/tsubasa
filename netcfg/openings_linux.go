// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package netcfg

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/command"
)

// openFor has the host's firewall let through what the openings are for, until undo: what is
// forwarded goes between tun and wan. What cannot be had the log says. Firewalld takes some 0.3 s
// for each question, so it is asked beside what goes on, and then is called behind that.
func openFor(wan, tun string, then func(), what ...opening) (undo func()) {
	undos := []func(){openIptables("ip", "iptables", what), openIptables("ip6", "ip6tables", what)}
	firewalld := false
	if _, err := exec.LookPath("nft"); err == nil {
		undos = append(undos, openNft(what))
		out, _ := command.Run("nft", "list", "tables")
		firewalld = strings.Contains(string(out), " firewalld\n")
	}
	asked := make(chan []func(), 1)
	go func() {
		var undos []func()
		if firewalld {
			undos = openFirewalld(wan, tun, what)
		}
		then()
		asked <- undos
	}()
	return func() {
		for _, undo := range undos {
			undo()
		}
		var all sync.WaitGroup
		for _, undo := range <-asked {
			all.Go(undo)
		}
		all.Wait()
	}
}

// openIptables puts a rule into the chains of iptables, or of ip6tables. One for what is
// forwarded is there whether that is refused or not: what comes to run on the host may have it
// refused later, as Docker does.
func openIptables(fam, cmd string, what []opening) (undo func()) {
	var rules [][]string // by their chain
	undo = func() {
		for _, r := range rules {
			_, _ = command.Run(cmd, append([]string{"-w", "-D"}, r...)...)
		}
	}
	if _, err := exec.LookPath(cmd); err != nil {
		return undo
	}
	rule := func(o opening) []string {
		return append(append([]string{strings.ToUpper(o.hook)}, o.ipt...), "-j", "ACCEPT", "-m", "comment", "--comment", o.tag)
	}
	for _, o := range what {
		if o.of(fam) {
			_, _ = command.Run(cmd, append([]string{"-w", "-D"}, rule(o)...)...) // one left by a run that was killed
		}
	}
	list, err := command.Run(cmd, "-w", "-S")
	if err != nil {
		return undo // a kernel without them
	}
	f := readIptables(string(list))
	for _, o := range what {
		r := rule(o)
		c := f[" "+r[0]]
		if c == nil || !o.of(fam) {
			continue
		}
		ahead, shut := f.shut(c)
		if o.port != "" && (!shut || speaksOf(string(list), o.port)) {
			continue
		}
		args := append([]string{"-w", "-A"}, r...)
		if ahead != "" {
			args = append([]string{"-w", "-I", r[0], ahead}, r[1:]...)
		}
		if out, err := command.Run(cmd, args...); err != nil {
			log.Printf("netcfg: %s %s: %v (%s)", cmd, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			continue
		}
		rules = append(rules, r)
		if o.port != "" {
			log.Printf("netcfg: %s refuses UDP port %s: a rule of ours lets it in (will revert on exit)", cmd, o.port)
		}
	}
	return undo
}

// openNft puts a rule into each other chain of nftables that refuses it, but for firewalld's.
func openNft(what []opening) (undo func()) {
	mark := func(o opening) string { return o.tag + ": " + o.nft }
	// takeOut takes out the rules with our marks, and reads what is there without them.
	takeOut := func() (list string, f firewall) {
		for range 2 {
			out, err := command.Run("nft", "-s", "-a", "list", "ruleset")
			if err != nil {
				return "", nil
			}
			list = string(out)
			f = readNft(list)
			ours := ""
			for _, c := range f {
				for _, r := range c.rules {
					if slices.ContainsFunc(what, func(o opening) bool { return r.tag == mark(o) }) {
						ours += fmt.Sprintf("delete rule %s %s handle %s\n", c.table, c.name, r.at)
					}
				}
			}
			if ours == "" {
				break
			}
			_, _ = nftRules(ours)
		}
		return list, f
	}
	list, f := takeOut() // what a run that was killed has left
	_, iptErr := exec.LookPath("iptables")
	var opened bool
	for _, c := range f {
		fam, table, _ := strings.Cut(c.table, " ")
		ahead, shut := f.shut(c)
		if !shut || table == "firewalld" || strings.HasPrefix(table, "tsubasa_") || iptErr == nil && c.name == strings.ToUpper(c.hook) {
			continue
		}
		at := fmt.Sprintf("add rule %s %s", c.table, c.name)
		if ahead != "" {
			at = fmt.Sprintf("insert rule %s %s handle %s", c.table, c.name, ahead)
		}
		var rules string
		var refused []string
		for _, o := range what {
			if c.hook == o.hook && o.of(fam) && (o.port == "" || !speaksOf(ofTable(list, c.table), o.port)) {
				rules += fmt.Sprintf("%s %s accept comment %q\n", at, o.nft, mark(o))
				refused = append(refused, o.nft)
			}
		}
		if rules == "" {
			continue
		}
		if out, err := nftRules(rules); err != nil {
			log.Printf("netcfg: nft %s: %v (%s)", strings.TrimSpace(rules), err, strings.TrimSpace(string(out)))
			continue
		}
		opened = true
		log.Printf("netcfg: chain %s of nft table %s refuses %s: rules of ours let that through (will revert on exit)", c.name, c.table, strings.Join(refused, ", "))
	}
	return func() {
		if opened {
			takeOut()
		}
	}
}

// given is what this process has added to firewalld's zones. A reload takes it out, as all that was
// not made permanent, but for the interfaces.
var given sync.Map

// openFirewalld asks firewalld by its own command, its table being closed to others. What goes
// between two interfaces of one zone it forwards, so the tunnel's is put into the zone of wan. In
// the trusted one, where it is often put, every service of the host is open to the tunnel.
func openFirewalld(wan, tun string, what []opening) (undos []func()) {
	ask := func(args ...string) (string, error) {
		out, err := command.Run("firewall-cmd", args...)
		return strings.TrimSpace(string(out)), err
	}
	// placed is the zone that somebody else has put an interface into, if anybody has.
	placed := func(name string) (zone string, theirs bool) {
		zone, err := ask("--get-zone-of-interface=" + name)
		_, ours := given.Load("interface=" + name)
		return zone, err == nil && !ours
	}
	zone, ofWan := placed(wan)
	if !ofWan {
		zone, _ = ask("--get-default-zone")
	}
	in := "--zone=" + zone
	add := func(it string) bool {
		out, err := ask(in, "--add-"+it)
		if err != nil {
			log.Printf("netcfg: firewall-cmd %s --add-%s: %v (%s)", in, it, err, out)
			return false
		}
		given.Store(it, true)
		undos = append(undos, func() { _, _ = ask(in, "--remove-"+it); given.Delete(it) })
		return true
	}
	seen := false
	for _, o := range what {
		if o.port != "" {
			if rules, _ := ask(in, "--list-all"); !speaksOf(rules, o.port) && add("port="+o.port+"/udp") {
				log.Printf("netcfg: firewalld lets UDP port %s in, in zone %s (will revert on exit)", o.port, zone)
			}
			continue
		}
		if _, theirs := placed(tun); seen || theirs {
			continue // where they want it
		}
		seen = true
		if !ofWan {
			add("interface=" + wan) // it is there, by nobody having said so, and what is forwarded goes by what was said
		}
		if _, err := ask(in, "--query-forward"); err != nil {
			add("forward")
		}
		if add("interface=" + tun) {
			log.Printf("netcfg: firewalld forwards between %s and %s, both in zone %s (will revert on exit)", tun, wan, zone)
		}
	}
	return undos
}

// ofTable is what a listing of nft's says of one table.
func ofTable(list, table string) string {
	_, rest, _ := strings.Cut("\n"+list, "\ntable "+table+" {")
	of, _, _ := strings.Cut(rest, "\n}")
	return of
}

// sayIfShut looks whether what a tunnel's client sends by UDP leaves the host, and says so where
// it does not: pages open all the same, by streams, and nothing else tells.
func sayIfShut(dev io.Writer, opened []opening) {
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	for _, o := range opened {
		if o.ipt[0] == "-s" && shutFor(dev, o.ipt[1]) {
			log.Printf("netcfg: WARNING: what the tunnel's clients send by UDP does not leave this host: DNS, calls and games have no answer, while pages open. A firewall on it refuses to forward %s, and this program cannot ask it: let that through, both ways", o.ipt[1])
		}
	}
}

// shutFor puts one packet into the tunnel's device as if a client of subnet had sent it, which ends
// at the first router, and looks for it on its way out.
func shutFor(dev io.Writer, subnet string) bool {
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		return false
	}
	from := p.Masked().Addr()
	for from = from.Next(); ofHost(from); from = from.Next() { // any but the host's own, from which nothing comes in
	}
	const port = 9 // discard
	pkt, fam := probe(from, port), "ip"
	if from.Is6() {
		fam = "ip6"
	}
	table := fmt.Sprintf("tsubasa_probe_%d", os.Getpid())
	if _, err := nftRules(fmt.Sprintf("table inet %s {\nchain goes {\ntype filter hook postrouting priority 0; policy accept;\n%s saddr %v udp dport %d counter\n}\n}\n", table, fam, from, port)); err != nil {
		return false
	}
	defer command.Run("nft", "delete", "table", "inet", table)
	if _, err := dev.Write(pkt); err != nil {
		return false
	}
	for range 10 {
		out, err := command.Run("nft", "list", "chain", "inet", table, "goes")
		if err != nil || !strings.Contains(string(out), "counter packets 0 ") {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
	return true
}

// ofHost is whether an address is one of the host's.
func ofHost(a netip.Addr) bool {
	own, _ := net.InterfaceAddrs()
	return slices.ContainsFunc(own, func(n net.Addr) bool {
		p, err := netip.ParsePrefix(n.String())
		return err == nil && p.Addr() == a
	})
}

// probe is a UDP packet of no content from an address of the tunnel to a public one, with one
// hop left behind this host.
func probe(from netip.Addr, port uint16) []byte {
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp, 40000+port)
	binary.BigEndian.PutUint16(udp[2:], port)
	binary.BigEndian.PutUint16(udp[4:], 8)
	sum := func(b ...[]byte) uint16 {
		n := uint32(0)
		for _, b := range b {
			for i := 0; i+1 < len(b); i += 2 {
				n += uint32(b[i])<<8 | uint32(b[i+1])
			}
		}
		for n > 0xffff {
			n = n>>16 + n&0xffff
		}
		return ^uint16(n)
	}
	if from.Is6() {
		to := netip.MustParseAddr("2001:500:2::c").As16()
		src := from.As16()
		binary.BigEndian.PutUint16(udp[6:], sum(src[:], to[:], []byte{0, 8, 0, 17}, udp))
		return append(append(append([]byte{0x60, 0, 0, 0, 0, 8, 17, 2}, src[:]...), to[:]...), udp...)
	}
	to := netip.MustParseAddr("192.33.4.12").As4()
	src := from.As4()
	ip := append(append([]byte{0x45, 0, 0, 28, 0, 0, 0, 0, 2, 17, 0, 0}, src[:]...), to[:]...)
	binary.BigEndian.PutUint16(ip[10:], sum(ip))
	return append(ip, udp...)
}
