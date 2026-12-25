// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/AFK-in-RL/tsubasa/internal/command"
)

const rstDropComment = "tsubasa-faketcp-rst-drop"

var iptablesExec = func(six bool, args ...string) ([]byte, error) {
	if six {
		return command.Run("ip6tables", args...)
	}
	return command.Run("iptables", args...)
}

var nftExec = func(args ...string) ([]byte, error) {
	return command.Run("nft", args...)
}

// portRange is the ports a wire takes: one, or a range of them.
type portRange struct{ first, last uint16 }

func onePort(p uint16) portRange { return portRange{p, p} }

func (r portRange) has(p uint16) bool { return p >= r.first && p <= r.last }

// spelt is the range as a rule says it, with sep between first and last.
func (r portRange) spelt(sep string) string {
	if r.first == r.last {
		return strconv.Itoa(int(r.first))
	}
	return strconv.Itoa(int(r.first)) + sep + strconv.Itoa(int(r.last))
}

func iptablesRSTArgs(op string, port portRange) []string {
	return []string{
		"-w", op, "OUTPUT",
		"-p", "tcp",
		"--sport", port.spelt(":"),
		"--tcp-flags", "RST", "RST",
		"-m", "comment", "--comment", rstDropComment,
		"-j", "DROP",
	}
}

// addRSTDrop installs an iptables OUTPUT rule dropping the kernel's RSTs for our
// fake port, so the unsolicited-TCP RST does not tear the fake flow down. The rule
// is tagged with our comment and every -C/-D check includes that tag, so cleanup
// never removes an administrator's pre-existing untagged RST rule for the same
// port. Returns true only when this process inserted the tagged rule and should
// remove it on Close; a pre-existing tagged rule may belong to another live
// tsubasa process, so we leave it alone.
func addRSTDrop(port portRange, six bool) (bool, error) {
	err := iptablesRST("-C", port, six)
	if err == nil {
		return false, nil
	}
	if errors.Is(err, exec.ErrNotFound) {
		return addRSTDropNft(port)
	}
	if err := iptablesRST("-I", port, six); err != nil {
		return false, err
	}
	return true, nil
}

func delRSTDrop(port portRange, six bool) error {
	err := iptablesRST("-D", port, six)
	if errors.Is(err, exec.ErrNotFound) {
		_, err = nftExec("delete", "table", "inet", nftRSTTable(port))
	}
	return err
}

// nftRSTTable is the nft table the rule for a port, or a range, is in, on a
// host without the iptables command (a current Debian installs only nft): a
// table of its own for each wire, so that taking it away takes nothing else,
// and its name is what the comment is to the iptables rule.
func nftRSTTable(port portRange) string { return "tsubasa_faketcp_" + port.spelt("_") }

// addRSTDropNft is addRSTDrop with nft, for both address families. A table already
// there is another wire's of ours, and is left alone as a tagged iptables rule is.
func addRSTDropNft(port portRange) (bool, error) {
	t := nftRSTTable(port)
	if _, err := nftExec("list", "table", "inet", t); err == nil {
		return false, nil
	} else if errors.Is(err, exec.ErrNotFound) {
		return false, errors.New("faketcp: the kernel's RSTs for the port have to be dropped, and this host has neither iptables nor nft")
	}
	for _, a := range [][]string{
		{"add", "table", "inet", t},
		{"add", "chain", "inet", t, "out", "{ type filter hook output priority 0 ; }"},
		{"add", "rule", "inet", t, "out", "tcp", "sport", port.spelt("-"), "tcp", "flags", "&", "rst", "==", "rst", "drop"},
	} {
		if out, err := nftExec(a...); err != nil {
			_, _ = nftExec("delete", "table", "inet", t)
			return false, fmt.Errorf("faketcp: nft %s (need CAP_NET_ADMIN/root): %v: %s", strings.Join(a, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return true, nil
}

func iptablesRST(op string, port portRange, six bool) error {
	// -w takes the xtables lock so we don't race other iptables users.
	out, err := iptablesExec(six, iptablesRSTArgs(op, port)...)
	if err != nil && op == "-I" {
		return fmt.Errorf("faketcp: iptables RST-drop (need CAP_NET_ADMIN/root): %v: %s", err, out)
	}
	return err // surface -C miss (rule absent) and -D failures to the caller
}
