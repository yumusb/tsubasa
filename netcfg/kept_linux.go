// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"context"
	"encoding/binary"
	"log"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/command"
	"golang.org/x/sys/unix"
)

// kept has set put rules into the host's firewall, until undo, and put them there again when that
// has been loaded anew: a reload of firewalld, or of a file of rules that begins with a flush,
// takes ours out with the rest, and the server's port was shut to new clients until it was
// started again. The kernel says when a table has come or gone, and a second after the last word
// of that set is called again, with again true. It takes no table out then that is there: that
// would be heard as another load, and nothing is passed over while it is at work, for the next one
// may come just then.
func kept(set func(again bool) (undo func())) (undo func()) {
	takeOut := set(false)
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return takeOut
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1 << (unix.NFNLGRP_NFTABLES - 1)}); err != nil {
		_ = unix.Close(fd)
		return takeOut // without the right to change rules nor is there one to hear of them
	}
	ctx, stop := context.WithCancel(context.Background())
	quiet := time.NewTimer(time.Hour)
	quiet.Stop()
	var loading atomic.Bool // since set was last called
	go hearSocket(fd, func(msg []byte) bool {
		if ofTables(msg) {
			loading.Store(true)
		}
		return loading.Load()
	}, func() { quiet.Reset(time.Second) })(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-quiet.C:
				loading.Store(false)
				takeOut = set(true)
			}
		}
	}()
	return func() {
		stop()
		<-done
		takeOut()
	}
}

// ofTables is whether what nftables says is that a table has gone, or that one has come which is
// not ours. (sayIfShut's comes and goes.)
func ofTables(msg []byte) bool {
	all, _ := syscall.ParseNetlinkMessage(msg)
	for _, m := range all {
		const nft = unix.NFNL_SUBSYS_NFTABLES << 8
		if m.Header.Type != nft|unix.NFT_MSG_NEWTABLE && m.Header.Type != nft|unix.NFT_MSG_DELTABLE || len(m.Data) < 8 {
			continue
		}
		said := m.Data[4:] // behind the family; the name is the first thing said of it
		n := int(binary.NativeEndian.Uint16(said))
		if n < 4 || n > len(said) {
			continue
		}
		name, came := string(said[4:n]), m.Header.Type == nft|unix.NFT_MSG_NEWTABLE
		if !strings.HasPrefix(name, "tsubasa_probe") && !(came && strings.HasPrefix(name, "tsubasa_")) {
			return true
		}
	}
	return false
}

// loadTable has nft take rules, which make table, of a family and a name, in the place of the one that
// a run that was killed may have left. Again: only if it is gone.
func loadTable(table, rules string, again bool) (out []byte, err error) {
	if again {
		if out, _ := command.Run("nft", "list", "tables"); strings.Contains(string(out), "table "+table+"\n") {
			return nil, nil
		}
		log.Printf("netcfg: this host's firewall has been loaded anew, without our nft table %s: it goes in again", table)
	}
	return nftRules(rules)
}

// nftRules gives nft a file of rules, taken as a whole or not at all.
func nftRules(rules string) ([]byte, error) {
	return command.Do(func() *exec.Cmd {
		c := exec.Command("nft", "-f", "-")
		c.Stdin = strings.NewReader(rules)
		return c
	})
}
