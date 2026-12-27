// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package procmatch

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

type linuxMatcher struct {
	mu    sync.RWMutex
	flows []Flow
	byKey map[uint32][]int
	gate  refreshGate // bounds re-reads on a miss
}

// Supported reports whether this system has a way to tell which process a
// connection belongs to.
func Supported() bool { return true }

// SeesOthers reports whether this process may read what the processes of other
// users have open. One that may not finds their connections and no owner to them.
func SeesOthers() bool {
	var data [2]unix.CapUserData
	if err := unix.Capget(&unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, &data[0]); err != nil {
		return true // not known: nothing to warn of
	}
	has := func(c uint) bool { return data[0].Effective&(1<<c) != 0 }
	return has(unix.CAP_SYS_PTRACE) && (has(unix.CAP_DAC_READ_SEARCH) || has(unix.CAP_DAC_OVERRIDE))
}

// New returns a Linux matcher backed by /proc socket and process tables.
func New() Matcher { return &linuxMatcher{byKey: make(map[uint32][]int)} }

func (m *linuxMatcher) Refresh() error {
	var sockets []procSocket
	var readErrs []error
	readAny := false
	for _, table := range []struct {
		path  string
		proto Proto
	}{
		{"/proc/net/tcp", TCP}, {"/proc/net/tcp6", TCP},
		{"/proc/net/udp", UDP}, {"/proc/net/udp6", UDP},
	} {
		data, err := os.ReadFile(table.path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				readErrs = append(readErrs, fmt.Errorf("%s: %w", table.path, err))
			}
			continue
		}
		readAny = true
		sockets = append(sockets, parseProcNet(string(data), table.proto)...)
	}
	if !readAny {
		if err := errors.Join(readErrs...); err != nil {
			return err
		}
		return fmt.Errorf("no /proc socket tables found")
	}
	owners := procSocketOwners(sockets)
	flows := make([]Flow, 0, len(sockets))
	byKey := make(map[uint32][]int, len(sockets))
	for _, socket := range sockets {
		flow := Flow{
			Proto: socket.proto, LocalIP: socket.local.Addr(), LocalPort: socket.local.Port(),
			RemoteIP: socket.remote.Addr(), RemotePort: socket.remote.Port(),
			Opening:   socket.proto == TCP && socket.state == "02", // TCP_SYN_SENT
			Listening: socket.proto == TCP && socket.state == "0A",
			Process:   owners[socket.inode],
		}
		idx := len(flows)
		flows = append(flows, flow)
		byKey[key(flow.Proto, flow.LocalPort)] = append(byKey[key(flow.Proto, flow.LocalPort)], idx)
	}
	m.mu.Lock()
	m.flows, m.byKey = flows, byKey
	m.mu.Unlock()
	return nil
}

func (m *linuxMatcher) Lookup(localIP netip.Addr, localPort uint16, proto Proto) (Process, bool) {
	if p, ok := m.lookupOnce(localIP, localPort, proto); ok {
		return p, true
	}
	if !m.gate.refresh(m.Refresh) { // not yet due: see refreshGate
		return Process{}, false
	}
	return m.lookupOnce(localIP, localPort, proto)
}

func (m *linuxMatcher) missGate() *refreshGate { return &m.gate }

func (m *linuxMatcher) lookupOnce(localIP netip.Addr, localPort uint16, proto Proto) (Process, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	indices := m.byKey[key(proto, localPort)]
	var fallback *Flow
	for _, idx := range indices {
		flow := &m.flows[idx]
		if flow.Process.PID == 0 {
			continue
		}
		if flow.LocalIP == localIP {
			return flow.Process, true
		}
		if flow.LocalIP.IsUnspecified() {
			fallback = flow
		}
	}
	if fallback != nil {
		return fallback.Process, true
	}
	return Process{}, false
}

func (m *linuxMatcher) All() []Flow {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]Flow(nil), m.flows...)
}

func procSocketOwners(sockets []procSocket) map[uint64]Process {
	wanted := make(map[uint64]bool, len(sockets))
	for _, socket := range sockets {
		wanted[socket.inode] = true
	}
	owners := make(map[uint64]Process)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return owners
	}
	for _, entry := range entries {
		pid64, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil || !entry.IsDir() {
			continue
		}
		pid := uint32(pid64)
		fds, err := os.ReadDir(filepath.Join("/proc", entry.Name(), "fd"))
		if err != nil {
			continue
		}
		proc := Process{PID: pid}
		if exe, err := os.Readlink(filepath.Join("/proc", entry.Name(), "exe")); err == nil {
			exe = strings.TrimSuffix(exe, " (deleted)")
			proc.Exe, proc.Name = exe, baseName(exe)
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join("/proc", entry.Name(), "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode, err := strconv.ParseUint(target[len("socket:["):len(target)-1], 10, 64)
			if err != nil || !wanted[inode] {
				continue
			}
			if _, exists := owners[inode]; !exists {
				owners[inode] = proc
			}
		}
	}
	return owners
}
