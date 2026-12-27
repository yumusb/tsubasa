// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package procmatch

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// iphlpapi table classes / address families (winternl + iprtrmib.h).
const (
	afInet                = 2  // AF_INET
	afInet6               = 23 // AF_INET6
	tcpTableOwnerPIDAll   = 5  // TCP_TABLE_OWNER_PID_ALL
	udpTableOwnerPID      = 1  // UDP_TABLE_OWNER_PID
	errInsufficientBuffer = 122
)

var (
	modIphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetTCP  = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetUDP  = modIphlpapi.NewProc("GetExtendedUdpTable")
)

type winMatcher struct {
	mu       sync.Mutex
	flows    []Flow
	byKey    map[uint32][]int   // key(proto,port) -> candidate indices into flows
	exeCache map[uint32]Process // pid -> resolved process (exe lookups are costly)
	epoch    uint64             // table generation; prevents stale async cache inserts
	gate     refreshGate        // bounds re-reads on a miss
}

// Supported reports whether this system has a way to tell which process a
// connection belongs to.
func Supported() bool { return true }

// SeesOthers is for Linux to say: yamabiko is an administrator's here.
func SeesOthers() bool { return true }

// New returns a Windows matcher backed by the OS TCP/UDP connection tables.
func New() Matcher {
	return &winMatcher{byKey: map[uint32][]int{}, exeCache: map[uint32]Process{}}
}

func (m *winMatcher) Refresh() error {
	tcpBuf, err := getExtendedTable(procGetTCP, tcpTableOwnerPIDAll, afInet)
	if err != nil {
		return fmt.Errorf("tcp table: %w", err)
	}
	udpBuf, err := getExtendedTable(procGetUDP, udpTableOwnerPID, afInet)
	if err != nil {
		return fmt.Errorf("udp table: %w", err)
	}
	flows := parseTCPTable(tcpBuf)
	flows = append(flows, parseUDPTable(udpBuf)...)
	// The IPv6 tables, which a system with IPv6 taken out does not have.
	if buf, err := getExtendedTable(procGetTCP, tcpTableOwnerPIDAll, afInet6); err == nil {
		flows = append(flows, parseTCP6Table(buf)...)
	}
	if buf, err := getExtendedTable(procGetUDP, udpTableOwnerPID, afInet6); err == nil {
		flows = append(flows, parseUDP6Table(buf)...)
	}
	byKey := make(map[uint32][]int, len(flows))
	for i := range flows {
		k := key(flows[i].Proto, flows[i].LocalPort)
		byKey[k] = append(byKey[k], i)
	}
	m.mu.Lock()
	m.flows, m.byKey = flows, byKey
	// Invalidate every process lookup on a fresh connection-table snapshot.
	// A PID can be recycled between two refreshes without ever disappearing from
	// the table, so pruning only absent PIDs can misattribute the new process.
	m.exeCache = make(map[uint32]Process)
	m.epoch++
	m.mu.Unlock()
	return nil
}

// Lookup matches on (proto, localIP, localPort). On a miss it refreshes once,
// since the flow may have opened since the last table read -- unless a refresh is
// not yet due (see refreshGate).
func (m *winMatcher) Lookup(localIP netip.Addr, localPort uint16, proto Proto) (Process, bool) {
	if p, ok := m.lookupOnce(localIP, localPort, proto); ok {
		return p, true
	}
	if !m.gate.refresh(m.Refresh) {
		return Process{}, false
	}
	return m.lookupOnce(localIP, localPort, proto)
}

func (m *winMatcher) missGate() *refreshGate { return &m.gate }

func (m *winMatcher) lookupOnce(localIP netip.Addr, localPort uint16, proto Proto) (Process, bool) {
	m.mu.Lock()
	// The socket bound to the address itself, or failing that one bound to
	// every address of its family: a port is one family's.
	idx := -1
	fallback := -1
	for _, candidate := range m.byKey[key(proto, localPort)] {
		flow := m.flows[candidate]
		if flow.LocalIP == localIP {
			idx = candidate
			break
		}
		if flow.LocalIP.IsUnspecified() && flow.LocalIP.Is4() == localIP.Is4() {
			fallback = candidate
		}
	}
	if idx < 0 {
		idx = fallback
	}
	if idx < 0 {
		m.mu.Unlock()
		return Process{}, false
	}
	pid := m.flows[idx].Process.PID
	epoch := m.epoch
	if cached, hit := m.exeCache[pid]; hit {
		m.mu.Unlock()
		return cached, true
	}
	m.mu.Unlock()

	p := Process{PID: pid}
	if exe := resolveExe(pid); exe != "" {
		p.Exe, p.Name = exe, baseName(exe)
	}
	m.mu.Lock()
	if m.epoch == epoch {
		m.exeCache[pid] = p
	}
	m.mu.Unlock()
	return p, true
}

func (m *winMatcher) All() []Flow {
	m.mu.Lock()
	flows := make([]Flow, len(m.flows))
	copy(flows, m.flows)
	m.mu.Unlock()
	known := map[uint32]Process{}
	for i := range flows {
		p := &flows[i].Process
		if _, ok := known[p.PID]; !ok {
			exe := resolveExe(p.PID)
			known[p.PID] = Process{PID: p.PID, Exe: exe, Name: baseName(exe)}
		}
		*p = known[p.PID]
	}
	return flows
}

// getExtendedTable calls GetExtended{Tcp,Udp}Table with the grow-buffer dance:
// the first call reports the needed size, then we allocate and read.
func getExtendedTable(proc *windows.LazyProc, tableClass, family uintptr) ([]byte, error) {
	if err := proc.Find(); err != nil {
		return nil, err
	}
	var size uint32
	for try := 0; try < 6; try++ {
		var buf []byte
		var base unsafe.Pointer
		if size > 0 {
			buf = make([]byte, size)
			base = unsafe.Pointer(&buf[0])
		}
		r0, _, _ := proc.Call(
			uintptr(base),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE
			family,
			tableClass,
			0,
		)
		runtime.KeepAlive(buf)
		switch r0 {
		case 0:
			return buf[:size], nil
		case errInsufficientBuffer:
			continue // size now holds the required length; retry
		default:
			return nil, fmt.Errorf("error %d", r0)
		}
	}
	return nil, fmt.Errorf("table kept growing")
}

const (
	tcpListen  = 2 // MIB_TCP_STATE_LISTEN
	tcpSynSent = 3 // MIB_TCP_STATE_SYN_SENT
)

// MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid
// — six DWORDs (24 bytes). Addrs are in_addr (network order = octet order);
// ports are network byte order in the low word.
func parseTCPTable(buf []byte) []Flow {
	if len(buf) < 4 {
		return nil
	}
	n := binary.LittleEndian.Uint32(buf[:4])
	const rowSz = 24
	flows := make([]Flow, 0, (len(buf)-4)/rowSz)
	for off := 4; n > 0 && off+rowSz <= len(buf); off, n = off+rowSz, n-1 {
		r := buf[off : off+rowSz]
		flows = append(flows, Flow{
			Proto:      TCP,
			LocalIP:    netip.AddrFrom4([4]byte{r[4], r[5], r[6], r[7]}),
			LocalPort:  binary.BigEndian.Uint16(r[8:10]),
			RemoteIP:   netip.AddrFrom4([4]byte{r[12], r[13], r[14], r[15]}),
			RemotePort: binary.BigEndian.Uint16(r[16:18]),
			Opening:    binary.LittleEndian.Uint32(r[0:4]) == tcpSynSent,
			Listening:  binary.LittleEndian.Uint32(r[0:4]) == tcpListen,
			Process:    Process{PID: binary.LittleEndian.Uint32(r[20:24])},
		})
	}
	return flows
}

// MIB_UDPROW_OWNER_PID: localAddr, localPort, pid — three DWORDs (12 bytes).
func parseUDPTable(buf []byte) []Flow {
	if len(buf) < 4 {
		return nil
	}
	n := binary.LittleEndian.Uint32(buf[:4])
	const rowSz = 12
	flows := make([]Flow, 0, (len(buf)-4)/rowSz)
	for off := 4; n > 0 && off+rowSz <= len(buf); off, n = off+rowSz, n-1 {
		r := buf[off : off+rowSz]
		flows = append(flows, Flow{
			Proto:     UDP,
			LocalIP:   netip.AddrFrom4([4]byte{r[0], r[1], r[2], r[3]}),
			LocalPort: binary.BigEndian.Uint16(r[4:6]),
			Process:   Process{PID: binary.LittleEndian.Uint32(r[8:12])},
		})
	}
	return flows
}

// MIB_TCP6ROW_OWNER_PID: localAddr[16], localScope, localPort, remoteAddr[16],
// remoteScope, remotePort, state, pid (56 bytes).
func parseTCP6Table(buf []byte) []Flow {
	if len(buf) < 4 {
		return nil
	}
	n := binary.LittleEndian.Uint32(buf[:4])
	const rowSz = 56
	flows := make([]Flow, 0, (len(buf)-4)/rowSz)
	for off := 4; n > 0 && off+rowSz <= len(buf); off, n = off+rowSz, n-1 {
		r := buf[off : off+rowSz]
		flows = append(flows, Flow{
			Proto:      TCP,
			LocalIP:    netip.AddrFrom16([16]byte(r[0:16])),
			LocalPort:  binary.BigEndian.Uint16(r[20:22]),
			RemoteIP:   netip.AddrFrom16([16]byte(r[24:40])),
			RemotePort: binary.BigEndian.Uint16(r[44:46]),
			Opening:    binary.LittleEndian.Uint32(r[48:52]) == tcpSynSent,
			Listening:  binary.LittleEndian.Uint32(r[48:52]) == tcpListen,
			Process:    Process{PID: binary.LittleEndian.Uint32(r[52:56])},
		})
	}
	return flows
}

// MIB_UDP6ROW_OWNER_PID: localAddr[16], localScope, localPort, pid (28 bytes).
func parseUDP6Table(buf []byte) []Flow {
	if len(buf) < 4 {
		return nil
	}
	n := binary.LittleEndian.Uint32(buf[:4])
	const rowSz = 28
	flows := make([]Flow, 0, (len(buf)-4)/rowSz)
	for off := 4; n > 0 && off+rowSz <= len(buf); off, n = off+rowSz, n-1 {
		r := buf[off : off+rowSz]
		flows = append(flows, Flow{
			Proto:     UDP,
			LocalIP:   netip.AddrFrom16([16]byte(r[0:16])),
			LocalPort: binary.BigEndian.Uint16(r[20:22]),
			Process:   Process{PID: binary.LittleEndian.Uint32(r[24:28])},
		})
	}
	return flows
}

// resolveExe returns the full image path for a pid, or "" if it cannot be
// opened (system processes, or insufficient privilege).
func resolveExe(pid uint32) string {
	if pid == 0 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	const imagePathChars = 1024
	buf := make([]uint16, imagePathChars)
	size := uint32(imagePathChars)
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}
