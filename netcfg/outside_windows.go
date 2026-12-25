// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netcfg

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// winInterfaceStates reads, for every interface, whether it is hardware and
// whether it is connected.
func winInterfaceStates() (hardware, up map[uint32]bool) {
	hardware, up = make(map[uint32]bool), make(map[uint32]bool)
	var ifTable *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(windows.MibIfTableNormal, &ifTable); err == nil {
		rows := unsafe.Slice(&ifTable.Table[0], ifTable.NumEntries)
		for i := range rows {
			r := &rows[i]
			hardware[r.InterfaceIndex] = r.InterfaceAndOperStatusFlags&1 != 0 // HardwareInterface
			up[r.InterfaceIndex] = r.OperStatus == windows.IfOperStatusUp
		}
		windows.FreeMibTable(unsafe.Pointer(ifTable))
	}
	return hardware, up
}

// mibIPInterfaceRow is MIB_IPINTERFACE_ROW (netioapi.h). x/sys/windows has
// the two offload fields near its end as 32 bits each where they are one
// byte each, which makes its row 176 bytes for the system's 168: every row of
// a table after the first is then read 8 bytes further off than the one
// before, and an interface's metric comes out as whatever lies there (the
// four flags after it read as 16843009, for one). The gateway chosen by such
// metrics was a disconnected Wi-Fi adapter's.
type mibIPInterfaceRow struct {
	Family                         uint16
	InterfaceLuid                  uint64
	InterfaceIndex                 uint32
	MaxReassemblySize              uint32
	InterfaceIdentifier            uint64
	MinRouterAdvertisementInterval uint32
	MaxRouterAdvertisementInterval uint32
	Flags                          [9]uint8 // AdvertisingEnabled ... AdvertiseDefaultRoute
	RouterDiscoveryBehavior        uint32
	DadTransmits                   uint32
	BaseReachableTime              uint32
	RetransmitTime                 uint32
	PathMtuDiscoveryTimeout        uint32
	LinkLocalAddressBehavior       uint32
	LinkLocalAddressTimeout        uint32
	ZoneIndices                    [16]uint32
	SitePrefixLength               uint32
	Metric                         uint32
	NlMtu                          uint32
	Connected                      uint8
	SupportsWakeUpPatterns         uint8
	SupportsNeighborDiscovery      uint8
	SupportsRouterDiscovery        uint8
	ReachableTime                  uint32
	TransmitOffload                uint8
	ReceiveOffload                 uint8
	DisableDefaultRoutes           uint8
}

// The row is 168 bytes on 64-bit Windows, its metric 148 bytes in: either
// constant fails to compile if the struct above says otherwise.
const (
	_ = uint(168 - unsafe.Sizeof(mibIPInterfaceRow{}))
	_ = uint(unsafe.Sizeof(mibIPInterfaceRow{}) - 168)
	_ = uint(148 - unsafe.Offsetof(mibIPInterfaceRow{}.Metric))
	_ = uint(unsafe.Offsetof(mibIPInterfaceRow{}.Metric) - 148)
)

// winInterfaceMetrics reads each interface's metric for a family.
func winInterfaceMetrics(family uint16) map[uint32]uint32 {
	m := make(map[uint32]uint32)
	var ipTable *windows.MibIpInterfaceTable
	if err := windows.GetIpInterfaceTable(family, &ipTable); err == nil {
		// The rows start where x/sys has them (after the count, aligned to 8),
		// and are read at the system's stride, not x/sys's.
		rows := unsafe.Slice((*mibIPInterfaceRow)(unsafe.Pointer(&ipTable.Table[0])), ipTable.NumEntries)
		for i := range rows {
			m[rows[i].InterfaceIndex] = rows[i].Metric
		}
		windows.FreeMibTable(unsafe.Pointer(ipTable))
	}
	return m
}

// InterfaceOutside is the index of the interface that address (an IP, or
// IP:port) leaves this host by when the routes of the adapter tunName are left
// out of the table, or 0 when that cannot be told. See wayOutside.
//
// The system is asked for its best route by each interface. The table itself,
// and Go's list of the interfaces, take tens of milliseconds with a country's
// networks in it, and this is asked at every socket opened and once a second
// for each session.
func InterfaceOutside(tunName, address string) int {
	host := address
	if h, _, err := net.SplitHostPort(address); err == nil {
		host = h
	}
	dst, err := netip.ParseAddr(host)
	if err != nil {
		return 0
	}
	dst = dst.Unmap().WithZone("")
	family := uint16(windows.AF_INET)
	if dst.Is6() {
		family = windows.AF_INET6
	}
	skip, to := winInterfaceIndex(tunName), sockaddrOf(dst)
	var rows []routeRow
	for ifc, metric := range winInterfaceMetrics(family) {
		var row windows.MibIpForwardRow2
		var from windows.RawSockaddrInet
		if code, _, _ := procGetBestRoute2.Call(0, uintptr(ifc), 0, uintptr(unsafe.Pointer(&to)), 0,
			uintptr(unsafe.Pointer(&row)), uintptr(unsafe.Pointer(&from))); code != 0 {
			continue // no route by it, or it is not connected
		}
		if a, ok := addrOf(&row.DestinationPrefix.Prefix); ok {
			rows = append(rows, routeRow{netip.PrefixFrom(a, int(row.DestinationPrefix.PrefixLength)), ifc, uint64(row.Metric) + uint64(metric), true})
		}
	}
	idx, ok := wayOutside(rows, dst, skip)
	if !ok {
		return 0
	}
	return int(idx)
}

// winInterfaceIndex is the index of the interface name, 0 if there is none.
func winInterfaceIndex(name string) (index uint32) {
	alias, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0
	}
	var luid uint64
	if code, _, _ := procConvertInterfaceAliasToLuid.Call(uintptr(unsafe.Pointer(alias)), uintptr(unsafe.Pointer(&luid))); code != 0 {
		return 0
	}
	_, _, _ = procConvertInterfaceLuidToIndex.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&index)))
	return index
}
