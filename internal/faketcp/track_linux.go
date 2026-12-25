// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"encoding/binary"
	"os"

	"golang.org/x/sys/unix"
)

// loosen has this system's connection tracking take what e's connection carries whatever the windows on it say. Real TCP
// has no more on the way than the other end offered to take in, and the tracking calls invalid what goes past that, and then
// whatever the other end acknowledges of it. Here more is on the way, on a long path or a new connection, and a firewall
// that drops the invalid, as many do, dropped all that the other end said. The tracking can be told for one connection
// (what it does itself of one that it finds under way). Where nothing is tracked there is nothing to tell.
func loosen(e *Endpoint) {
	const tracked = "/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal"
	if _, err := os.Stat(tracked); err != nil {
		return // and asking would load it
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	if unix.Sendto(fd, loosening(e), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) == nil {
		_, _, _ = unix.Recvfrom(fd, make([]byte, 1024), 0) // it is done, or there is no such connection
	}
}

// loosening is the message of that: the connection by who dialled it, and a flag for each direction (nfnetlink_conntrack.h).
func loosening(e *Endpoint) []byte {
	const (
		nested = 1 << 15

		tupleOrig, tupleIP, tupleProto   = 1 | nested, 1 | nested, 2 | nested
		protoNum, protoSrc, protoDst     = 1, 2, 3
		protoInfo, infoTCP               = 4 | nested, 1 | nested
		flagsOrig, flagsReply, beLiberal = 4, 5, 0x08
	)
	attr := func(kind uint16, parts ...[]byte) []byte {
		b := make([]byte, 4)
		for _, p := range parts {
			b = append(b, p...)
		}
		binary.NativeEndian.PutUint16(b, uint16(len(b)))
		binary.NativeEndian.PutUint16(b[2:], kind)
		return append(b, make([]byte, -len(b)&3)...)
	}
	from, to, sport, dport := e.localIP, e.remoteIP, e.localPort, e.remotePort
	if e.isServer {
		from, to, sport, dport = to, from, dport, sport
	}
	family, src := byte(unix.AF_INET), uint16(1) // the destination's kind is the next
	if from.Is6() {
		family, src = unix.AF_INET6, 3
	}
	liberal := []byte{beLiberal, beLiberal} // the flag, and the mask of what is set
	body := append([]byte{family, unix.NFNETLINK_V0, 0, 0},
		append(attr(tupleOrig,
			attr(tupleIP, attr(src, from.AsSlice()), attr(src+1, to.AsSlice())),
			attr(tupleProto, attr(protoNum, []byte{unix.IPPROTO_TCP}),
				attr(protoSrc, binary.BigEndian.AppendUint16(nil, sport)), attr(protoDst, binary.BigEndian.AppendUint16(nil, dport)))),
			attr(protoInfo, attr(infoTCP, attr(flagsOrig, liberal), attr(flagsReply, liberal)))...)...)
	msg := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(body))
	binary.NativeEndian.PutUint32(msg, uint32(cap(msg)))
	binary.NativeEndian.PutUint16(msg[4:], unix.NFNL_SUBSYS_CTNETLINK<<8) // IPCTNL_MSG_CT_NEW, and not to make one
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	return append(msg, body...)
}
