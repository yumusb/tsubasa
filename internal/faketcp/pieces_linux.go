// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package faketcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"

	"golang.org/x/sys/unix"
)

// pieces hands runs of datagrams to the network card in one piece each, to be cut there into segments as a system's own TCP
// has its data cut. What a packet costs on its way out it costs for each thing handed on; and a virtual machine's host may
// pass on only so many things a second, whatever is in them: one passed on 45 000 in the evening, half a gigabit of
// datagrams, and of these 1.8.
//
// An IP socket does not take word of where to cut. One of whole frames does, but there the frame's head is this end's to
// know, and the packet goes round the firewall. So a run's last datagram goes by an IP socket all the same. The firewall
// then has seen the connection up to the run's end, and does not take what the other end acknowledges for an error. And the
// system shows that packet again as it leaves, a thing it does for who asks when that was (SO_TIMESTAMPING): by which
// interface, and under what head. The next run goes by that.
type pieces struct {
	mu     sync.Mutex
	six    bool
	frames int // the socket of whole frames; -1 once the system would not take a piece, and at the end
	ip     int
	ways   map[netip.AddrPort]way
	shown  [recvBufLen]byte
	about  [512]byte
}

// way is how the system sent the last packet to a peer.
type way struct {
	dev  int
	head []byte // of the frame, ahead of the IP header
}

func openPieces(six bool) (*pieces, error) {
	p := &pieces{six: six, frames: -1, ip: -1, ways: make(map[netip.AddrPort]way)}
	family, level, info, err := unix.AF_INET, unix.IPPROTO_IP, unix.IP_PKTINFO, error(nil)
	if six {
		family, level, info = unix.AF_INET6, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO
	}
	if p.frames, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0); err != nil { // of protocol 0: it receives nothing
		return nil, err
	}
	if p.ip, err = unix.Socket(family, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW); err == nil { // nor does this one
		err = errors.Join(
			unix.SetsockoptInt(p.frames, unix.SOL_PACKET, unix.PACKET_VNET_HDR, 1),
			unix.SetsockoptInt(p.ip, level, info, 1),
			unix.SetsockoptInt(p.ip, unix.SOL_SOCKET, unix.SO_TIMESTAMPING, unix.SOF_TIMESTAMPING_TX_SCHED|unix.SOF_TIMESTAMPING_SOFTWARE|unix.SOF_TIMESTAMPING_OPT_CMSG))
	}
	if err != nil {
		p.close()
		return nil, err
	}
	for _, fd := range []int{p.frames, p.ip} {
		if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, roomToWait) != nil {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, roomToWait)
		}
	}
	return p, nil
}

func (p *pieces) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, fd := range []*int{&p.frames, &p.ip} {
		if *fd >= 0 {
			_ = unix.Close(*fd)
		}
		*fd = -1
	}
}

// send sends a run on e's connection (alike), and returns how many of it went: fewer than all where the system does not
// show how it sends to the peer, or does not take a piece. The rest are for the caller, one by one.
func (p *pieces) send(e *Endpoint, run [][]byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.frames < 0 {
		return 0, nil
	}
	peer, sent := netip.AddrPortFrom(e.remoteIP, e.remotePort), 0
	w, known := p.ways[peer]
	for sent < len(run) {
		now := run[sent:]
		if !known {
			now = now[:1] // which shows it
		}
		var whole, last [hdrMost]byte
		long := e.sealPiece(&whole, &last, now)
		if long == 0 {
			return sent, errNotUp
		}
		if n := len(now) - 1; n > 0 && !p.piece(w, whole[:long], now[:n]) {
			return sent, nil
		}
		var err error
		if w, known, err = p.last(last[:long], now[len(now)-1], e.remoteIP); err != nil {
			return sent, err
		}
		if sent += len(now); !known {
			break
		}
	}
	if !known {
		delete(p.ways, peer)
		return sent, nil
	}
	if len(p.ways) >= maxPeers {
		clear(p.ways)
	}
	p.ways[peer] = w
	return sent, nil
}

// piece sends datagrams of one length under hdr for all of them.
func (p *pieces) piece(w way, hdr []byte, data [][]byte) bool {
	// struct virtio_net_hdr: that the checksum is to be finished, and where; what this is, and how long each is to be.
	front := make([]byte, 10, 10+len(w.head)+len(hdr))
	kind, proto := byte(unix.VIRTIO_NET_HDR_GSO_TCPV4), uint16(unix.ETH_P_IP)
	if p.six {
		kind, proto = unix.VIRTIO_NET_HDR_GSO_TCPV6, unix.ETH_P_IPV6
	}
	front[0], front[1] = unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, kind
	for i, v := range []int{len(w.head) + len(hdr), len(data[0]), len(w.head) + len(hdr) - tcpHdrLen, 16} {
		binary.NativeEndian.PutUint16(front[2+2*i:], uint16(v))
	}
	front = append(append(front, w.head...), hdr...)
	to := &unix.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16([]byte{byte(proto >> 8), byte(proto)}), Ifindex: w.dev}
	switch _, err := unix.SendmsgBuffers(p.frames, append([][]byte{front}, data...), nil, to, 0); err {
	case nil, unix.ENOBUFS, unix.ENETDOWN, unix.ENXIO: // or it is lost: a queue on the way is full, the interface down or gone
		return true
	}
	_ = unix.Close(p.frames)
	p.frames = -1
	return false
}

// last sends a datagram by the IP socket, and is how that went out, if the system shows it.
func (p *pieces) last(hdr, data []byte, to netip.Addr) (w way, known bool, err error) {
	at := unix.Sockaddr(nil)
	if p.six {
		at = &unix.SockaddrInet6{Addr: to.As16()}
	} else {
		at = &unix.SockaddrInet4{Addr: to.As4()}
	}
	if _, err := unix.SendmsgBuffers(p.ip, [][]byte{hdr, data}, nil, at, 0); err != nil {
		return way{}, false, err
	}
	for {
		n, about, _, _, err := unix.Recvmsg(p.ip, p.shown[:], p.about[:], unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
		if err != nil {
			return way{}, false, nil // it has not gone yet: the next router is still asked for, say
		}
		// Where one interface lies upon another each may show it, the first the one that the route names: what is left
		// of the last packet's is passed over. So is one that a rule on the way has changed.
		head, ours := bytes.CutSuffix(p.shown[:n], data)
		if head, ours = bytes.CutSuffix(head, hdr); !ours {
			continue
		}
		if len(head) == 0 || bytes.HasPrefix(head, make([]byte, 6)) {
			return way{}, false, nil // to this machine itself, or by an interface that has no frames, which take none so
		}
		msgs, err := unix.ParseSocketControlMessage(p.about[:about])
		if err != nil {
			return way{}, false, nil
		}
		for _, m := range msgs {
			dev := m.Data
			switch h := m.Header; {
			case h.Level == unix.IPPROTO_IP && h.Type == unix.IP_PKTINFO:
			case h.Level == unix.IPPROTO_IPV6 && h.Type == unix.IPV6_PKTINFO && len(dev) >= unix.SizeofInet6Pktinfo:
				dev = dev[16:] // behind the address
			default:
				continue
			}
			return way{dev: int(binary.NativeEndian.Uint32(dev)), head: bytes.Clone(head)}, true, nil
		}
		return way{}, false, nil
	}
}
