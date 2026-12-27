// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command faketcp-probe validates the raw fake-TCP wire end to end (Linux, root):
// a server echoes datagrams; a client completes the fake handshake, sends one, and
// prints the echo. If this works, the raw socket, the BPF filter, the handshake with
// the server's own TCP and the taking over from it are all functioning - the
// prerequisite for transport=faketcp.
//
//	server:  sudo faketcp-probe -mode server -port 4500
//	client:  sudo faketcp-probe -mode client -server <server-ip>:4500
//
// Run it in a netns pair with `tc`/`nft` dropping UDP to prove fake-TCP crosses a
// path that scrubs UDP.
package main

import (
	"flag"
	"log"
	"net"
	"net/netip"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/faketcp"
)

func main() {
	mode := flag.String("mode", "", "server | client")
	port := flag.Int("port", 4500, "server: fake-TCP listen port")
	server := flag.String("server", "", "client: server ip:port")
	msg := flag.String("msg", "hello over fake-tcp", "client: datagram to send")
	flag.Parse()

	switch *mode {
	case "server":
		if *port <= 0 || *port > 0xFFFF {
			log.Fatalf("faketcp-probe: -port must be in 1..65535, got %d", *port)
		}
		l, err := faketcp.ListenPorts(netip.IPv4Unspecified(), uint16(*port), uint16(*port))
		if err != nil {
			log.Fatalf("faketcp listen: %v", err)
		}
		defer l.Close()
		log.Printf("faketcp-probe: echo server on :%d", *port)
		buf := make([]byte, 65535)
		for {
			n, peer, err := l.ReadFrom(buf)
			if err != nil {
				log.Fatalf("read: %v", err)
			}
			log.Printf("recv %d B from %v: %q", n, peer, buf[:n])
			if tcp, ok := l.(interface{ Mine(netip.AddrPort) }); ok {
				tcp.Mine(peer)
			}
			if _, err := l.WriteTo(buf[:n], peer); err != nil {
				log.Printf("echo write: %v", err)
			}
		}

	case "client":
		sap, err := netip.ParseAddrPort(*server)
		if err != nil || !sap.Addr().Is4() {
			log.Fatalf("faketcp-probe: -server must be an IPv4 host:port, got %q (%v)", *server, err)
		}
		lip := localIPv4(*server)
		if len(*msg) > faketcp.MaxPayload {
			log.Fatalf("faketcp-probe: -msg is %d bytes, exceeds fake-TCP max payload %d", len(*msg), faketcp.MaxPayload)
		}
		c, err := faketcp.Dial(lip, ephemeral(), sap, nil, 0x10000000, 5*time.Second)
		if err != nil {
			log.Fatalf("faketcp dial: %v", err)
		}
		defer c.Close()
		log.Printf("faketcp-probe: handshake to %v OK; sending %q", sap, *msg)
		if _, err := c.Write([]byte(*msg)); err != nil {
			log.Fatalf("write: %v", err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			log.Fatalf("read echo (path may scrub TCP too): %v", err)
		}
		log.Printf("faketcp-probe: echo back: %q; fake-TCP wire works", buf[:n])

	default:
		log.Fatal("faketcp-probe: -mode server|client required")
	}
}

// localIPv4 resolves the source IPv4 the kernel would use to reach dst (no packet
// is sent), so the crafted IP headers carry a routable source.
func localIPv4(dst string) netip.Addr {
	c, err := net.Dial("udp", dst)
	if err != nil {
		log.Fatalf("faketcp-probe: route to %s: %v", dst, err)
	}
	defer c.Close()
	ap := c.LocalAddr().(*net.UDPAddr).AddrPort()
	return ap.Addr().Unmap()
}

func ephemeral() uint16 {
	// a fixed-ish high port is fine for a one-shot probe
	return 0xC000 | uint16(time.Now().UnixNano()&0x3fff)
}
