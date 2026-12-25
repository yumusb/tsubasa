// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package sitestack answers strangers' flows to a fake-TCP server's port as
// the site behind its look would: a userspace TCP stack (gVisor's) answers
// them as a server's kernel would, and carries each connection to the real
// site over TCP, so a prober talks to the site.
package sitestack

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/ferry"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/waiter"
)

const (
	nicID = 1
	mtu   = 1500
	// A Linux server's default largest receive buffer (tcp_rmem), and so its
	// SYN-ACK's window scale, 7.
	recvBuffer = 6 << 20
	dialWait   = 10 * time.Second
	maxFlows   = 512 // strangers' connections at once; more are refused
)

// Stack is the TCP stack strangers' flows are answered by.
type Stack struct {
	site  string
	out   func([]byte) error
	stack *stack.Stack
	ep    *channel.Endpoint

	ctx    context.Context
	cancel context.CancelFunc
	flows  chan struct{} // one token for each connection to the site
	wg     sync.WaitGroup
	once   sync.Once
}

// New is a stack whose connections go to site (host:port, over TCP); out
// puts on the wire a whole IP packet it sends.
func New(site string, out func([]byte) error) (*Stack, error) {
	if _, _, err := net.SplitHostPort(site); err != nil {
		return nil, fmt.Errorf("sitestack: site %q: %w", site, err)
	}
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	ep := channel.New(512, mtu, "")
	ep.LinkEPCapabilities = stack.CapabilityRXChecksumOffload // whoever injects has looked; a packet joined of several has none that is right
	ok := false
	defer func() {
		if !ok {
			ep.Close()
			st.Close()
		}
	}()
	if err := st.CreateNIC(nicID, ep); err != nil {
		return nil, tcpErr("create NIC", err)
	}
	// Answer for whatever address a stranger came to: the server's own.
	if err := st.SetPromiscuousMode(nicID, true); err != nil {
		return nil, tcpErr("promiscuous", err)
	}
	if err := st.SetSpoofing(nicID, true); err != nil {
		return nil, tcpErr("spoofing", err)
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}, {Destination: header.IPv6EmptySubnet, NIC: nicID}})
	// As a Linux server's TCP does by default: SACK, CUBIC, a receive buffer
	// that grows, and that buffer's window scale.
	sack := tcpip.TCPSACKEnabled(true)
	cc := tcpip.CongestionControlOption("cubic")
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: recvBuffer, Max: recvBuffer}
	for _, o := range []tcpip.SettableTransportProtocolOption{&sack, &cc, &moderate, &rcv} {
		if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			return nil, tcpErr("TCP option", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Stack{site: site, out: out, stack: st, ep: ep, ctx: ctx, cancel: cancel, flows: make(chan struct{}, maxFlows)}
	fwd := tcp.NewForwarder(st, 0, maxFlows, s.onFlow)
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)
	ok = true
	s.wg.Add(1)
	go s.pump()
	return s, nil
}

// Inject takes a packet of a stranger's flow, as it came: a whole IP
// packet, whose checksum has been looked at. The caller must not touch pkt again.
func (s *Stack) Inject(pkt []byte) {
	if len(pkt) == 0 || s.ctx.Err() != nil {
		return
	}
	proto := header.IPv4ProtocolNumber
	if pkt[0]>>4 == 6 {
		proto = header.IPv6ProtocolNumber
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	s.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
}

// pump puts on the wire what the stack sends.
func (s *Stack) pump() {
	defer s.wg.Done()
	for {
		pkb := s.ep.ReadContext(s.ctx)
		if pkb == nil {
			return
		}
		buf := pkb.ToBuffer()
		_ = s.out(buf.Flatten())
		buf.Release()
		pkb.DecRef()
	}
}

// onFlow is a stranger's SYN: answered, and carried to the site.
func (s *Stack) onFlow(r *tcp.ForwarderRequest) {
	select {
	case s.flows <- struct{}{}:
	default:
		r.Complete(true) // as a server with its backlog full: reset
		return
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		<-s.flows
		r.Complete(true)
		return
	}
	r.Complete(false)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() { <-s.flows }()
		s.carry(ferry.StackTCP(&wq, ep))
	}()
}

// carry splices a stranger's connection with one to the site, until either
// end closes, or is cut, as the stranger would see it of the site.
func (s *Stack) carry(stranger net.Conn) {
	defer stranger.Close()
	ctx, cancel := context.WithTimeout(s.ctx, dialWait)
	site, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.site)
	cancel()
	if err != nil {
		return
	}
	defer site.Close()
	stop := context.AfterFunc(s.ctx, func() { _ = stranger.Close(); _ = site.Close() })
	defer stop()
	ferry.Join(stranger, site)
}

// Close ends the stack and every stranger's connection.
func (s *Stack) Close() {
	s.once.Do(func() {
		s.cancel()
		s.ep.Close()
		s.stack.Close()
		s.wg.Wait()
	})
}

func tcpErr(what string, err tcpip.Error) error {
	return fmt.Errorf("sitestack: %s: %s", what, err.String())
}
