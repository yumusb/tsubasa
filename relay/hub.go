// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/tun"
)

// tunDevice is the slice of *tun.Device the hub needs (so tests can fake it).
type tunDevice interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	SetReadDeadline(time.Time) error
}

// tunHub makes the VPN-mode server multi-client. A single device reader demuxes
// each reply packet to the session that owns its inner destination IP, instead
// of every session racing to read the shared device (which limited the plain
// NewTunServer to one client). Client→server packets are written to the device
// here too (the kernel routes/NATs them out), and the session registers its
// inner IP the first time it sends, so replies find their way home.
type tunHub struct {
	dev  tunDevice
	own  []netip.Prefix // this server's addresses in the tunnel
	mu   sync.RWMutex
	byIP map[netip.Addr]hubRoute // inner client IP -> owning session + its deliver fn
	kept eventLog                // packets of one client for another that were dropped
	node *Mesh                   // this server's, which takes what is for another node; nil: it is none
}

// hubRoute is a reply route plus the opaque token of the session that owns it, so
// unregister can refuse to delete a route a newer session has taken over (the
// same inner IP re-homing onto a fresh session on a transport switch).
type hubRoute struct {
	owner   any
	deliver deliver
	since   time.Time // when owner came by it
}

// deliver sends a packet to a client: with what else out has for clients, or if that is nil at
// once. The packet is the caller's again.
type deliver func(pkt []byte, out *outgoing)

func newTunHub(dev tunDevice) *tunHub {
	return &tunHub{dev: dev, byIP: make(map[netip.Addr]hubRoute)}
}

// register has what is for ip go to owner. What is for the server itself stays here, whoever
// says that he has the address.
func (h *tunHub) register(ip netip.Addr, owner any, deliver deliver) (own bool) {
	if containsAddr(h.own, ip) {
		return true
	}
	h.mu.Lock()
	r := hubRoute{owner: owner, deliver: deliver, since: time.Now()}
	if had := h.byIP[ip]; had.owner == owner {
		r.since = had.since
	}
	h.byIP[ip] = r
	h.mu.Unlock()
	return false
}

// unregister removes ip's route only if owner still owns it. A stale session being
// reaped therefore cannot delete a newer session that re-homed the same inner IP
// (the dual-server transport=auto switch lands the client on a different Server's
// session that shares this hub).
func (h *tunHub) unregister(ip netip.Addr, owner any) {
	h.mu.Lock()
	if r, ok := h.byIP[ip]; ok && r.owner == owner {
		delete(h.byIP, ip)
	}
	h.mu.Unlock()
}

// holder is a session that holds inner addresses, as the hub sees it.
type holder interface {
	// gone says whether it was asked whether it is there and did not answer
	// (link.Silent).
	gone() bool
	// doubt has it asked, unless it was heard within an answer's time or a
	// question waits on it already.
	doubt()
}

// reclaim gives ip to owner, which sends from it, where the session that has
// it -- one that sent from it later -- was asked whether it is there and did
// not answer; one not yet asked is asked. One that answers keeps the
// address: silence says nothing of a session that owed no answer. It says
// whether that one has had it for so long that owner's client did not leave
// the address to it: there are two.
func (h *tunHub) reclaim(ip netip.Addr, owner any, deliver deliver) (two bool) {
	h.mu.RLock()
	has := h.byIP[ip]
	h.mu.RUnlock()
	if has.owner == owner {
		return false
	}
	if o, ok := has.owner.(holder); ok && !o.gone() {
		o.doubt()
		return time.Since(has.since) > crowdAfter
	}
	h.register(ip, owner, deliver)
	return false
}

// fromClient takes a packet a client sent. One for an inner address another
// client holds never reaches the device: with reach it is handed to that
// client, and without it is dropped. Everything else goes to the device.
func (h *tunHub) fromClient(owner any, pkt []byte, reach bool, logf func(string, ...any)) error {
	if _, dst, ok := innerIPs(pkt); ok {
		h.mu.RLock()
		r := h.byIP[dst]
		h.mu.RUnlock()
		if r.deliver != nil && r.owner != owner {
			if reach {
				r.deliver(pkt, nil)
			} else if n, due := h.kept.count(time.Now()); due {
				logf("dropped %d packet(s) of one client for another, the latest for %v: -client-to-client lets them through", n, dst)
			}
			return nil
		}
	}
	if h.node != nil {
		if w := h.node.clients.Load(); w != nil && w.takes(pkt) {
			return nil
		}
	}
	return h.writeToDevice(pkt)
}

// holds reports whether a client holds inner address ip.
func (h *tunHub) holds(ip netip.Addr) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.byIP[ip].deliver != nil
}

func (h *tunHub) writeToDevice(pkt []byte) error {
	_, err := h.dev.Write(pkt)
	return err
}

// run reads reply packets from the device and routes each to the session that
// owns its inner destination IP, until ctx is cancelled.
func (h *tunHub) run(ctx context.Context) error {
	defer untilDone(ctx, h.dev)()
	buf := make([]byte, maxDatagram)
	var out outgoing
	at, _ := h.dev.(interface{ More([]byte) (int, bool) })
	for ctx.Err() == nil {
		n, err := h.dev.Read(buf)
		if err != nil {
			if woken(h.dev, err) == errUpTimeout {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("relay: TUN hub read: %w", err)
		}
		for taken := 1; ; taken++ {
			if _, dst, ok := innerIPs(buf[:n]); ok {
				h.mu.RLock()
				r := h.byIP[dst]
				h.mu.RUnlock()
				if r.deliver != nil {
					r.deliver(buf[:n], &out)
				} else if h.node != nil { // it is no client's: another node's, or nobody's
					h.node.FromHere(buf[:n])
				}
			}
			if at == nil || taken == togetherMost { // it may never be empty, and one server's packets wait for another's
				break
			}
			var more bool
			if n, more = at.More(buf); !more {
				break
			}
		}
		out.send()
	}
	return nil
}

// hasAddr reports whether list already holds ip.
func hasAddr(list []netip.Addr, ip netip.Addr) bool {
	for _, a := range list {
		if a == ip {
			return true
		}
	}
	return false
}

// innerIPs extracts the source and destination IP of an IPv4 or IPv6 packet.
func innerIPs(pkt []byte) (src, dst netip.Addr, ok bool) {
	if len(pkt) < 1 {
		return netip.Addr{}, netip.Addr{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return netip.Addr{}, netip.Addr{}, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		total := int(pkt[2])<<8 | int(pkt[3])
		if ihl < 20 || ihl > len(pkt) || total < ihl || total != len(pkt) {
			return netip.Addr{}, netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]}),
			netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]}), true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, netip.Addr{}, false
		}
		payloadLen := int(pkt[4])<<8 | int(pkt[5])
		if 40+payloadLen != len(pkt) {
			return netip.Addr{}, netip.Addr{}, false
		}
		var s, d [16]byte
		copy(s[:], pkt[8:24])
		copy(d[:], pkt[24:40])
		return netip.AddrFrom16(s), netip.AddrFrom16(d), true
	}
	return netip.Addr{}, netip.Addr{}, false
}

// hubUpstream is a session's write-only upstream in hub mode: client packets go
// to the shared device; replies are delivered by the hub's reader, so ReadApp is
// never used (the per-session pumpUpstream loop is not started in hub mode).
type hubUpstream struct{ h *tunHub }

func (u *hubUpstream) WriteApp(app []byte) error { return u.h.writeToDevice(app) }
func (u *hubUpstream) ReadApp() ([]byte, error)  { return nil, errUpTimeout }
func (u *hubUpstream) Close() error              { return nil }

// registerHub records each inner (source) address a session sends from, so the
// hub can route replies back to it. Every distinct address gets its own route:
// a client is not one address — a TUN coming up emits IPv6 link-local traffic
// before any IPv4, and registering only the first one seen would leave its real
// address unrouted. addInner makes the add atomic against the reorderLoop (the
// second writeUp caller) and the reaper's read, and caps how many a session may
// claim; ss owns each route, so a later re-home onto a different session is not
// clobbered when this one is reaped. The deliver closure encodes one reply over
// the session's link to its current peer.
func (s *Server) registerHub(ss *serverSession, clientPkt []byte) {
	if src, _, ok := innerIPs(clientPkt); ok {
		s.route(ss, src)
	}
}

// route has the hub send what is for inner address ip to ss, if ss does not
// hold the address yet.
func (s *Server) route(ss *serverSession, ip netip.Addr) {
	if ss.addInner(ip) && s.hub.register(ip, ss, s.deliverTo(ss)) {
		s.hasMine(ip)
	}
}

// hasMine warns that a client goes by this server's own address.
func (s *Server) hasMine(ip netip.Addr) {
	s.crowded("a client has the address %v in the tunnel, which is this server's own. It has its pages, and no answers to DNS or any other UDP: give it a tun-addr of its own", ip)
}

// holds takes a client's word for the inner addresses of one family it
// holds, those its key may have: the hub sends it what is for them from now,
// whoever had them, and no longer what is for one it said before and does
// not say now.
func (s *Server) holds(ss *serverSession, said []netip.Prefix, six bool) {
	word := s.keys.taken(s.cfg, ss.key, said)
	var gone []netip.Addr
	ss.mu.Lock()
	ss.saidAddrs, ss.innerAddrs, gone = retake(ss.saidAddrs, ss.innerAddrs, word, six)
	held := ss.innerAddrs
	ss.mu.Unlock()
	for _, a := range gone {
		s.hub.unregister(a, ss)
	}
	deliver := s.deliverTo(ss)
	for _, a := range word {
		if hasAddr(held, a) && s.hub.register(a, ss, deliver) {
			s.hasMine(a)
		}
	}
}

// retake is what a client's word for the addresses of one family it holds
// (six: IPv6) makes of those it said before and those it holds: both as they
// stand now, and the ones it has given up by not saying them again.
func retake(said, held, word []netip.Addr, six bool) (nowSaid, nowHeld, gone []netip.Addr) {
	for _, a := range said {
		switch {
		case a.Is6() != six:
			nowSaid = append(nowSaid, a)
		case !hasAddr(word, a):
			gone = append(gone, a)
		}
	}
	nowSaid = append(nowSaid, word...)
	for _, a := range held {
		if !hasAddr(gone, a) {
			nowHeld = append(nowHeld, a)
		}
	}
	for _, a := range word {
		if !hasAddr(nowHeld, a) && len(nowHeld) < maxInnerAddrs {
			nowHeld = append(nowHeld, a)
		}
	}
	return nowSaid, nowHeld, gone
}

// deliverTo sends a reply over ss's link to its client, where that is now.
//
// It is not sendUp, in two things. What is sent to a client here does not
// keep its session: among several clients a packet for one's address comes
// from whoever sends there, and says nothing of whether the client is. And
// nothing is paced (-cc): the one loop that reads the device for every
// client would wait out one client's pace while the others' packets stood.
func (s *Server) deliverTo(ss *serverSession) deliver {
	return func(reply []byte, out *outgoing) {
		if peer, _ := ss.snapshot(); peer == nil {
			return
		}
		wires, err := ss.link.Encode(reply)
		if err != nil {
			return
		}
		if out != nil {
			out.of(s).add(ss, wires)
			return
		}
		now := s.together()
		now.add(ss, wires)
		now.send()
	}
}

// newMultiTunServerHub builds a multi-client UDP server bound to an existing hub
// whose reader is driven externally (the dual UDP+TCP orchestrator).
func newMultiTunServerHub(conn packetWire, hub *tunHub, cfg Config) *Server {
	hub.own = cfg.Inner
	s := NewServer(conn, nil, cfg)
	s.hub = hub
	s.hubExternal = true
	hub.node = cfg.Mesh
	up := &hubUpstream{h: hub}
	s.newUpstream = func(context.Context, uint32) (upConn, error) { return up, nil }
	return s
}

// NewMultiTunServer is a VPN-mode server that serves many clients over one TUN
// device, demultiplexing replies by inner destination IP. Each client must use a
// distinct inner (tun-addr) address. Unlike NewTunServer it is not single-client.
func NewMultiTunServer(conn packetWire, dev *tun.Device, cfg Config) *Server {
	s := newMultiTunServerHub(conn, newTunHub(dev), cfg)
	s.hubExternal = false // this Server owns and runs the hub reader
	return s
}
