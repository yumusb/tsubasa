// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/link"
)

// together is what one loop has at one moment to send to clients: it goes in one system call,
// where there is such a one (batchWriter). A call for each datagram was the most of what UDP cost
// a server. Nothing is waited for: a loop sends when it has taken all that there was.
type together struct {
	s     *Server
	w     *batchWriter // nil: one after another
	wires [][]byte
	addrs []*net.UDPAddr
	links []*link.Link // whose each is, nil of a handshake's answer
	apart bool         // a peer does not take apart what is joined under TCP headers
}

// togetherMost is when it goes at the latest: with more, the first of them would wait for longer
// than the calls take that it saves.
const togetherMost = 32

func (s *Server) together() *together {
	if t, ok := s.sends.Get().(*together); ok {
		return t
	}
	return &together{s: s, w: newBatchWriter(s.conn)}
}

// add takes sealed datagrams for ss's client.
func (t *together) add(ss *serverSession, wires [][]byte) {
	peer, _ := ss.snapshot()
	if peer == nil || ss.resting() {
		return // nobody is there
	}
	for _, w := range wires {
		t.put(ss, w, peer)
	}
	t.apart = t.apart || !ss.link.PeerAnnounced(crypto.Cap312)
	if len(t.wires) >= togetherMost {
		t.flush()
	}
}

func (t *together) put(ss *serverSession, w []byte, peer *net.UDPAddr) {
	w, to := t.s.outbound(ss, w, peer)
	if _, way := wayOf(to); way {
		_, _ = t.s.put(ss, w, to)
		return
	}
	t.wires, t.addrs, t.links = append(t.wires, w), append(t.addrs, to), append(t.links, ss.link)
}

func (t *together) flush() {
	if t.w != nil && len(t.wires) > 1 {
		_ = t.w.write(t.wires, t.addrs, !t.apart)
		_ = t.w.takeRefusal() // it sends them one by one from then on
		if n := t.w.takeLong(); n > 0 && t.links[n-1] != nil {
			t.s.fits(t.links[n-1], t.addrs[n-1])
		}
	} else {
		for i, w := range t.wires {
			_, _ = t.s.conn.WriteToUDP(w, t.addrs[i])
		}
	}
	clear(t.wires)
	clear(t.addrs)
	clear(t.links)
	t.wires, t.addrs, t.links, t.apart = t.wires[:0], t.addrs[:0], t.links[:0], false
}

// send has all of it go. It is another's then.
func (t *together) send() {
	t.flush()
	t.s.sends.Put(t)
}

// outgoing is what a loop has that reads for the clients of several servers.
type outgoing []*together

func (o *outgoing) of(s *Server) *together {
	for _, t := range *o {
		if t.s == s {
			return t
		}
	}
	t := s.together()
	*o = append(*o, t)
	return t
}

func (o *outgoing) send() {
	for i, t := range *o {
		t.send()
		(*o)[i] = nil
	}
	*o = (*o)[:0]
}
