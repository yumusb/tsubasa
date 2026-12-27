// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"net/netip"
	"sync"
)

type state int

const (
	stateInit    state = iota // nothing has gone yet
	stateSynSent              // awaiting the SYN-ACK
	stateEstab                // handshake complete; data may flow
	stateClosed               // peer reset
)

// Endpoint is one fake-TCP connection's state (one per peer). It is a pure state
// machine: bytes in (OnPacket) and out (Open / Seal) only, so it is testable by
// pairing two Endpoints in memory. The OS glue does the actual send/recv
// (raw_linux.go) and, for a server, has one for each client, from where the
// system's own TCP was with it (Listener.goesOn).
// It is goroutine-safe (the relay's send and receive run on different goroutines).
type Endpoint struct {
	localIP, remoteIP     netip.Addr
	localPort, remotePort uint16
	isServer              bool

	mu     sync.Mutex
	st     state
	sndSeq uint32 // next sequence number to emit
	rcvSeq uint32 // next expected peer sequence (our ACK value)
	synSeq uint32 // a client's initial sequence number (for retransmitting the SYN)
	no     bool   // its SYN was refused

	mss  uint32 // as much as this end takes in a segment
	most uint32 // and as much as it puts in one (stream)

	// What the segments say of a stack (stack.go).
	theirs int8   // the scale of the peer's window, -1 for none
	own    uint8  // and of this end's, where the peer has one
	hops   uint8  // the time to live of its packets
	win    uint32 // the receive window this end offers, in bytes
	unread uint32 // what has arrived since this end last sent
	tuned  uint32 // and since the window last grew
	ipID   uint16 // the IP identification of the last packet, over IPv4
	label  uint32 // the flow label of all of them, over IPv6
}

// NewEndpoint is a client's connection before it has begun. isn is its initial sequence
// number (the caller supplies a random one; tests pass a fixed value).
func NewEndpoint(localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16, isn uint32) *Endpoint {
	e := &Endpoint{
		localIP: localIP, localPort: localPort, remoteIP: remoteIP, remotePort: remotePort,
		synSeq: isn, sndSeq: isn, own: dialerScale, hops: dialerTTL,
		theirs: -1, ipID: uint16(isn>>16) ^ uint16(isn), label: isn*2654435769>>12 | 1,
		mss: mssTo(remoteIP), most: mssTo(remoteIP),
	}
	if localIP.Is6() {
		e.hops = sixTTL
	}
	return e
}

func (e *Endpoint) seg(flags uint8, payload []byte) []byte {
	return buildPacket(e.segment(flags, payload))
}

func (e *Endpoint) segment(flags uint8, payload []byte) segment {
	s := segment{
		srcIP: e.localIP, dstIP: e.remoteIP, srcPort: e.localPort, dstPort: e.remotePort,
		seq: e.sndSeq, ack: e.rcvSeq, flags: flags, payload: payload,
		window: e.windowField(flags), id: e.ident(), label: e.label, ttl: e.hops,
	}
	if flags&flagSYN != 0 {
		s.options = e.synOptions()
	}
	return s
}

// Open returns the handshake packet the dialer should (re)send to start or retry
// the connection: a SYN while not yet established, else nil. Idempotent.
func (e *Endpoint) Open() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st == stateEstab || e.st == stateClosed {
		return nil
	}
	e.st = stateSynSent
	e.sndSeq = e.synSeq // SYN sits at the ISN
	return e.seg(flagSYN, nil)
}

// Established reports whether the handshake has completed.
func (e *Endpoint) Established() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st == stateEstab
}

// refused reports whether the peer has said that nobody listens there.
func (e *Endpoint) refused() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.no
}

// over reports whether the peer has reset the connection.
func (e *Endpoint) over() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st == stateClosed
}

// Seal wraps one datagram as a data segment to put on the wire. Returns nil until
// the connection is established.
func (e *Endpoint) Seal(data []byte) []byte {
	var hdr [1][hdrMost]byte
	n := 0
	if len(data) <= maxPayload {
		n = e.seal(hdr[:], [][]byte{data}, false)
	}
	if n == 0 {
		return nil
	}
	return append(hdr[0][:n:n], data...)
}

// seal writes into hdr what goes ahead of each of data to make a segment of it, one after
// another in the stream (so the flow looks like a real one). Each is pushed, for a stack or
// a card that receives them joins what comes together up to a push, and hands it up as one.
// With joined the other end can take that apart: then a stack's way, the last alone, and
// what does not say itself where it ends (record). It returns how long each is, all being the
// same: 0 before the connection is established, when there is nothing to write.
func (e *Endpoint) seal(hdr [][hdrMost]byte, data [][]byte, joined bool) (long int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st != stateEstab {
		return 0
	}
	s := e.segment(flagACK, nil) // the window and the acknowledgement are the same in all
	for i, d := range data {
		if i > 0 {
			s.id = e.ident()
		}
		s.seq, s.flags = e.sndSeq, flagACK|flagPSH
		if joined && i < len(data)-1 && record(d) == len(d) {
			s.flags = flagACK
		}
		long = putHeader(hdr[i][:], s, len(d))
		complete(hdr[i][:long], 0, d)
		e.sndSeq += uint32(len(d))
	}
	return long
}

// stream is b, which begins at the number seq, as a stack sends what it is given to write: in segments of most, but for the
// last, which alone is pushed.
func (e *Endpoint) stream(seq uint32, b []byte, most uint32) (pkts [][]byte) {
	for len(b) > 0 {
		s := e.segment(flagACK, b[:min(len(b), int(most))])
		if s.seq = seq; len(s.payload) == len(b) {
			s.flags |= flagPSH
		}
		pkts = append(pkts, buildPacket(s))
		seq, b = seq+uint32(len(s.payload)), b[len(s.payload):]
	}
	return pkts
}

// say is b as what goes next, nil where the connection is not up.
func (e *Endpoint) say(b []byte) [][]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st != stateEstab {
		return nil
	}
	pkts := e.stream(e.sndSeq, b, e.most)
	e.sndSeq += uint32(len(b))
	return pkts
}

// again is b, which went at the number seq, once more, in segments of so much at the most.
func (e *Endpoint) again(seq uint32, b []byte, most uint32) [][]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st != stateEstab {
		return nil
	}
	return e.stream(seq, b, min(e.most, most))
}

// acks is a segment that has nothing in it and acknowledges what has come, where that is more than one segment: a stack
// waits for something to send it with, but not so long.
func (e *Endpoint) acks(since uint32) []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.st != stateEstab || e.rcvSeq-since <= e.most {
		return nil
	}
	return e.seg(flagACK, nil)
}

// OnPacket processes one received IP/TCP packet (already filtered to this peer
// by the caller). It returns what to send in reply, a handshake's, and what the
// packet carried, which lies in raw; nil for nothing.
func (e *Endpoint) OnPacket(raw []byte) (reply, data []byte) {
	s, err := parse(raw)
	if err != nil {
		return nil, nil
	}
	return e.take(s)
}

// farAhead is how far past what has arrived a segment is taken for one of the stream
// without its checksum being looked at.
const farAhead = 1 << 20

func (e *Endpoint) take(s segment) (reply, data []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Data says itself whether it is whole, by the seal it is under. What moves this end
	// does not.
	if (e.st != stateEstab || s.flags&(flagSYN|flagRST) != 0) && !s.sound() {
		return nil, nil
	}
	if s.flags&flagRST != 0 {
		return e.onReset(s), nil
	}

	if e.st == stateSynSent && s.flags&flagSYN != 0 && s.flags&flagACK != 0 {
		// SYN-ACK: complete the handshake with an ACK.
		theirs, scale := offered(s.options)
		e.theirs, e.most = scale, min(e.mss, theirs)
		e.rcvSeq = s.seq + 1
		e.sndSeq = e.synSeq + 1 // our SYN consumed one
		e.st = stateEstab
		return e.seg(flagACK, nil), nil
	}

	if e.st == stateSynSent && s.flags&(flagSYN|flagACK) == flagACK && s.ack != e.synSeq+1 {
		// The other end has a connection from this port still, and asks about it.
		no := e.segment(flagRST, nil)
		no.seq, no.ack = s.ack, 0
		return buildPacket(no), nil
	}

	// Established. Accept data and advance our ACK; ignore pure ACKs/keepalives.
	if e.st != stateEstab {
		return nil, nil
	}
	if s.flags&flagSYN != 0 {
		return e.seg(flagACK, nil), nil // whoever sent it: one that knows of no connection resets it (RFC 5961)
	}
	if len(s.payload) == 0 {
		return nil, nil
	}
	// What is acknowledged is the highest byte seen: it does not go back
	// for a segment that arrives out of its order, as no stack's does.
	end := s.seq + uint32(len(s.payload))
	if ahead := int32(end - e.rcvSeq); ahead > 0 && (ahead < farAhead || s.sound()) {
		e.rcvSeq = end
	}
	e.arrived(uint32(len(s.payload)))
	return nil, s.payload
}

// onReset takes a reset as RFC 5961 has stacks do, since anyone on the path
// can send one: at the byte expected next it ends the connection; elsewhere
// in the window it is answered with an ACK, which draws an exact reset from a
// peer that did send it; outside, it is dropped. One that answers our SYN says
// that nobody listens there. The next SYN asks again, as a Windows does that is
// refused: a server that is being started again is there in a moment.
func (e *Endpoint) onReset(s segment) []byte {
	switch e.st {
	case stateSynSent:
		if s.flags&flagACK != 0 && s.ack == e.synSeq+1 {
			e.no = true
		}
	case stateEstab:
		win := e.win
		if win == 0 {
			win = e.synWindow()
		}
		switch d := s.seq - e.rcvSeq; {
		case d == 0:
			e.st = stateClosed
		case d < win:
			return e.seg(flagACK, nil)
		}
	}
	return nil
}

// Reset returns a RST for this connection (sent on teardown so the peer/middlebox
// sees the flow close cleanly).
func (e *Endpoint) Reset() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.seg(flagRST|flagACK, nil)
}
