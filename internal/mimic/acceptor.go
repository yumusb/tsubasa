// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mimic

import (
	"crypto/rand"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/due"
)

// An Acceptor is a Server's front, for datagrams as they arrive one at a time
// from many addresses. It gathers each client's flight until the ClientHello is
// whole, answers it, and answers it again when the client sends it again: a
// client on a lossy path that did not get the answer sends its flight once
// more, and must get the same answer, not a refusal for having been seen.
//
// What it sends an address stays within three times what that address has sent
// (RFC 9000 section 8.1), like the ProbeRelay's and for the same reason: until
// the handshake is done, the address is only where a datagram says it came from.

// Verdict is what became of a datagram offered to an Acceptor.
type Verdict int

const (
	// FlightWait: part of a flight whose ClientHello is not whole yet, or one the
	// Acceptor has no room to gather. Nothing to send.
	FlightWait Verdict = iota
	// FlightAnswered: the flight is a handshake of this build and a session has
	// come of it. Send Out; Session and Key are the session and its password.
	FlightAnswered
	// FlightRepeat: the flight of a handshake already answered, come again. Send
	// Out, which is that answer again, or nothing when it was sent a moment ago
	// or the limit has no room for it.
	FlightRepeat
	// FlightNotOurs: an Initial flight that is not a handshake of this build, or
	// does not authenticate. Held is every datagram of it so far, this one last,
	// for whoever answers such things.
	FlightNotOurs
	// FlightNotInitial: the datagram does not begin with a version 1 Initial
	// packet at all.
	FlightNotInitial
	// FlightRefused: a handshake of this build under a password the server does
	// not answer (Acceptor.Refuse). Nothing to send, now or when it comes again;
	// Key says which password.
	FlightRefused
)

// Offered is the outcome of Acceptor.Offer.
type Offered struct {
	Verdict Verdict
	Out     [][]byte
	Session *crypto.Session
	Key     int
	Held    [][]byte
	Path    *crypto.PathJoin // an answered flight that opens a further path of a session: there is no session to adopt
	Name    string           // the site the flight asks for: of one that is answered, or that is whole and not ours
	Err     error            // why a flight is not ours, or the refusal an answer carries; for a log
}

// The Acceptor's bounds: flights it gathers at once, datagrams it keeps of one,
// how long it remembers a flight, and how soon it sends an answer again.
const (
	acceptorMaxFlights = 1024
	acceptorMaxHeld    = 8
	acceptorRemember   = 10 * time.Second
	acceptorResendGap  = 100 * time.Millisecond
)

type flightKey struct {
	from netip.AddrPort
	dcid [20]byte
	n    uint8
}

type flightState struct {
	born      time.Time
	datagrams [][]byte // while the flight is being gathered
	amp       amplification
	answer    [][]byte // once answered
	sentAt    time.Time
	notOurs   bool
	refused   bool // under a password that is not answered
	key       int  // which, when refused
}

// Acceptor gathers and answers flights. It is safe for concurrent use.
type Acceptor struct {
	srv *Server
	now func() time.Time

	// Refuse, if set before the Acceptor is used, says which passwords'
	// handshakes get no answer: a password that was given up, kept so that its
	// use is noticed. Such a flight is not answered when it comes again either.
	Refuse func(key int) bool

	mu      sync.Mutex
	flights map[flightKey]*flightState
	// issued are the connection IDs the server gave itself in the answers it
	// sent, and when: a long-header packet addressed to one is the rest of that
	// client's handshake (its acknowledgements, its Finished), which a QUIC
	// client sends and nothing here needs.
	issued map[[connIDLen]byte]time.Time
	old    due.Timer
}

// NewAcceptor makes the front of srv. now is the clock; nil is time.Now.
func NewAcceptor(srv *Server, now func() time.Time) *Acceptor {
	if now == nil {
		now = time.Now
	}
	return &Acceptor{srv: srv, now: now, flights: make(map[flightKey]*flightState), issued: make(map[[connIDLen]byte]time.Time)}
}

// Offer takes one datagram from an address and says what became of it. With only, the place of a
// password, a flight is tried under that one, and is nothing (FlightWait) if it is not under it.
func (a *Acceptor) Offer(from netip.AddrPort, d []byte, only int) Offered {
	now := a.now()
	if dcid, _, ok := longHeaderCIDs(d); ok && len(dcid) == connIDLen {
		a.mu.Lock()
		at, mine := a.issued[[connIDLen]byte(dcid)]
		a.mu.Unlock()
		if mine && now.Sub(at) <= acceptorRemember {
			return Offered{Verdict: FlightRepeat} // a client of ours finishing its handshake: nothing to send
		}
	}
	key := flightKey{from: from}
	h, err := ParseInitialHeader(d)
	if err != nil {
		if IsEarly(d) { // behind a hello of ours: of a session that is not here, or nothing
			key.n = uint8(copy(key.dcid[:], d[6:6+connIDLen]))
			a.mu.Lock()
			defer a.mu.Unlock()
			if f := a.flights[key]; f != nil && f.answer != nil {
				return Offered{Verdict: FlightRepeat}
			}
		}
		return Offered{Verdict: FlightNotInitial}
	}
	key.n = uint8(copy(key.dcid[:], h.DCID))

	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.flights[key]
	if f != nil && now.Sub(f.born) > acceptorRemember {
		delete(a.flights, key)
		f = nil
	}
	if f == nil {
		if !a.roomLocked(now) {
			return Offered{Verdict: FlightWait}
		}
		f = &flightState{born: now}
		a.flights[key] = f
		a.old.In(acceptorRemember, a.Sweep)
	}
	f.amp.receive(len(d))
	switch {
	case f.refused:
		return Offered{Verdict: FlightRefused, Key: f.key}
	case f.notOurs:
		return Offered{Verdict: FlightNotOurs, Held: [][]byte{d}}
	case f.answer != nil:
		if now.Sub(f.sentAt) < acceptorResendGap {
			return Offered{Verdict: FlightRepeat}
		}
		out := f.within(f.answer)
		if len(out) > 0 {
			f.sentAt = now
		}
		return Offered{Verdict: FlightRepeat, Out: out}
	}
	if len(f.datagrams) >= acceptorMaxHeld {
		// More datagrams than any flight needs, and still no ClientHello: not a
		// handshake of this build.
		f.notOurs = true
		held := append(f.datagrams, d)
		f.datagrams = nil
		return Offered{Verdict: FlightNotOurs, Held: held, Err: errors.New("mimic: a flight of too many datagrams")}
	}
	f.datagrams = append(f.datagrams, append([]byte(nil), d...))
	scid := make([]byte, connIDLen)
	if _, err := rand.Read(scid); err != nil {
		return Offered{Verdict: FlightWait, Err: err}
	}
	flight, sess, k, path, err := a.srv.answer(f.datagrams, scid, only)
	switch {
	case errors.Is(err, ErrIncomplete):
		return Offered{Verdict: FlightWait}
	case flight == nil && only >= 0:
		delete(a.flights, key)
		return Offered{Verdict: FlightWait}
	}
	name := ""
	if hello, _, err := ReadClientInitial(f.datagrams); err == nil {
		name = askedName(hello)
	}
	if flight == nil {
		f.notOurs = true
		held := f.datagrams
		f.datagrams = nil
		return Offered{Verdict: FlightNotOurs, Held: held, Name: name, Err: err}
	}
	f.datagrams = nil
	if a.Refuse != nil && a.Refuse(k) {
		f.refused, f.key = true, k
		return Offered{Verdict: FlightRefused, Key: k}
	}
	f.answer = flight
	if _, id, ok := longHeaderCIDs(flight[0]); ok && len(id) == connIDLen {
		a.issued[[connIDLen]byte(id)] = now
	}
	out := f.within(flight)
	f.sentAt = now
	return Offered{Verdict: FlightAnswered, Out: out, Session: sess, Key: k, Path: path, Name: name, Err: err}
}

// IsQUIC reports whether a datagram that begins with a long header's first bit
// goes on as one: random bytes seldom do.
func IsQUIC(d []byte) bool {
	dcid, scid, ok := longHeaderCIDs(d)
	return ok && len(dcid) <= 20 && len(scid) <= 20
}

// NameAsked is the site that a TLS record asks for, if it is a hello that does.
func NameAsked(record []byte) string {
	if typ, hello, _, ok := cutRecord(record); ok && typ == recHandshake {
		return askedName(hello)
	}
	return ""
}

// askedName is the site a ClientHello asks for.
func askedName(hello []byte) string {
	ch, _, err := ParseClientHello(hello)
	if err != nil {
		return ""
	}
	return ch.ServerName()
}

// within is as much of an answer, from its first datagram on, as the limit has
// room for: the ServerHello and the reply come first, and are what a client
// needs.
func (f *flightState) within(answer [][]byte) [][]byte {
	var out [][]byte
	for _, d := range answer {
		if !f.amp.sendTo(len(d)) {
			break
		}
		out = append(out, d)
	}
	return out
}

// roomLocked makes room for one more flight, if it can: by forgetting those
// past their time, and then, when every place is still taken, the oldest that
// has not been answered. A flight that is answered is a client that may yet ask
// again; one that is not is, at worst, half of a stranger's.
func (a *Acceptor) roomLocked(now time.Time) bool {
	if len(a.flights) < acceptorMaxFlights {
		return true
	}
	var oldest flightKey
	var oldestBorn time.Time
	found := false
	for k, f := range a.flights {
		if now.Sub(f.born) > acceptorRemember {
			delete(a.flights, k)
			continue
		}
		if f.answer == nil && (!found || f.born.Before(oldestBorn)) {
			oldest, oldestBorn, found = k, f.born, true
		}
	}
	if len(a.flights) < acceptorMaxFlights {
		return true
	}
	if found {
		delete(a.flights, oldest)
		return true
	}
	return false
}

// Flights is how many flights the Acceptor remembers now.
func (a *Acceptor) Flights() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.flights)
}

// Sweep forgets the flights past their time. The Acceptor does it by itself,
// when the first of them is.
func (a *Acceptor) Sweep() {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	first := acceptorRemember // until the first of those left is
	for k, f := range a.flights {
		if left := acceptorRemember - now.Sub(f.born); left > 0 {
			first = min(first, left)
		} else {
			delete(a.flights, k)
		}
	}
	for id, at := range a.issued {
		if left := acceptorRemember - now.Sub(at); left > 0 {
			first = min(first, left)
		} else {
			delete(a.issued, id)
		}
	}
	if len(a.flights)+len(a.issued) > 0 {
		a.old.In(first, a.Sweep)
	}
}
