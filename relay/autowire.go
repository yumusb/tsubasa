// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import "time"

// autoWire is how a client with transport=auto comes to be on fake-TCP, and
// comes back: by carrying the session on the other wire for a while and
// counting what each delivers.
//
// What is compared is what the application got of each wire, after repair:
// its bytes through the tunnel, both ways, in each tick; and where those do
// not tell the wires apart, the round trip. A tick of one wire is clearly
// better than what the other did in its last autoPast ticks when it is
// outside all of them by more than they differ among themselves: more bytes
// than the most of them by more than their most is above their least; or
// no fewer than their least, and a round trip shorter than their shortest by
// more than their longest is above it. What a wire does of itself, as the
// traffic on it rises and falls and its queues fill and empty, is then not
// taken for a difference between wires; and where the ticks kept are of
// every kind, nothing is clearly better than them, and the session stays.
//
// A session is moved only to a wire that is clearly better: every one of
// autoTicks ticks of the wire on trial has to be, and the first that is not
// sends the session back. And then the session goes back all the same, for
// autoBack ticks: the wire it came from has to do worse again, each tick,
// than the least the wire on trial did, or what was counted was the traffic
// growing, not the wire. (Over a real path of 230 ms, where a download
// takes half a minute to come to its rate, two trials of three were won by
// that growth before the session was sent back to see; and one tick was not
// enough to see by, the same path stopping for a second every eleven.) That
// holds both ways, so a session starts on UDP and is there unless fake-TCP
// was counted the faster, and is on fake-TCP until UDP is. A wire that is
// no faster costs a trial two ticks; one that is, three ticks more on the
// slower before the session has it for good.
//
// The loss a wire shows is not the measure. A wire that loses a fifth of its
// packets at random delivers nearly all it is given, repaired, and TCP
// headers buy nothing; one whose UDP is held to a rate delivers a fraction of
// what the other would, and shows a few percent, the senders having slowed to
// what gets through. Loss is only the reason to look: UDP that has lost
// nothing is left alone. (Loss of 15 % moved a session to fake-TCP, for good,
// once a TCP connection got through; less never did.) And a look begins only
// while traffic flows: a trial with nothing to carry shows nothing.
//
// After a trial, won or lost, the wires have just been counted, and the next
// comes after autoMost times a trial's length: a trial lost has the session
// two ticks on the slower wire, and the traffic some seconds more to come
// back to what it was, so a wire that goes on proving no faster costs the
// session about one part of its time in a hundred. A look that ends before
// any trial, the other wire taking no session, costs nothing, and puts the
// next off only twice as long as the last, up to the same. On fake-TCP the
// trial of UDP comes by the clock alone: fake-TCP is the dearer wire to run,
// at both ends, and where that is what holds a session back nothing is lost
// that would say so.
//
// A wire that answers nothing is another matter: the other is taken as soon
// as a session can be made on it, and there is no waiting.
//
// It is a state machine the client steps once a tick with what it counted,
// and whose actions the client carries out: so it is tested without wires.
type autoWire struct {
	fake  bool      // the wire the session is on: fake-TCP, not UDP
	phase autoPhase // what is going on
	age   int       // ticks spent seeing whether fake-TCP gets through, or back on the wire kept

	past  []autoTick // the last autoPast ticks of the wire the session keeps
	tried []autoTick // those of the wire on trial
	dead  bool       // the look began because the wire answered nothing

	wait int // ticks a look that came to no trial puts the next off for
	rest int // ticks until the next may begin

	last    uint64 // the bytes delivered, as the last tick had them
	counted bool   // and that was on this wire: the difference is a tick of it
}

type autoPhase int

const (
	autoSteady  autoPhase = iota // on the wire the session keeps
	autoProbing                  // on UDP, seeing whether a fake-TCP connection gets through at all
	autoTrial                    // on the other wire, counting
	autoConfirm                  // back on the wire kept, to see it do worse again than the other did
)

type autoAct int

const (
	actNone       autoAct = iota
	actStartProbe         // see whether a fake-TCP connection gets through
	actStopProbe          // no longer wanted
	actToFakeTCP          // make the session on fake-TCP
	actToUDP              // make it on UDP
)

// autoTick is what a wire did in one tick.
type autoTick struct {
	bytes uint64        // the application's, both ways
	rtt   time.Duration // the round trip; 0 where none was measured
}

// autoIn is what the client has counted when it steps the machine.
type autoIn struct {
	bytes   uint64        // the application's bytes through the tunnel since the client began
	took    time.Duration // since the last step, where that was not a tick's length (0: it was)
	rtt     time.Duration // the round trip of the path the traffic is on
	lossy   bool          // the wire has lost something of late, either way
	silent  bool          // nothing put to the server is answered (link.Silent)
	probeUp bool          // the fake-TCP connection asked for got through
}

const (
	autoEvery = 2 * time.Second // a tick
	autoTicks = 4               // ticks a trial runs, and a wire has to have been counted for before one
	autoBack  = 2               // ticks the wire left has to do worse again, after a trial won
	autoPast  = 64              // ticks of the wire kept that a trial is held against
	autoProbe = 2               // ticks a fake-TCP connection is given to get through
	autoFirst = 1 + autoTicks   // the wait after a look: a trial's length
	autoMost  = 64              // and it grows to this many times that
)

func newAutoWire() *autoWire { return &autoWire{wait: autoFirst} }

// step takes a tick's counts and says what the client is to do.
func (a *autoWire) step(in autoIn) autoAct {
	// The first tick on a wire has nothing to be the difference from, and
	// has the change of wire in it: it is not counted.
	fresh := !a.counted
	t := autoTick{in.bytes - a.last, in.rtt}
	if in.took > 0 {
		// A step that came late or early, a handshake having held the
		// client: what the wire would have carried in a tick at that rate.
		t.bytes = uint64(float64(t.bytes) * float64(autoEvery) / float64(in.took))
	}
	a.last, a.counted = in.bytes, true
	if a.rest > 0 {
		a.rest--
	}
	if a.phase != autoTrial && !fresh {
		if a.past = append(a.past, t); len(a.past) > autoPast {
			a.past = a.past[1:]
		}
	}
	switch a.phase {
	case autoSteady:
		switch {
		case in.silent:
		case a.rest > 0 || !a.fake && !in.lossy || !carrying(a.past):
			return actNone
		}
		if a.dead = in.silent; a.fake {
			return a.try()
		}
		a.phase, a.age = autoProbing, 0
		return actStartProbe
	case autoProbing:
		a.age++
		switch {
		case a.dead && !in.silent:
			a.phase = autoSteady // it answers again
			return actStopProbe
		case in.probeUp:
			return a.try()
		case a.age >= autoProbe:
			a.nothing(false) // fake-TCP does not get through
			return actStopProbe
		}
	case autoTrial:
		if fresh {
			return actNone
		}
		if lo, hi := span(a.past); !better(t, lo, hi) {
			a.nothing(true)
			return a.move()
		}
		if a.tried = append(a.tried, t); len(a.tried) == autoTicks {
			a.phase, a.age = autoConfirm, 0
			return a.move()
		}
	case autoConfirm:
		if fresh {
			return actNone
		}
		lo, hi := span(a.tried)
		if a.age++; worse(t, lo, hi) && a.age < autoBack {
			return actNone
		}
		a.phase, a.rest = autoSteady, autoMost*autoFirst
		if worse(t, lo, hi) {
			a.past, a.tried = a.tried, nil
			return a.move() // it was the wire
		}
		a.tried = nil // it was the traffic
	}
	return actNone
}

// try moves the session to the other wire: on trial, or, where the one it
// was on answers nothing, to stay if a session can be made there at all.
func (a *autoWire) try() autoAct {
	a.phase, a.tried = autoTrial, nil
	if a.dead {
		a.phase, a.past, a.rest, a.wait = autoSteady, nil, autoFirst, 2*autoFirst
	}
	return a.move()
}

// move changes the wire.
func (a *autoWire) move() autoAct {
	a.fake, a.counted = !a.fake, false
	if a.fake {
		return actToFakeTCP
	}
	return actToUDP
}

// nothing ends a look that leaves the session where it was: after a trial,
// or before any. Where the wire answers nothing there is no wait.
func (a *autoWire) nothing(trial bool) {
	a.phase, a.tried = autoSteady, nil
	switch {
	case a.dead:
	case trial:
		a.rest = autoMost * autoFirst
	default:
		a.rest = a.wait
		a.wait = min(2*a.wait, autoMost*autoFirst)
	}
}

// switchFailed is told when the session could not be made on the wire the
// last step named: it is still on the one it was on. That is the wire kept,
// if a trial was to begin. Otherwise the session has a wire the machine was
// leaving, the other taking no session: it stays, and is counted from
// nothing.
func (a *autoWire) switchFailed() {
	a.fake, a.counted = !a.fake, false
	if a.phase == autoTrial {
		a.nothing(false)
		return
	}
	a.phase, a.past, a.tried = autoSteady, nil, nil
}

// span is the least and the most of ts: of the bytes, and of the round trips
// that were measured.
func span(ts []autoTick) (lo, hi autoTick) {
	lo.bytes = ts[0].bytes
	for _, t := range ts {
		lo.bytes, hi.bytes = min(lo.bytes, t.bytes), max(hi.bytes, t.bytes)
		if t.rtt > 0 {
			if lo.rtt == 0 || t.rtt < lo.rtt {
				lo.rtt = t.rtt
			}
			hi.rtt = max(hi.rtt, t.rtt)
		}
	}
	return lo, hi
}

// better says whether a tick is outside the span lo..hi of another wire's
// ticks, on the better side, by more than the span is wide.
func better(t, lo, hi autoTick) bool {
	if t.bytes > hi.bytes+(hi.bytes-lo.bytes) {
		return true
	}
	return t.bytes >= lo.bytes && t.rtt > 0 && lo.rtt > 0 && t.rtt+(hi.rtt-lo.rtt) < lo.rtt
}

// worse says whether a tick is below every tick of the span lo..hi of
// another wire's: fewer bytes than the least, or no more than the most and a
// longer round trip than the longest.
func worse(t, lo, hi autoTick) bool {
	return t.bytes < lo.bytes || t.bytes <= hi.bytes && t.rtt > 0 && hi.rtt > 0 && t.rtt > hi.rtt
}

// carrying says whether the last autoTicks ticks all carried traffic.
func carrying(ts []autoTick) bool {
	if len(ts) < autoTicks {
		return false
	}
	for _, t := range ts[len(ts)-autoTicks:] {
		if t.bytes == 0 {
			return false
		}
	}
	return true
}
