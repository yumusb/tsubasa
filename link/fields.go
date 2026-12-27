// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/cc"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// What the two ends tell each other beside the traffic goes as fields behind
// whatever frame is going (frame.FlagFields), and of two kinds.
//
// A declaration is what an end says of itself or asks of its peer: the
// repairs it wants, the sizes to keep out of, its inner addresses. It goes
// when it changes, with a version, and until the peer has named that version
// it goes behind every datagram that has room for it, and by itself every
// so often where none has; a value that stands is not said again. A report is what has
// arrived on a path, and goes to an end that has asked for it. An end that
// measures its sending declares how often it wants one (WantReports), and is
// told that often while its packets arrive: by the end they arrive at, so
// that what the path loses does not take the asking with it. An end with
// nothing going asks with a keepalive (frame.FlagWant) and is answered at
// once: that is all a keepalive is. Nothing goes by the clock alone. What an
// end says when nothing of its own is going is a datagram of fields and no
// frame (frame.TypeNone), which calls for no report: or two idle ends would
// answer each other for ever.

const nDecl = int(frame.FieldDeclHi-frame.FieldDeclLo) + 1

type declaration struct {
	val   []byte
	ver   uint16
	said  bool      // there is something to say
	seen  bool      // the peer has this version
	first time.Time // when this version first went
	again time.Time // when it goes next unless seen by then; zero: now
	tries int
}

type control struct {
	mu     sync.Mutex
	mine   [nDecl]declaration
	theirs [nDecl]struct {
		ver  uint16
		have bool
	}
	seen []byte // (tag, version) of the peer's declarations, to be named to it

	// What a datagram about to go is looked at for, and nothing else is:
	// the paths a report is owed on, and what else waits to ride (due*).
	owed atomic.Uint32
	due  atomic.Uint32

	// The hops beyond a relay: when this end last asked for them and has
	// not been answered (unix nanoseconds), what answers a peer that asks,
	// and the answer that waits to go (mu).
	hopsAt   atomic.Int64
	hopsFrom atomic.Pointer[func() []HopStatus]
	hopsVal  []byte

	every atomic.Int64 // how often the peer wants a report of a path its packets arrive on, nanoseconds; 0: when it asks
	want  int64        // how often this end has said it wants one, microseconds; 0: it has not (mu)
	round atomic.Int64 // how long the peer last took to name a declaration said once, nanoseconds; 0: none yet
}

const (
	dueSeen uint32 = 1 << iota // versions of the peer's to name
	dueDecl                    // a declaration the peer has not named
	dueAsk                     // the question of the hops beyond the peer
	dueHops                    // the answer to the peer's
)

var noFrame = [1]byte{byte(frame.TypeNone)}

// declare makes val what this end says under tag, and reports whether that
// is a change.
func (l *Link) declare(tag byte, val []byte) bool {
	c := &l.ctl
	by := time.Now().Add(rideFor)
	c.mu.Lock()
	changed := c.declare(tag, val, by)
	c.mu.Unlock()
	if changed {
		l.By(by)
	}
	return changed
}

// rideFor is how long what an end has to say waits for a datagram that takes it along.
const rideFor = 5 * time.Millisecond

func (c *control) declare(tag byte, val []byte, by time.Time) bool {
	d := &c.mine[tag-frame.FieldDeclLo]
	if d.said && bytes.Equal(d.val, val) || len(val) > 253 {
		return false
	}
	d.val = append(d.val[:0], val...)
	d.ver++
	d.said, d.seen, d.tries, d.again = true, false, 0, by
	c.due.Or(dueDecl)
	return true
}

// retell is how long a declaration that went by itself waits to be named
// before it goes by itself again: twice what the naming of one last took,
// doubling to 64 times that. Before any was named it is the handshake's
// round trip that is doubled; the end that did not time the handshake begins
// at the least, and sends a few it need not have, once.
func (l *Link) retell(tries int) time.Duration {
	base := time.Duration(l.ctl.round.Load())
	if base == 0 {
		base = time.Duration(l.hsRTT.Load())
	}
	return max(2*base, 20*time.Millisecond) << min(tries-1, 6)
}

// gather takes what is to go on path and fits in room bytes: the versions
// to name, the declarations not yet named, the reports owed, that of path
// first and of the others as many as there is room for. alone:
// the datagram is made for these, and is not one that was going anyway.
func (l *Link) gather(path uint8, now time.Time, room int, alone bool) []byte {
	c := &l.ctl
	var out []byte
	c.mu.Lock()
	if n := len(c.seen); n > 0 && len(out)+2+n <= room {
		out = frame.AppendField(out, frame.FieldSeen, c.seen)
		c.seen = c.seen[:0]
		c.due.And(^dueSeen)
	}
	for i := range c.mine {
		d := &c.mine[i]
		if !d.said || d.seen || len(out)+4+len(d.val) > room {
			continue
		}
		out = append(out, frame.FieldDeclLo+byte(i), byte(2+len(d.val)), byte(d.ver>>8), byte(d.ver))
		out = append(out, d.val...)
		if d.tries == 0 || alone && !now.Before(d.again) {
			// Its first going, or one by itself that was due: not one
			// that went along with an answer before its time.
			if d.tries++; d.tries == 1 {
				d.first = now
			}
			d.again = now.Add(l.retell(d.tries))
		}
	}
	if due := c.due.Load(); due&dueAsk != 0 && len(out)+2 <= room {
		out = append(out, frame.FieldWantHops, 0)
		c.due.And(^dueAsk)
	}
	if due := c.due.Load(); due&dueHops != 0 && len(out)+2+len(c.hopsVal) <= room {
		out = frame.AppendField(out, frame.FieldHops, c.hopsVal)
		c.due.And(^dueHops)
	}
	c.mu.Unlock()
	for len(out)+2+frame.AckLen <= room {
		owed, of := c.owed.Load(), path
		if owed == 0 {
			break
		}
		if owed>>path&1 == 0 {
			of = uint8(bits.TrailingZeros32(owed))
		}
		bit := uint32(1) << of // W1C: this one is cleared, and what was set meanwhile stays
		l.rmu.Lock()
		if p := l.paths[of]; c.owed.And(^bit)&bit != 0 && p.pkts > 0 {
			// The clock is read with the lock held: no arrival written
			// down under it is later, and the hold is not before zero.
			p.toldAt, p.toldPkts, p.toldB = time.Now(), p.pkts, p.bytes
			held := p.toldAt.Sub(p.highAt).Microseconds()
			a := frame.Ack{
				Path: of, Ctr: p.high, Packets: p.pkts, Bytes: p.bytes,
				RecvAt: uint64(p.highAt.Sub(l.epoch).Microseconds()),
				Hold:   uint32(min(held, math.MaxUint32)),
			}
			n := byte(frame.AckLen)
			if p.coded && len(out)+2+frame.AckLen+frame.CameLen <= room {
				a.Came, p.coded = p.came, false
				l.probed.Store(false)
				n += frame.CameLen
			}
			out = frame.AppendAck(append(out, frame.FieldReport, n), a)
		}
		l.rmu.Unlock()
	}
	return out
}

// roomBehind is how many bytes of fields may follow a plaintext of n bytes:
// what keeps the datagram under the most the path takes and out of the sizes
// it loses.
func (l *Link) roomBehind(n int) int {
	l.pmu.RLock()
	win, most, ov := l.p.Win, l.baseMaxWire, l.around()
	l.pmu.RUnlock()
	room := most - ov - n - 2
	if win.Hi >= win.Lo && win.Hi > 0 && ov+n < win.Lo {
		// Below the sizes the path loses: fields may fill up to them.
		room = min(room, win.Lo-1-ov-n-2)
	}
	return room
}

// TellOn returns a datagram, for path, of what is due there and has found
// nothing to ride: the fields, behind no frame. nil when nothing is due, or
// the session's keys are not yet the ones fields go under.
func (l *Link) TellOn(path uint8) []byte { return l.tellOn(path) }

// Answered says that this is the end that answered the handshake. It says nothing of
// itself until something of the peer's has come: nobody may be there, and what there is to
// say goes in one datagram then, with the naming of what the peer says. And after a rest it
// does not send where the peer may no longer be reached (doubtPaths). Set before use.
func (l *Link) Answered() {
	l.responder = true
	l.unheard.Store(true)
}

// PadWords has the first datagram that goes by itself on each path be of so many bytes, if
// they are fewer: a connection of the kind this one is to look like has one of that length
// there.
func (l *Link) PadWords(n int) {
	l.words.Store(int32(n))
	l.greet.Or(1)
}

// greeting is how long a datagram that goes by itself on a path is to be at least, and what
// it says with that: the first on a further path asks for an answer, so that each end has a
// round trip of it before there is anything to send.
func (l *Link) greeting(path uint8) (least int, flags byte) {
	bit := uint32(1) << path
	if l.greet.Load()&bit == 0 || l.greet.And(^bit)&bit == 0 {
		return 0, 0
	}
	if path != 0 {
		flags = frame.FlagWant
	}
	return int(l.words.Load()), flags
}

func (l *Link) tellOn(path uint8) []byte {
	if l.PQPending() || l.unheard.Load() {
		return nil
	}
	l.pmu.RLock()
	win, most, ov := l.p.Win, l.baseMaxWire, l.around()
	l.pmu.RUnlock()
	fields := l.gather(path, time.Now(), most-ov-1-2, true)
	if len(fields) == 0 {
		return nil
	}
	n := ov + 1 + len(fields) + 2
	least, flags := l.greeting(path)
	pad := max(least-n, 0)
	if n += pad; win.Hi >= win.Lo && win.Hi > 0 && n >= win.Lo && n <= win.Hi {
		pad += win.Hi + 1 - n // of a size the path loses: padded to the least it does not
	}
	body := noFrame[:]
	if pad > 0 {
		body = make([]byte, 1+pad)
	}
	return l.sealWith(path, frame.Join(body, fields), flags, false)
}

// TellNow is what there is to tell now, without waiting for a datagram that takes it along.
func (l *Link) TellNow() []byte { return l.tellOn(l.ps.pick()) }

// Tell is tell, for whoever comes round by the clock.
func (l *Link) Tell() [][]byte {
	return l.tell(time.Now(), new(due))
}

// tell returns the datagrams of what is due and nothing has taken along: the
// reports owed, and with them, or by themselves, the declarations not yet
// named and the versions to name; and has d told when a declaration goes
// again.
func (l *Link) tell(now time.Time, d *due) [][]byte {
	if l.unheard.Load() {
		return nil // it waits to be spoken to, and what comes then sets the alarm
	}
	c := &l.ctl
	var out [][]byte
	for owed := c.owed.Load(); owed != 0; owed = c.owed.Load() {
		w := l.tellOn(uint8(bits.TrailingZeros32(owed)))
		if w == nil {
			break
		}
		if out = append(out, w); c.owed.Load() == owed {
			break // the declarations left it no room
		}
	}
	again := func() (at time.Time, any bool) {
		if c.due.Load()&dueDecl == 0 {
			return at, false
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		for i := range c.mine {
			if m := &c.mine[i]; m.said && !m.seen && (!any || m.again.Before(at)) {
				at, any = m.again, true
			}
		}
		return at, any
	}
	at, unnamed := again()
	if out == nil && (c.due.Load()&^dueDecl != 0 || unnamed && !now.Before(at)) {
		if w := l.tellOn(l.ps.pick()); w != nil {
			out = append(out, w)
		}
		at, unnamed = again()
	}
	if unnamed {
		d.by(at)
	}
	return out
}

// worthTelling says whether a report is due of a path, since the last and with so
// many bytes come after it, to an end that wants one every so often: as often as
// that, but no more of them than a thirty-second of what they tell of -- on a path
// of half a megabit one every 20 ms was a queue of its own -- down to one every
// ReportEvery. Both ends go by it, the one that sends them and the one that waits.
func worthTelling(since time.Duration, every int64, came uint64) bool {
	const worth = 32 * 100 // a report by itself is some hundred bytes on the wire
	return every > 0 && since >= time.Duration(every) && (came >= worth || since >= ReportEvery)
}

// ReportsEvery is how often the peer has said it wants a report of a path
// its packets arrive on; 0: it has not. What is owed it should wait no
// longer than that for a datagram to ride.
func (l *Link) ReportsEvery() time.Duration { return time.Duration(l.ctl.every.Load()) }

// Due says whether something waits for a datagram to ride.
func (l *Link) Due() bool { return l.ctl.owed.Load() != 0 || l.ctl.due.Load() != 0 }

// WantReportsOfData is WantReports from the first datagram of the application's on, which
// takes the word along: an end that sends none has nothing to be told.
func (l *Link) WantReportsOfData(d time.Duration) { l.wantThen.Store(int64(d)) }

// WantReports has the peer told that this end wants a report, at least every
// d, of each path its packets arrive on: for an end that measures its
// sending. A link with several paths wants one every ReportEvery without
// being told.
func (l *Link) WantReports(d time.Duration) {
	us := min(max(d.Microseconds(), 1), math.MaxUint32)
	c := &l.ctl
	by := time.Now().Add(rideFor)
	c.mu.Lock()
	news := c.want == 0 || us < c.want
	if news {
		c.want = us
		c.declare(frame.FieldEvery, binary.BigEndian.AppendUint32(nil, uint32(us)), by)
		l.ps.every.Store(us * int64(time.Microsecond))
	}
	c.mu.Unlock()
	l.timed.Store(true)
	if news {
		l.By(by)
	}
}

// told takes the fields of a datagram that came by path. fresh reports
// whether something to answer at once was among them -- a declaration new to
// this end, which is named back, or a question -- and repeat whether a
// declaration it had already, which is named back with what next goes.
func (l *Link) told(fields []byte, path uint8, now time.Time, wake bool) (evs []Event, fresh, repeat bool) {
	c := &l.ctl
	for len(fields) > 0 {
		tag, v, rest, ok := frame.NextField(fields)
		if !ok {
			break
		}
		fields = rest
		switch {
		case tag == frame.FieldReport:
			if a, ok := frame.ParseAck(v); ok {
				l.reported(a, now, wake)
			}
		case tag == frame.FieldWantHops:
			var hops []HopStatus
			if from := c.hopsFrom.Load(); from != nil {
				hops = (*from)()
			}
			c.mu.Lock()
			c.hopsVal = appendHops(c.hopsVal[:0], hops)
			c.mu.Unlock()
			c.due.Or(dueHops)
			fresh = true
		case tag == frame.FieldHops:
			c.hopsAt.Store(0)
			evs = append(evs, Event{Type: EventHops, Hops: parseHops(v)})
		case tag == frame.FieldSeen:
			c.mu.Lock()
			for ; len(v) >= 3; v = v[3:] {
				if v[0] < frame.FieldDeclLo || v[0] > frame.FieldDeclHi {
					continue
				}
				if d := &c.mine[v[0]-frame.FieldDeclLo]; d.said && !d.seen && d.ver == binary.BigEndian.Uint16(v[1:3]) {
					d.seen = true
					if d.tries == 1 { // by itself once, or behind what was going: from the first to this
						c.round.Store(int64(now.Sub(d.first)))
					}
				}
			}
			unseen := false
			for i := range c.mine {
				unseen = unseen || c.mine[i].said && !c.mine[i].seen
			}
			if !unseen {
				c.due.And(^dueDecl)
			}
			c.mu.Unlock()
		case tag >= frame.FieldDeclLo && tag <= frame.FieldDeclHi && len(v) >= 2:
			ver := binary.BigEndian.Uint16(v)
			c.mu.Lock()
			t := &c.theirs[tag-frame.FieldDeclLo]
			isNew := !t.have || int16(ver-t.ver) > 0
			if isNew {
				t.ver, t.have = ver, true
			}
			// Named whether new or not: a repeat means the last naming was lost.
			named := false
			for i := 0; i+3 <= len(c.seen); i += 3 {
				if c.seen[i] == tag {
					c.seen[i+1], c.seen[i+2], named = byte(t.ver>>8), byte(t.ver), true
				}
			}
			if !named {
				c.seen = append(c.seen, tag, byte(t.ver>>8), byte(t.ver))
			}
			c.due.Or(dueSeen)
			c.mu.Unlock()
			if isNew {
				fresh = true
				evs = append(evs, l.declared(tag, v[2:])...)
			} else {
				repeat = true
			}
		}
	}
	return evs, fresh, repeat
}

// declared is the peer's declaration tag, newly v.
func (l *Link) declared(tag byte, v []byte) []Event {
	switch tag {
	case frame.FieldFEC:
		if len(v) < 5 {
			return nil
		}
		redundancy, flags := int(binary.BigEndian.Uint16(v)), v[4]
		l.peerHARQ.Store(flags&frame.FecCfgHARQ != 0)
		l.rest.Store(flags&frame.FecCfgRest != 0)
		l.wide.Store(flags&(frame.FecCfgRest|frame.FecCfgWide) != 0)
		if flags&frame.FecCfgKeep != 0 {
			// The peer has counted nothing: what was asked before stands, if
			// it is no less than the least the peer will have.
			l.mu.Lock()
			if l.redundancy < redundancy {
				l.redundancy = min(redundancy, l.maxGen)
			}
			l.mu.Unlock()
			return nil
		}
		return []Event{{Type: EventFecCfg, Redundancy: redundancy, LossPPM: lossQ16ToPPM(binary.BigEndian.Uint16(v[2:]))}}
	case frame.FieldShape:
		if len(v) < 6 {
			return nil
		}
		return []Event{{Type: EventShapeCfg,
			Win:     sizing.Window{Lo: int(binary.BigEndian.Uint16(v)), Hi: int(binary.BigEndian.Uint16(v[2:]))},
			MaxWire: int(binary.BigEndian.Uint16(v[4:]))}}
	case frame.FieldCarry:
		if len(v) < 1 {
			return nil
		}
		return []Event{{Type: EventCarry, Carry: int(v[0] &^ (CarryAlone | CarryFew)), Alone: v[0]&CarryAlone != 0, Few: v[0]&CarryFew != 0}}
	case frame.FieldPorts:
		ports := make([]uint16, 0, len(v)/2)
		for ; len(v) >= 2 && len(ports) < frame.MaxPorts; v = v[2:] {
			ports = append(ports, binary.BigEndian.Uint16(v))
		}
		return []Event{{Type: EventPorts, Ports: ports}}
	case frame.FieldAddrs4, frame.FieldAddrs6:
		size := 4
		if tag == frame.FieldAddrs6 {
			size = 16
		}
		ev := Event{Type: EventAddrs, Six: tag == frame.FieldAddrs6}
		for ; len(v) >= size+1; v = v[size+1:] {
			a, _ := netip.AddrFromSlice(v[:size])
			if p, err := a.Prefix(int(v[size])); err == nil {
				ev.Addrs = append(ev.Addrs, p)
			}
		}
		return []Event{ev}
	case frame.FieldPlace:
		return []Event{{Type: EventPlace, InPlaceOf: append([]byte(nil), v...)}}
	case frame.FieldEvery:
		if len(v) >= 4 {
			l.ctl.every.Store(int64(binary.BigEndian.Uint32(v)) * int64(time.Microsecond))
		}
	case frame.FieldHave:
		if len(v) == len(l.had.v)+4 {
			l.had.Lock()
			l.had.v, l.had.half, l.had.said = [8]byte(v), binary.BigEndian.Uint32(v[len(l.had.v):]), true
			l.had.Unlock()
			return []Event{{Type: EventHave}}
		}
	case frame.FieldFrom:
		if len(v) == 1+4+2 || len(v) == 1+16+2 {
			a, _ := netip.AddrFromSlice(v[1 : len(v)-2])
			l.had.Lock()
			l.had.from = netip.AddrPortFrom(a, binary.BigEndian.Uint16(v[len(v)-2:]))
			l.had.Unlock()
			return []Event{{Type: EventFrom}}
		}
	}
	return nil
}

// reported takes a report of what the peer has received on one path.
// wake: tell those waiting on the account (OnReport). A report that comes
// with a stream packet need not: the stream layer takes a turn for the
// packet, and a second for the report sent its packets in two smaller
// batches -- a fifth more system calls, measured, for the same packets. (A
// stream packet carried bare for another session wakes nobody here: what
// waits on this account then goes at its next pacing or probe timer.)
func (l *Link) reported(a frame.Ack, now time.Time, wake bool) {
	if a.Path >= crypto.MaxPaths {
		return
	}
	if !l.timed.Load() {
		// One this end did not ask to measure by -- a keepalive's answer --
		// says the path is there: what was asked on it is answered.
		l.ps.mu.Lock()
		s := &l.ps.send[a.Path]
		s.asked, s.dead, s.mute = 0, false, false
		l.ps.mu.Unlock()
		return
	}
	p := l.paths[a.Path]
	l.pathReporting(a.Path, now)
	told := p.est.OnAck(cc.Ack{
		Ctr: a.Ctr, Number: crypto.ParseCounter(a.Ctr).Number,
		Packets: a.Packets, Bytes: a.Bytes,
		RecvAt: time.Duration(a.RecvAt) * time.Microsecond,
		Hold:   time.Duration(a.Hold) * time.Microsecond,
	}, now)
	if l.along != nil {
		p.fates.told(crypto.ParseCounter(a.Ctr).Number, a.Came, told.Queue, now)
	}
	l.reached(a.Path, crypto.ParseCounter(a.Ctr).Number, a.Came, told, now)
	if told.Vanished > 0 && told.Vanished != told.Drops { // and longer ones come
		l.vanished.Store(int32(told.Vanished))
		l.By(now)
	}
	l.pathAcked(a.Path, now)
	if fs := l.onReport.Load(); fs != nil && wake {
		for _, f := range *fs {
			(*f)()
		}
	}
}

// Vanished is a length, about, of which nothing this end sends arrives any more, though
// others do; 0 where there is none, or it has been said. The alarm goes off when there is.
func (l *Link) Vanished() int { return int(l.vanished.Swap(0)) }

// OnReport has f called, too, when a report of this end's sending has been
// taken, until stop is: the doorbell of a sender that waits on the path's
// account to let it send more. The link holds what f refers to for as long.
func (l *Link) OnReport(f func()) (stop func()) {
	change := func(to func([]*func()) []*func()) {
		for {
			old := l.onReport.Load()
			var fs []*func()
			if old != nil {
				fs = slices.Clone(*old)
			}
			if fs = to(fs); l.onReport.CompareAndSwap(old, &fs) {
				return
			}
		}
	}
	change(func(fs []*func()) []*func() { return append(fs, &f) })
	return func() {
		change(func(fs []*func()) []*func() {
			return slices.DeleteFunc(fs, func(g *func()) bool { return g == &f })
		})
	}
}

// ReportNow has a report go with the next datagram of each path traffic has
// arrived on since its last report, and of path, which that datagram goes on:
// for the layer above when its own acknowledgement goes, so that the peer
// hears of its packets and of the path at once. (A path that carries
// keepalives alone is reported when that is due, on the path itself: its
// round trip is then its own.) Nothing is owed a peer that has not asked for
// reports.
//
// again: the layer above says its last again, in case that was lost. The
// reports that went with it were lost with it, and go again too, though
// nothing has arrived since. (They did not, and a sender heard of its
// packets from the layer above while its account of the path still held
// them on their way: the window they filled did not open.)
func (l *Link) ReportNow(path uint8, again bool) {
	if l.ctl.every.Load() == 0 {
		return
	}
	var news uint32
	l.rmu.Lock()
	for i, p := range l.paths {
		if p.pkts != p.toldPkts && (i == int(path) || !p.dataAt.Before(p.toldAt)) {
			news |= 1 << i
		}
	}
	if again {
		news |= l.retold
	} else {
		l.retold = news
	}
	l.rmu.Unlock()
	if news != 0 {
		l.ctl.owed.Or(news)
	}
}

// AskHops asks the peer, a relay, how the hops beyond it are doing, unless
// it has been asked and has yet to answer: the answer is an EventHops. It
// reports whether the question now waits for a datagram to ride.
func (l *Link) AskHops() bool {
	c := &l.ctl
	now := time.Now().UnixNano()
	if at := c.hopsAt.Load(); at != 0 && now-at < int64(l.retell(1)) {
		return false
	}
	c.hopsAt.Store(now)
	c.due.Or(dueAsk)
	l.By(time.Now())
	return true
}

// HopsFrom has f answer a peer that asks how the hops beyond this end are
// doing: this end's own hop onward as hop 0.
func (l *Link) HopsFrom(f func() []HopStatus) { l.ctl.hopsFrom.Store(&f) }

func appendHops(b []byte, hops []HopStatus) []byte {
	for _, hs := range hops {
		if len(b)+frame.HopLen > 255 {
			break
		}
		b = append(b, uint8(min(max(hs.Hop, 0), 0xFF)))
		b = binary.BigEndian.AppendUint16(b, uint16(min(max(hs.MinRTT.Milliseconds(), 0), 0xFFFF)))
		b = binary.BigEndian.AppendUint16(b, uint16(min(max(hs.Loss*65535+0.5, 0), 0xFFFF)))
		b = binary.BigEndian.AppendUint32(b, uint32(min(max(hs.BtlBw*8/1000+0.5, 0), 0xFFFFFFFF)))
		b = binary.BigEndian.AppendUint16(b, u16Clamp(hs.Win.Lo))
		b = binary.BigEndian.AppendUint16(b, u16Clamp(hs.Win.Hi))
	}
	return b
}

func parseHops(v []byte) []HopStatus {
	hops := make([]HopStatus, 0, len(v)/frame.HopLen)
	for ; len(v) >= frame.HopLen; v = v[frame.HopLen:] {
		hops = append(hops, HopStatus{
			Hop:    int(v[0]),
			MinRTT: time.Duration(binary.BigEndian.Uint16(v[1:])) * time.Millisecond,
			Loss:   float64(binary.BigEndian.Uint16(v[3:])) / 65535,
			BtlBw:  float64(binary.BigEndian.Uint32(v[5:])) * 1000 / 8,
			Win:    sizing.Window{Lo: int(binary.BigEndian.Uint16(v[9:])), Hi: int(binary.BigEndian.Uint16(v[11:]))},
		})
	}
	return hops
}

// The declarations, as this end makes them. Each returns whether it changed
// what stands; Tell, or the next datagram with room, carries it.

// AskFEC asks the peer for redundancy repairs to a generation, with the
// loss this end sees of what the peer sends and the frame.FecCfg flags.
func (l *Link) AskFEC(redundancy, lossPPM int, flags uint8) bool {
	if l.harqOn {
		flags |= frame.FecCfgHARQ
	}
	v := binary.BigEndian.AppendUint16(nil, u16Clamp(redundancy))
	v = binary.BigEndian.AppendUint16(v, lossPPMToQ16(lossPPM))
	return l.declare(frame.FieldFEC, append(v, flags))
}

// AskShape asks the peer to keep what it sends out of win and under maxWire.
func (l *Link) AskShape(win sizing.Window, maxWire int) bool {
	v := binary.BigEndian.AppendUint16(nil, u16Clamp(win.Lo))
	v = binary.BigEndian.AppendUint16(v, u16Clamp(win.Hi))
	return l.declare(frame.FieldShape, binary.BigEndian.AppendUint16(v, u16Clamp(maxWire)))
}

// CarryAlone, with what SayCarry says, puts the server's traffic on the path
// apart (Apart), where the session has one.
const CarryAlone = 0x80

// CarryFew, with it, says that the client tries flows though the server has
// one port, by another of its addresses: so its traffic, too, is to go by the
// best few.
const CarryFew = 0x40

// SayCarry tells a server the most paths that may carry traffic at once (0:
// no limit); it answers with its ports.
func (l *Link) SayCarry(carry int) bool {
	return l.declare(frame.FieldCarry, []byte{uint8(min(max(carry, 0), 255))})
}

// SayPorts tells a client the ports this end listens on.
func (l *Link) SayPorts(ports []uint16) bool {
	if len(ports) > frame.MaxPorts {
		ports = ports[:frame.MaxPorts]
	}
	v := make([]byte, 0, 2*len(ports))
	for _, p := range ports {
		v = binary.BigEndian.AppendUint16(v, p)
	}
	return l.declare(frame.FieldPorts, v)
}

// SayAddrs tells a server the inner networks this end holds, of both
// families: all of them each time, so that one left out is one given up.
func (l *Link) SayAddrs(addrs []netip.Prefix) bool {
	var v4, v6 []byte
	for _, p := range addrs {
		a := p.Addr().Unmap()
		if a.Is4() {
			b := a.As4()
			v4 = append(append(v4, b[:]...), byte(p.Bits()))
		} else if a.Is6() {
			b := a.As16()
			v6 = append(append(v6, b[:]...), byte(p.Bits()))
		}
	}
	// As many as a field holds: fifty of the one, fourteen of the other.
	changed := l.declare(frame.FieldAddrs4, v4[:min(len(v4), 250)])
	return l.declare(frame.FieldAddrs6, v6[:min(len(v6), 238)]) || changed
}

// SayInPlaceOf tells a server that this session takes the place of old, a
// session of the same two ends: with a datagram of old's that names this
// one, which only an end with the keys of both can have made.
func (l *Link) SayInPlaceOf(old *Link) bool {
	return l.declare(frame.FieldPlace, old.sealWith(old.ps.pick(), frame.BuildKeepMoved(l.ID()), 0, false))
}

// SayHave tells the peer, a node of the same network, the digest of all this
// end holds of it, and this end's half of their talk's name; Had is what the peer
// last told of its own.
func (l *Link) SayHave(digest [8]byte, half uint32) bool {
	return l.declare(frame.FieldHave, binary.BigEndian.AppendUint32(digest[:], half))
}

func (l *Link) Had() (digest [8]byte, half uint32, said bool) {
	l.had.Lock()
	defer l.had.Unlock()
	return l.had.v, l.had.half, l.had.said
}

// SayFrom tells the peer where this end sees its packets come from; SeenFrom is
// what the peer has told of that, the zero value before it has.
func (l *Link) SayFrom(a netip.AddrPort) bool {
	b := a.Addr().Unmap().AsSlice()
	v := append([]byte{byte(len(b))}, b...)
	return l.declare(frame.FieldFrom, binary.BigEndian.AppendUint16(v, a.Port()))
}

func (l *Link) SeenFrom() netip.AddrPort {
	l.had.Lock()
	defer l.had.Unlock()
	return l.had.from
}
