// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
)

// deliverAll decodes every datagram at the other end.
func deliverAll(t *testing.T, to *Link, wires [][]byte) {
	t.Helper()
	for _, w := range wires {
		if _, err := to.Decode(w); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
}

// taken has the end a datagram is for take it, and says what it was: the
// frame's type, whether it asked for a report, its fields by tag, and what
// the end made of it.
func taken(t *testing.T, by *Link, wire []byte) (typ frame.Type, want bool, fields map[byte][]byte, evs []Event) {
	t.Helper()
	by.decodeMu.Lock()
	defer by.decodeMu.Unlock()
	pl, packet, err := by.sess.OpenPacket(wire)
	if err != nil {
		t.Fatal(err)
	}
	body, rest, want, err := frame.Split(append([]byte(nil), pl...))
	if err != nil {
		t.Fatal(err)
	}
	fields = map[byte][]byte{}
	for len(rest) > 0 {
		tag, v, more, ok := frame.NextField(rest)
		if !ok {
			t.Fatalf("fields cut short: %x", rest)
		}
		fields[tag], rest = v, more
	}
	evs, _, err = by.opened(nil, pl, packet, wire, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return frame.TypeOf(body), want, fields, evs
}

func report(t *testing.T, fields map[byte][]byte) frame.Ack {
	t.Helper()
	a, ok := frame.ParseAck(fields[frame.FieldReport])
	if !ok {
		t.Fatalf("no report among the fields %v", fields)
	}
	return a
}

// late is Tell when what there is to say has waited for a datagram to go with.
func late(l *Link) [][]byte { return l.tell(time.Now().Add(rideFor), new(due)) }

// settle passes between two ends what each has to say by itself until
// neither has, and returns the datagrams that went each way.
func settle(t *testing.T, a, b *Link) (toB, toA [][]byte) {
	t.Helper()
	for i := 0; i < 8; i++ {
		fromA, fromB := late(a), late(b)
		if len(fromA)+len(fromB) == 0 {
			return toB, toA
		}
		deliverAll(t, b, fromA)
		deliverAll(t, a, fromB)
		toB, toA = append(toB, fromA...), append(toA, fromB...)
	}
	t.Fatal("two ends with nothing new to say went on telling each other")
	return nil, nil
}

// dueNow has what an end's peer wants of it come due on every path: the
// clock of a test may not move between two rounds.
func dueNow(l *Link) {
	l.rmu.Lock()
	for _, p := range l.paths {
		p.toldAt = time.Time{}
	}
	l.rmu.Unlock()
}

// An end is told what has arrived when it has said it wants to be, and not
// otherwise: when its packets arrive, and then no oftener than it said.
// What it is told is the totals. Its packets do the asking by arriving:
// none of them says anything.
func TestAReportGoesToAnEndThatWantsThem(t *testing.T) {
	a, b := pair(t)
	sent, bytes := 0, 0
	send := func(swap bool) {
		var wires [][]byte
		for i := 0; i < 3; i++ {
			w, err := a.Encode([]byte("some application data"))
			if err != nil {
				t.Fatal(err)
			}
			wires = append(wires, w...)
		}
		if swap {
			// The last overtakes the one before it: what is told is the
			// highest that arrived, not the latest.
			last := len(wires) - 1
			wires[last-1], wires[last] = wires[last], wires[last-1]
		}
		for _, w := range wires {
			if _, want, fields, _ := taken(t, b, w); want || len(fields) != 0 {
				t.Fatalf("a datagram of the application's asked (%v) or told (%v)", want, fields)
			}
			sent, bytes = sent+1, bytes+len(w)
		}
	}
	send(false)
	if told := b.Tell(); len(told) != 0 || b.Due() {
		t.Fatalf("%d datagrams to an end that wants none", len(told))
	}

	a.WantReports(time.Hour)
	said, _ := settle(t, a, b)
	for _, w := range said {
		sent, bytes = sent+1, bytes+len(w)
	}
	if len(said) == 0 || b.Due() {
		t.Fatalf("%d datagrams to say that reports are wanted; a report owed for the saying: %v", len(said), b.Due())
	}
	send(true)
	if !b.Due() {
		t.Fatal("packets arrived of an end that wants reports, and none is owed")
	}
	told := b.Tell()
	if len(told) != 1 {
		t.Fatalf("%d datagrams for one path's report", len(told))
	}
	typ, want, fields, _ := taken(t, a, told[0])
	if r := report(t, fields); typ != frame.TypeNone || want || r.Path != 0 || r.Packets != uint64(sent) || r.Bytes != uint64(bytes) || r.Ctr != uint64(sent-1) {
		t.Fatalf("frame %v, asking %v, report %+v after %d datagrams of %d bytes in all", typ, want, r, sent, bytes)
	}
	send(false)
	if again := b.Tell(); len(again) != 0 || b.Due() {
		t.Fatalf("%d datagrams more within the hour the end wants one report in", len(again))
	}
}

// What is owed rides the next datagram that has room, and is then owed no
// more; one with no room goes as it is, and the report by itself.
func TestAReportRidesWhatIsGoing(t *testing.T) {
	a, b := pair(t)
	a.WantReports(time.Hour)
	settle(t, a, b)
	wires, _ := a.Encode([]byte("x"))
	deliverAll(t, b, wires)
	back, err := b.Encode([]byte("an answer of the application's"))
	if err != nil || len(back) != 1 {
		t.Fatal(len(back), err)
	}
	if b.Due() || len(b.Tell()) != 0 {
		t.Fatal("told twice: behind the datagram and by itself")
	}
	typ, _, fields, evs := taken(t, a, back[0])
	if r := report(t, fields); typ != frame.TypeData || r.Packets != 2 {
		t.Fatalf("frame %v with report %+v", typ, r)
	}
	if len(evs) != 1 || evs[0].Type != EventData || string(evs[0].Data) != "an answer of the application's" {
		t.Fatalf("the datagram the report rode: %+v", evs)
	}

	// No room: the largest datagram the path takes.
	dueNow(b)
	wires, _ = a.Encode([]byte("y"))
	deliverAll(t, b, wires)
	full := make([]byte, b.Params().MaxWire-b.Params().Overhead-frame.DataShort)
	back, err = b.Encode(full)
	if err != nil || len(back) != 1 || len(back[0]) != b.Params().MaxWire {
		t.Fatalf("%d datagrams, the first of %d bytes, %v", len(back), len(back[0]), err)
	}
	if _, _, fields, _ := taken(t, a, back[0]); len(fields) != 0 {
		t.Fatalf("fields %v behind a datagram with no room", fields)
	}
	if told := b.Tell(); len(told) != 1 {
		t.Fatalf("%d datagrams for the report that found no room", len(told))
	}
}

// The round trip a sender measures leaves out the time its report sat at the
// other end: here 80 ms, on a path that takes none.
func TestRoundTripLeavesOutTheTimeTheReportWasHeld(t *testing.T) {
	a, b := pair(t)
	a.WantReports(time.Hour)
	settle(t, a, b)
	wires, err := a.Encode([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	deliverAll(t, b, wires)
	time.Sleep(80 * time.Millisecond)
	deliverAll(t, a, b.Tell())
	if rtt := a.MinRTT(); rtt <= 0 || rtt > 40*time.Millisecond {
		t.Fatalf("round trip measured as %v; the report was held 80 ms and the path takes no time", rtt)
	}
}

// What carries a report by itself calls for none: two ends that both want
// reports, with nothing else to say to each other, fall silent after one.
func TestAReportCallsForNone(t *testing.T) {
	a, b := pair(t)
	a.WantReports(time.Microsecond) // of every packet, by the clock
	b.WantReports(time.Microsecond)
	_, toA := settle(t, a, b)
	got := len(toA)
	wires, err := a.Encode([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	deliverAll(t, b, wires)
	first := b.Tell()
	if len(first) != 1 {
		t.Fatalf("%d reports of one datagram", len(first))
	}
	if _, want, _, _ := taken(t, a, first[0]); want {
		t.Fatal("a report asks for a report")
	}
	got++
	if back := a.Tell(); len(back) != 0 || a.Due() {
		t.Fatalf("an end that received only a report sent %d datagrams", len(back))
	}
	// The report still counts as a packet received on the path: the totals
	// are of everything, so that loss is measured on everything sent.
	wires, _ = b.Encode([]byte("y"))
	deliverAll(t, a, wires)
	got += len(wires)
	told := a.Tell()
	if len(told) != 1 {
		t.Fatalf("%d reports", len(told))
	}
	if _, _, fields, _ := taken(t, b, told[0]); report(t, fields).Packets != uint64(got) {
		t.Fatalf("the report counts %d packets; %d arrived, a report among them", report(t, fields).Packets, got)
	}
}

// A path that carries no traffic is measured by keepalives with nothing
// behind them and no asking: the end that wants reports is told of them as
// often as it said it wants reports, and not once for each.
func TestAPathsProbesAreReportedAsOftenAsWanted(t *testing.T) {
	a, b := pair(t)
	a.WantReports(time.Hour)
	toB, _ := settle(t, a, b)
	for i := range 3 { // the first is told of with what next goes: nothing of the path has been for an hour
		typ, want, fields, evs := taken(t, b, probe(a))
		if typ != frame.TypeKeepalive || want || len(fields) != 0 {
			t.Fatalf("a keepalive that asks nothing: frame %v, asking %v, fields %v", typ, want, fields)
		}
		if n := len(said(evs, EventAnswer)); n != 0 || b.Due() != (i == 0) {
			t.Fatalf("keepalive %d within the hour: answered %d times, a report due: %v", i+1, n, b.Due())
		}
		if i > 0 {
			continue
		}
		if _, _, fields, _ := taken(t, a, b.TellOn(0)); report(t, fields).Packets != uint64(len(toB)+1) {
			t.Fatalf("the report counts %d packets; %d arrived", report(t, fields).Packets, len(toB)+1)
		}
	}
	if again := b.Tell(); len(again) != 0 || b.Due() {
		t.Fatalf("%d datagrams more within the hour", len(again))
	}
}

// A keepalive is a datagram of nothing that asks; the end that takes it is
// told to answer at once, and the answer is what has arrived. An end that
// measures nothing keeps no record for it.
func TestAKeepaliveAsksAndIsAnswered(t *testing.T) {
	a, b := pair(t)
	typ, want, fields, evs := taken(t, b, a.Keepalive())
	if typ != frame.TypeKeepalive || !want || len(fields) != 0 {
		t.Fatalf("a keepalive: frame %v, asking %v, fields %v", typ, want, fields)
	}
	if len(evs) != 2 || evs[0].Type != EventKeepalive || evs[1].Type != EventAnswer || evs[1].Path != 0 {
		t.Fatalf("events %+v", evs)
	}
	w := b.TellOn(0)
	if w == nil {
		t.Fatal("nothing to answer with")
	}
	typ, want, fields, evs = taken(t, a, w)
	if typ != frame.TypeNone || want || report(t, fields).Packets != 1 {
		t.Fatalf("the answer: frame %v, asking %v, fields %v", typ, want, fields)
	}
	for _, ev := range evs {
		if ev.Type == EventAnswer {
			t.Fatal("an answer is to be answered")
		}
	}
	if a.timed.Load() {
		t.Fatal("a keepalive's answer has an end that measures nothing record its sends")
	}
	if b.TellOn(0) != nil {
		t.Fatal("answered twice")
	}
	// A path's probe asks nothing.
	if _, want, _, evs := taken(t, b, probe(a)); want || len(evs) != 1 || evs[0].Type != EventKeepalive {
		t.Fatalf("a probe: asking %v, events %+v", want, evs)
	}
}

// A report says how long it was held after the packet it names arrived. The
// packet may arrive while the report waits for the lock the arrival is
// written down under: the clock is read once the lock is had, or that time
// comes out before zero, goes on the wire as 71 minutes, and is taken off a
// round trip by the end that reads it.
func TestAReportIsNotHeldSinceBeforeItsPacketArrived(t *testing.T) {
	a, b := pair(t)
	b.rmu.Lock()
	b.ctl.owed.Or(1)
	made := make(chan []byte, 1)
	go func() { made <- b.TellOn(0) }()
	time.Sleep(20 * time.Millisecond) // TellOn is at the lock
	b.paths[0].high, b.paths[0].highAt, b.paths[0].pkts = 1, time.Now(), 1
	b.rmu.Unlock()
	w := <-made
	if w == nil {
		t.Fatal("no report")
	}
	if _, _, fields, _ := taken(t, a, w); report(t, fields).Hold > 1_000_000 {
		t.Fatalf("a report made at once says it was held %d microseconds", report(t, fields).Hold)
	}
}

// probe is a keepalive that asks nothing, as PathProbes measures a path by.
func probe(l *Link) []byte { return l.sealOn(l.ps.pick(), []byte{byte(frame.TypeKeepalive)}) }
