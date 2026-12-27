// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// said picks, out of what a datagram gave, the events of one type.
func said(evs []Event, typ EventType) (out []Event) {
	for _, ev := range evs {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

// overdue has every declaration of l that has not been named due again now.
func overdue(l *Link) {
	l.ctl.mu.Lock()
	for i := range l.ctl.mine {
		l.ctl.mine[i].again = time.Time{}
	}
	l.ctl.mu.Unlock()
}

// Whoever has a stream connection's packet answers it in a moment, and what the end has to
// say meanwhile -- a naming, a word of its own -- goes with that answer. If none goes, it goes
// by itself, soon after. A report that is due goes at once: a rate control waits for it.
func TestWhatThereIsToSayGoesWithTheAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := pair(t)
		packet := func() (w []byte, answers int) {
			t.Helper()
			w, err := a.EncodeStream(7, append([]byte{1, 0}, make([]byte, 300)...), false)
			if err != nil {
				t.Fatal(err)
			}
			evs, err := b.Decode(w)
			if err != nil {
				t.Fatal(err)
			}
			return w, len(said(evs, EventAnswer))
		}
		for i, answered := range []bool{true, false} {
			time.Sleep(time.Second)
			packet()
			b.Round(time.Now()) // its report goes, and none is due for a while
			time.Sleep(ReportEvery / 4)
			a.AskFEC(1+i, 0, 0)
			w, answers := packet()
			if answers != 0 {
				t.Fatal("a packet that is answered in a moment is answered by itself")
			}
			var err error
			b.SayPorts([]uint16{443, uint16(444 + i)})
			told := func(w []byte) {
				t.Helper()
				if _, _, fields, _ := taken(t, a, w); fields[frame.FieldSeen] == nil || fields[frame.FieldPorts] == nil {
					t.Errorf("answered %v: a naming and a word were due, and it says %v", answered, fields)
				}
			}
			if answered {
				time.Sleep(rideFor - time.Millisecond)
				if w, err = b.EncodeStream(7, []byte{0, 1, 0x0f}, false); err != nil {
					t.Fatal(err)
				}
				told(w)
				deliverAll(t, b, a.Tell()) // its naming
				time.Sleep(lateAtLeast)
				if ws := b.Round(time.Now()); len(ws) != 0 {
					t.Errorf("%d datagrams of what went with the answer", len(ws))
				}
				continue
			}
			from := time.Now()
			<-b.Alarm()
			if wait := time.Since(from); wait < rideFor || wait > lateAtLeast {
				t.Errorf("it waits %v for an answer to go with", wait)
			}
			if ws := b.Round(time.Now()); len(ws) != 1 {
				t.Errorf("with nothing to go with, %d datagrams go", len(ws))
			} else {
				told(ws[0])
			}
		}
		a.WantReports(ReportEvery)
		settle(t, a, b)
		time.Sleep(time.Second)
		if _, answers := packet(); answers != 1 {
			t.Error("a report that is due waits")
		}
	})
}

// The end that answered the handshake says nothing until something of the other's has come,
// and then all it has to say in one datagram, of the length it is told to have.
func TestTheEndThatAnsweredWaitsToBeSpokenTo(t *testing.T) {
	a, b := pair(t)
	b.Answered()
	b.PadWords(300)
	b.AskFEC(1, 0, 0)
	b.SayPorts([]uint16{443, 444})
	b.WantReports(time.Second)
	if ws := append(late(b), b.EncodeShapeCfg(sizing.Window{}, 1452)); len(ws) != 1 || ws[0] != nil {
		t.Fatalf("it speaks to nobody: %d datagrams", len(ws))
	}
	a.PadWords(73)
	a.SayCarry(3)
	words := late(a)
	if len(words) != 1 || len(words[0]) != 73 {
		t.Fatalf("the first words are %d datagrams, want one of 73 bytes", len(words))
	}
	evs, err := b.Decode(words[0])
	if err != nil || len(said(evs, EventAnswer)) != 1 {
		t.Fatalf("spoken to, it does not answer at once: %+v, %v", evs, err)
	}
	answer := b.TellOn(0)
	if len(answer) != 300 {
		t.Errorf("the answer is of %d bytes, want 300", len(answer))
	}
	if evs, err = a.Decode(answer); err != nil || len(said(evs, EventPorts)) != 1 || len(said(evs, EventShapeCfg)) != 1 {
		t.Errorf("the answer does not say all there was to say: %+v, %v", evs, err)
	}
	if ws := b.Tell(); len(ws) != 0 {
		t.Errorf("%d datagrams more", len(ws))
	}
}

// A declaration goes when it is made, with a version; one that stands is not
// made again; and it goes again, the same, until the peer has named it.
func TestADeclarationGoesUntilItIsNamed(t *testing.T) {
	a, b := pair(t)
	win := sizing.Window{Lo: 312, Hi: 532}
	first := a.EncodeShapeCfg(win, 1452)
	if first == nil {
		t.Fatal("a declaration made for the first time went nowhere")
	}
	if a.EncodeShapeCfg(win, 1452) != nil {
		t.Fatal("a declaration that stands was made again")
	}
	if told := a.Tell(); len(told) != 0 {
		t.Fatalf("%d datagrams before the time to say it again", len(told))
	}
	// The first is lost. When its time comes it goes again, by itself.
	overdue(a)
	again := a.Tell()
	if len(again) != 1 {
		t.Fatalf("%d datagrams when an unnamed declaration is due again", len(again))
	}
	typ, want, fields, evs := taken(t, b, again[0])
	v := fields[frame.FieldShape]
	if typ != frame.TypeNone || want || len(v) != 8 || binary.BigEndian.Uint16(v) != 1 {
		t.Fatalf("frame %v, asking %v, fields %v", typ, want, fields)
	}
	if sh := said(evs, EventShapeCfg); len(sh) != 1 || sh[0].Win != win || sh[0].MaxWire != 1452 || len(said(evs, EventAnswer)) != 1 {
		t.Fatalf("events %+v", evs)
	}
	// The peer names it at once: it was told by a datagram of nothing else.
	naming := b.TellOn(0)
	if naming == nil {
		t.Fatal("nothing names the declaration")
	}
	_, _, fields, evs = taken(t, a, naming)
	if !bytes.Equal(fields[frame.FieldSeen], []byte{frame.FieldShape, 0, 1}) || len(evs) != 0 {
		t.Fatalf("the naming: fields %v, events %+v", fields, evs)
	}
	overdue(a)
	if told := a.Tell(); len(told) != 0 {
		t.Fatalf("%d datagrams of a declaration the peer has named", len(told))
	}
	if b.Due() || len(b.Tell()) != 0 {
		t.Fatal("named twice")
	}

	// A new value is a new version, and the old naming does not cover it.
	second := a.EncodeShapeCfg(win, 1400)
	if second == nil {
		t.Fatal("a changed declaration went nowhere")
	}
	if _, _, fields, _ := taken(t, b, second); binary.BigEndian.Uint16(fields[frame.FieldShape]) != 2 {
		t.Fatalf("the second version: %v", fields)
	}
	overdue(a)
	if told := a.Tell(); len(told) != 1 {
		t.Fatalf("%d datagrams of the second version, which the peer has not named", len(told))
	}
}

// Until it is named, a declaration goes behind every datagram that has room
// for it: the first copy may be lost, and the next datagram carries another.
// The peer names the first it sees at once, and the copies after it with
// what it next sends, not each with a datagram of its own.
func TestAnUnnamedDeclarationRidesWhatIsGoing(t *testing.T) {
	a, b := pair(t)
	if a.EncodeShapeCfg(sizing.Window{Lo: 312, Hi: 532}, 1452) == nil { // by itself, and lost
		t.Fatal("a declaration made for the first time went nowhere")
	}
	var wires [][]byte
	for i := 0; i < 3; i++ {
		w, err := a.Encode([]byte("x"))
		if err != nil || len(w) != 1 {
			t.Fatal(len(w), err)
		}
		wires = append(wires, w[0])
	}
	// The first of the application's is lost as well; the second arrives.
	_, _, fields, evs := taken(t, b, wires[1])
	if fields[frame.FieldShape] == nil || len(said(evs, EventShapeCfg)) != 1 || len(said(evs, EventAnswer)) != 1 || len(said(evs, EventData)) != 1 {
		t.Fatalf("the first copy to arrive: fields %v, events %+v", fields, evs)
	}
	_, _, fields, evs = taken(t, b, wires[2])
	if fields[frame.FieldShape] == nil || len(said(evs, EventShapeCfg)) != 0 || len(said(evs, EventAnswer)) != 0 {
		t.Fatalf("a copy after it: fields %v, events %+v; it is to be there, taken no second time, and answered by no datagram of its own", fields, evs)
	}
	back, err := b.Encode([]byte("y"))
	if err != nil || len(back) != 1 {
		t.Fatal(len(back), err)
	}
	if _, _, fields, _ := taken(t, a, back[0]); !bytes.Equal(fields[frame.FieldSeen], []byte{frame.FieldShape, 0, 1}) {
		t.Fatalf("what the peer next sent names %v", fields[frame.FieldSeen])
	}
	w, _ := a.Encode([]byte("x"))
	if _, _, fields, _ := taken(t, b, w[0]); len(fields) != 0 || a.Due() {
		t.Fatalf("named, and still said: %v", fields)
	}
}

// How long a naming takes is learned from a declaration said once; one that
// went along with an answer before its time was not said a second time.
func TestTheTimeANamingTakesIsLearned(t *testing.T) {
	a, b := pair(t)
	a.SetHandshakeRTT(time.Second) // nothing is due again while the test runs
	b.SetHandshakeRTT(time.Second)
	a.WantReports(time.Hour)
	b.WantReports(time.Hour)
	fromA, fromB := late(a), late(b)
	time.Sleep(3 * time.Millisecond)
	deliverAll(t, b, fromA)
	deliverAll(t, a, fromB)
	fromA, fromB = a.Tell(), b.Tell() // each names the other's, with its own behind
	if len(fromA) != 1 || len(fromB) != 1 {
		t.Fatalf("%d and %d datagrams to name a declaration", len(fromA), len(fromB))
	}
	deliverAll(t, b, fromA)
	deliverAll(t, a, fromB)
	if a.ctl.round.Load() <= 0 || b.ctl.round.Load() <= 0 {
		t.Fatalf("namings took %v and %v by the ends' reckoning", time.Duration(a.ctl.round.Load()), time.Duration(b.ctl.round.Load()))
	}
	// The copy that went along is named once more, and that is the end of it.
	if toB, toA := settle(t, a, b); len(toB) > 1 || len(toA) > 1 || a.Due() || b.Due() {
		t.Fatalf("%d and %d datagrams more; still due: %v, %v", len(toB), len(toA), a.Due(), b.Due())
	}
}

// A repeat is named again and not taken again; a version overtaken on the
// way is neither taken nor does it name anything but the newest.
func TestADeclarationIsTakenOnce(t *testing.T) {
	a, b := pair(t)
	v1 := a.EncodeShapeCfg(sizing.Window{Lo: 300, Hi: 500}, 1452)
	v2 := a.EncodeShapeCfg(sizing.Window{Lo: 310, Hi: 510}, 1452)
	overdue(a)
	v2again := a.Tell()
	if v1 == nil || v2 == nil || len(v2again) != 1 {
		t.Fatal("the datagrams were not made")
	}
	_, _, _, evs := taken(t, b, v2)
	if sh := said(evs, EventShapeCfg); len(sh) != 1 || sh[0].Win.Lo != 310 {
		t.Fatalf("the second version, come first: %+v", evs)
	}
	b.TellOn(0)
	for name, w := range map[string][]byte{"the version before it": v1, "the same again": v2again[0]} {
		_, _, _, evs := taken(t, b, w)
		if len(said(evs, EventShapeCfg)) != 0 || len(said(evs, EventAnswer)) != 1 {
			t.Fatalf("%s: %+v; it came by itself, and is to be named at once and not taken", name, evs)
		}
		naming := b.TellOn(0)
		if naming == nil {
			t.Fatalf("%s was not named", name)
		}
		if _, _, fields, _ := taken(t, a, naming); !bytes.Equal(fields[frame.FieldSeen], []byte{frame.FieldShape, 0, 2}) {
			t.Fatalf("after %s the peer names %v, not version 2", name, fields[frame.FieldSeen])
		}
	}
}

// What each declaration says reaches the other end as it was said.
func TestWhatIsDeclared(t *testing.T) {
	a, b := pair(t)
	a.EnableFEC(16, 1)
	b.EnableFEC(16, 1)
	old, oldPeer := pair(t)
	take := func(w []byte) []Event {
		t.Helper()
		if w == nil {
			t.Fatal("no datagram")
		}
		_, _, _, evs := taken(t, b, w)
		return evs
	}

	evs := take(a.EncodeFecCfg(3, 125_000))
	if fc := said(evs, EventFecCfg); len(fc) != 1 || fc[0].Redundancy != 3 || fc[0].LossPPM < 124_000 || fc[0].LossPPM > 126_000 || b.Resting() {
		t.Fatalf("an asking for three repairs: %+v", evs)
	}
	take(a.EncodeFecRest(1))
	if !b.Resting() || !b.wide.Load() {
		t.Fatal("asked to rest, the peer does not")
	}
	evs = take(a.EncodeFecKeep(2, true))
	if len(said(evs, EventFecCfg)) != 0 || b.Resting() || !b.wide.Load() || b.Redundancy() != 2 {
		t.Fatalf("asked to keep what it sends, no fewer than two: resting %v, wide %v, redundancy %d, %+v", b.Resting(), b.wide.Load(), b.Redundancy(), evs)
	}

	evs = take(a.EncodePortsAsk(3))
	if c := said(evs, EventCarry); len(c) != 1 || c[0].Carry != 3 {
		t.Fatalf("the most paths that may carry: %+v", evs)
	}
	a.SayPorts([]uint16{15300, 15301, 443})
	evs = take(a.tellOn(0))
	if p := said(evs, EventPorts); len(p) != 1 || len(p[0].Ports) != 3 || p[0].Ports[2] != 443 {
		t.Fatalf("the ports: %+v", evs)
	}

	addrs := []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32"), netip.MustParsePrefix("fd09::2/128"), netip.MustParsePrefix("192.168.7.0/24")}
	if !a.SayAddrs(addrs) || a.SayAddrs(addrs) {
		t.Fatal("the addresses: said for the first time is a change, said again is none")
	}
	evs = take(a.TellOn(0))
	got := map[bool][]netip.Prefix{}
	for _, ev := range said(evs, EventAddrs) {
		got[ev.Six] = ev.Addrs
	}
	if len(got[false]) != 2 || got[false][0] != addrs[0] || got[false][1] != addrs[2] || len(got[true]) != 1 || got[true][0] != addrs[1] {
		t.Fatalf("the addresses: %+v", got)
	}
	// One left out is one given up: the family is said whole.
	a.SayAddrs(addrs[1:])
	evs = take(a.TellOn(0))
	if ad := said(evs, EventAddrs); len(ad) != 1 || ad[0].Six || len(ad[0].Addrs) != 1 || ad[0].Addrs[0] != addrs[2] {
		t.Fatalf("with one address given up, only its family is said again, without it: %+v", evs)
	}

	digest := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	if !a.SayHave(digest, 7) || a.SayHave(digest, 7) || !a.SayHave(digest, 9) {
		t.Fatal("the digest of the map: said for the first time is a change, said again is none")
	}
	if _, _, was := b.Had(); was {
		t.Fatal("a digest nobody has told")
	}
	h := said(take(a.TellOn(0)), EventHave)
	if d, half, was := b.Had(); len(h) != 1 || !was || d != digest || half != 9 {
		t.Fatalf("the digest of the map: %x, with %+v", d, h)
	}

	for _, from := range []string{"192.0.2.7:4500", "[2001:db8::7]:443"} {
		if at := netip.MustParseAddrPort(from); !a.SayFrom(at) || len(said(take(a.TellOn(0)), EventFrom)) != 1 || b.SeenFrom() != at {
			t.Fatalf("where the peer is seen: %v, want %v", b.SeenFrom(), at)
		}
	}

	evs = take(a.KeepaliveInPlaceOf(old))
	place := said(evs, EventPlace)
	if len(place) != 1 || oldPeer.MovedTo(place[0].InPlaceOf, a.ID()+1) {
		t.Fatalf("in place of another session: %+v", evs)
	}
	// Shown to the session it is of, by the end that holds that session.
	other := a.KeepaliveInPlaceOf(old)
	if p := said(take(other), EventPlace); len(p) != 1 || !oldPeer.MovedTo(p[0].InPlaceOf, a.ID()) {
		t.Fatal("the proof does not show the old session that this one has its place")
	}
}

// Fields are behind the frame and not of it: a generation whose datagrams
// carried them is repaired as any other, and what is rebuilt has none.
func TestFieldsAreNoPartOfWhatIsRepaired(t *testing.T) {
	a, b := pair(t)
	a.EnableFEC(8, 2)
	b.EnableFEC(8, 2)
	b.WantReports(time.Hour)
	settle(t, a, b)
	var sent [][]byte
	var wires [][]byte
	for i := 0; i < 8; i++ {
		dueNow(a) // a report is due each time, so each datagram of a's has one behind it
		ask, _ := b.Encode([]byte("x"))
		deliverAll(t, a, ask)
		msg := bytes.Repeat([]byte{byte('a' + i)}, 100+i)
		sent = append(sent, msg)
		w, err := a.Encode(msg)
		if err != nil {
			t.Fatal(err)
		}
		wires = append(wires, w...)
	}
	wires = append(wires, a.Flush()...)
	var got [][]byte
	carried := 0
	for i, w := range wires {
		if i == 3 {
			continue // lost
		}
		_, _, fields, evs := taken(t, b, w)
		if _, ok := fields[frame.FieldReport]; ok {
			carried++
		}
		for _, ev := range said(evs, EventData) {
			got = append(got, ev.Data)
		}
	}
	if carried < 6 {
		t.Fatalf("%d datagrams carried a report; the test wants most of the generation to", carried)
	}
	if len(got) != len(sent) {
		t.Fatalf("%d of %d datagrams delivered with one lost and two repairs", len(got), len(sent))
	}
	for _, msg := range sent {
		found := false
		for _, g := range got {
			found = found || bytes.Equal(g, msg)
		}
		if !found {
			t.Fatalf("the datagram of %d bytes did not come out as it went in", len(msg))
		}
	}
}

// What is told by itself is of a size the path takes as well: where the
// path loses small datagrams, the datagram is made longer than those.
func TestWhatIsToldAloneIsOfASizeThePathTakes(t *testing.T) {
	a, b := pair(t)
	if err := b.SetWindow(sizing.Window{Lo: 60, Hi: 200}, 1452); err != nil {
		t.Fatal(err)
	}
	a.WantReports(time.Hour)
	settle(t, a, b)
	w, _ := a.Encode([]byte("x"))
	deliverAll(t, b, w)
	told := b.Tell()
	if len(told) != 1 || len(told[0]) != 201 {
		t.Fatalf("%d datagrams, the first of %d bytes; a report by itself would be about 70, which the path loses, and the least it takes above them is 201", len(told), len(told[0]))
	}
	if _, _, fields, _ := taken(t, a, told[0]); report(t, fields).Packets == 0 {
		t.Fatal("the report did not come out of the longer datagram")
	}
}

// Fields go behind a datagram only where the path takes the longer one:
// not past the most it takes, and not into the sizes it loses.
func TestFieldsKeepToTheSizesThePathTakes(t *testing.T) {
	a, b := pair(t)
	if err := b.SetWindow(sizing.Window{Lo: 312, Hi: 532}, 1452); err != nil {
		t.Fatal(err)
	}
	a.WantReports(time.Hour)
	settle(t, a, b)
	ask := func() {
		dueNow(b)
		w, _ := a.Encode([]byte("x"))
		deliverAll(t, b, w)
	}
	for _, c := range []struct {
		wire int // the datagram's length without fields
		ride bool
	}{
		{100, true},  // well below the sizes lost
		{300, false}, // with the report behind it, among them
		{280, false}, // 280 + 39 + 2 = 321
		{270, true},  // 311: the last size below them
		{600, true},  // above them
		{1452, false},
		{1420, false}, // 1461
		{1411, true},  // 1452
	} {
		ask()
		back, err := b.Encode(make([]byte, c.wire-b.Params().Overhead-frame.DataShort))
		if err != nil || len(back) != 1 {
			t.Fatal(len(back), err)
		}
		_, rides := map[bool]int{}, len(back[0]) != c.wire
		if rides != c.ride {
			t.Fatalf("a datagram of %d bytes: went as %d, want the report behind it: %v", c.wire, len(back[0]), c.ride)
		}
		if n := len(back[0]); n > 1452 || (n >= 312 && n <= 532) {
			t.Fatalf("a datagram of %d bytes went as %d", c.wire, n)
		}
		if told := b.Tell(); (len(told) == 1) == c.ride {
			t.Fatalf("a datagram of %d bytes: %d datagrams of the report by itself", c.wire, len(told))
		}
	}
}

// A field an end does not know is passed over, and what is cut short ends
// the reading without taking the datagram's frame with it.
func TestFieldsNotKnown(t *testing.T) {
	a, b := pair(t)
	shape := binary.BigEndian.AppendUint16([]byte{0, 1}, 312)
	shape = binary.BigEndian.AppendUint16(shape, 532)
	shape = binary.BigEndian.AppendUint16(shape, 1452)
	fields := frame.AppendField(nil, 0x7e, []byte("of a later build"))
	fields = frame.AppendField(fields, frame.FieldShape, shape)
	fields = append(fields, frame.FieldPorts, 200, 1, 2) // says 200 bytes, has two
	data, _ := frame.BuildData([]byte("the frame"), 1, 0)
	evs, err := b.Decode(a.sealWith(0, frame.Join(data, fields), 0, false))
	if err != nil {
		t.Fatal(err)
	}
	if d, sh := said(evs, EventData), said(evs, EventShapeCfg); len(d) != 1 || string(d[0].Data) != "the frame" || len(sh) != 1 || len(said(evs, EventPorts)) != 0 {
		t.Fatalf("events %+v", evs)
	}
	// Fields said to be longer than the datagram: nothing of it is taken.
	bad := append([]byte{byte(frame.TypeKeepalive) | frame.FlagFields}, 0xff, 0xff)
	if evs, err := b.Decode(a.sealWith(0, bad, 0, false)); err == nil {
		t.Fatalf("taken: %+v", evs)
	}
}

// An end that wants a report every so often is told that often while its
// packets arrive, less often while there is little to tell of, and not at all
// when none does.
func TestReportsKeepToTheTimeWanted(t *testing.T) {
	a, b := pair(t)
	a.WantReports(40 * time.Millisecond)
	settle(t, a, b)
	reports := func() (n int) {
		for _, d := range b.Tell() {
			if _, _, fields, _ := taken(t, a, d); fields[frame.FieldReport] != nil {
				n++
			}
		}
		return n
	}
	for _, c := range []struct{ size, least, most int }{{300, 5, 7}, {1, 0, 3}} {
		told := 0
		for start := time.Now(); time.Since(start) < 210*time.Millisecond; time.Sleep(time.Millisecond) {
			w, _ := a.Encode(make([]byte, c.size))
			deliverAll(t, b, w)
			told += reports()
		}
		if told < c.least || told > c.most {
			t.Fatalf("%d reports in 210 ms of datagrams of %d bytes to an end that wants one every 40, want %d to %d", told, c.size, c.least, c.most)
		}
	}
	time.Sleep(60 * time.Millisecond)
	if n := reports(); n != 0 {
		t.Fatalf("%d reports with nothing arrived since the last", n)
	}
	// The shorter time wins where two want reports.
	a.WantReports(time.Second)
	if a.ctl.want != (40 * time.Millisecond).Microseconds() {
		t.Fatal("a slower asking took the place of a faster")
	}
}

// What a node tells of its network goes in one datagram, of a size the path
// takes, with what is to be declared behind it.
func TestTheMapGoesInOneDatagram(t *testing.T) {
	a, b := pair(t)
	if err := a.SetWindow(sizing.Window{Lo: 312, Hi: 532}, 1252); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 100, 300, 500, a.MaxMap()} {
		msgs := bytes.Repeat([]byte{7}, n)
		a.SayHave([8]byte{byte(n), byte(n >> 8)}, 0)
		w, err := a.EncodeMap(msgs)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if len(w) > 1252 || len(w) >= 312 && len(w) <= 532 {
			t.Fatalf("%d bytes went as a datagram of %d", n, len(w))
		}
		evs, err := b.Decode(w)
		if err != nil {
			t.Fatal(err)
		}
		m := said(evs, EventMap)
		if len(m) != 1 || !bytes.Equal(bytes.TrimRight(m[0].Data, "\x00"), msgs) {
			t.Fatalf("%d bytes arrived as %+v", n, m)
		}
		if h := said(evs, EventHave); (len(h) == 1) != (n < a.MaxMap()) {
			t.Fatalf("%d bytes: the digest rode behind them: %v", n, h)
		}
	}
	if _, err := a.EncodeMap(make([]byte, a.MaxMap()+1)); err == nil {
		t.Fatal("more than fits was taken")
	}
}
