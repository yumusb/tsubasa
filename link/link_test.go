// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func TestNewRejectsNilSession(t *testing.T) {
	if _, err := New(nil, sizing.Window{}, 1452, sizing.Auto); err == nil {
		t.Fatal("New accepted a nil session")
	}
}

func pair(t *testing.T) (cli, srv *Link) { return pairOf(t, crypto.Cap312) }

func pairOf(t *testing.T, caps crypto.Caps) (cli, srv *Link) {
	t.Helper()
	psk := crypto.DerivePSK("a sufficiently long link-test pre-shared key")
	i, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	r := crypto.NewResponder(psk)
	// These tests are about the link once it carries data; the exchange that
	// comes before that on a session announcing it has tests of its own (pq_test).
	i.Announce(caps)
	r.Announce(caps)
	hello, _ := i.Hello()
	resp, ssrv, err := r.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	scli, err := i.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	win := sizing.Window{Lo: 312, Hi: 532}
	if cli, err = New(scli, win, 1452, sizing.Auto); err != nil {
		t.Fatal(err)
	}
	if srv, err = New(ssrv, win, 1452, sizing.Auto); err != nil {
		t.Fatal(err)
	}
	return cli, srv
}

func assertLegal(t *testing.T, wires [][]byte) {
	t.Helper()
	for i, w := range wires {
		if len(w) > 1452 || (len(w) >= 312 && len(w) <= 532) {
			t.Fatalf("datagram %d illegal wire size %d", i, len(w))
		}
	}
}

func deliver(t *testing.T, dst *Link, wires [][]byte) []byte {
	t.Helper()
	var got []byte
	done := false
	for _, w := range wires {
		evs, err := dst.Decode(w)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				got = ev.Data
				done = true
			}
		}
	}
	if !done {
		t.Fatal("never completed a datagram")
	}
	return got
}

func TestLinkRoundTrip(t *testing.T) {
	for _, caps := range []crypto.Caps{crypto.Cap312, 0} {
		linkRoundTrip(t, caps)
	}
}

func linkRoundTrip(t *testing.T, caps crypto.Caps) {
	cli, srv := pairOf(t, caps)
	rng := rand.New(rand.NewSource(7))
	sizes := []int{0, 1, 300, 500, 531, 532, 533, 1000, 1424, 1425, 5000, 60000}
	for n := 270; n < 510; n++ { // on both sides of the window's edges, which each header moves
		sizes = append(sizes, n)
	}
	for _, n := range sizes {
		app := make([]byte, n)
		rng.Read(app)

		wires, err := cli.Encode(app)
		if err != nil {
			t.Fatalf("encode %d: %v", n, err)
		}
		assertLegal(t, wires)
		// Shuffle to exercise reassembly ordering.
		rng.Shuffle(len(wires), func(a, b int) { wires[a], wires[b] = wires[b], wires[a] })
		if got := deliver(t, srv, wires); !bytes.Equal(got, app) {
			t.Fatalf("c2s mismatch at n=%d (%d datagrams)", n, len(wires))
		}
	}
	// Reverse direction once.
	app := bytes.Repeat([]byte("R"), 700) // in-window natural size
	wires, err := srv.Encode(app)
	if err != nil {
		t.Fatal(err)
	}
	assertLegal(t, wires)
	if got := deliver(t, cli, wires); !bytes.Equal(got, app) {
		t.Fatal("s2c mismatch")
	}
}

// Between ends that read the short forms a small datagram and its repair are but a few bytes
// longer than what is in them; and of the numbers in those, of which the last bytes alone
// are sent, the far end finds the rest: past every number of generations that two bytes
// tell apart and of datagrams that three do, for what is lost and rebuilt, and what is
// late.
func TestTheNumbersOfShortFramesAreFoundAgain(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(1, 1)
	srv.EnableFEC(1, 1)
	cli.SetRedundancy(1)
	const from = 1<<24 - 30000
	cli.sendSeq.Store(from)
	srv.nSent.Store(from)
	var late []byte
	lateOf := uint32(0)
	take := func(w []byte, i uint32) {
		t.Helper()
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, ev := range evs {
			if ev.Type == EventData {
				if n++; ev.Seq != from+i || len(ev.Data) != 100 || binary.BigEndian.Uint32(ev.Data) != i {
					t.Fatalf("datagram %d came as %d, holding %x", from+i, ev.Seq, ev.Data[:4])
				}
			}
		}
		if n != 1 {
			t.Fatalf("datagram %d came %d times", from+i, n)
		}
	}
	for i := range uint32(1<<16 + 5000) {
		app := binary.BigEndian.AppendUint32(make([]byte, 0, 100), i)[:100]
		wires, err := cli.Encode(app)
		if err != nil || len(wires) != 2 {
			t.Fatal(len(wires), err)
		}
		if i == 0 && (len(wires[0]) != 100+4+4+24 || len(wires[1]) != 100+4+2+5+24) {
			t.Fatalf("a datagram of 100 bytes goes as %d, and its repair as %d", len(wires[0]), len(wires[1]))
		}
		switch {
		case i%1000 == 500:
			late, lateOf = wires[0], i
		case i%1000 == 600:
			take(late, lateOf)
			take(wires[0], i)
		case i%7 == 3:
			take(wires[1], i)
		default:
			take(wires[0], i)
		}
	}
}

func TestSplitDatagramKeepsOrderedSequence(t *testing.T) {
	cli, srv := pair(t)
	app := bytes.Repeat([]byte("S"), 5000)
	wires, err := cli.Encode(app)
	if err != nil {
		t.Fatal(err)
	}
	if len(wires) < 2 {
		t.Fatalf("large payload produced %d wire datagrams, want split", len(wires))
	}
	var ev Event
	done := false
	for i := len(wires) - 1; i >= 0; i-- {
		evs, err := srv.Decode(wires[i])
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			if e.Type == EventData {
				ev, done = e, true
			}
		}
	}
	if !done {
		t.Fatal("split payload never completed")
	}
	if ev.Seq != 0 || !bytes.Equal(ev.Data, app) {
		t.Fatalf("split event seq=%d len=%d", ev.Seq, len(ev.Data))
	}

	next, err := cli.Encode([]byte("next"))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := srv.Decode(next[0])
	ev = one(t, evs, err)
	if ev.Seq != 1 || string(ev.Data) != "next" {
		t.Fatalf("next event seq=%d data=%q", ev.Seq, ev.Data)
	}
}

func one(t *testing.T, evs []Event, err error) Event {
	t.Helper()
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(evs) != 1 {
		t.Fatalf("expected 1 event, got %d", len(evs))
	}
	return evs[0]
}

// declaredAs picks the event a declaration became out of those its datagram
// gave: the declaration, and the word to answer at once.
func declaredAs(t *testing.T, evs []Event, err error, typ EventType) Event {
	t.Helper()
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(evs) != 2 || evs[0].Type != typ || evs[1].Type != EventAnswer {
		t.Fatalf("a declaration by itself gave %+v", evs)
	}
	return evs[0]
}

// A relay says how the hops beyond it are doing when it is asked, and not
// otherwise; all of them each time; and it is not asked again while its
// answer is on the way.
func TestHopsAreToldWhenAsked(t *testing.T) {
	cli, srv := pair(t)
	in := []HopStatus{
		{Hop: 0, MinRTT: 137 * time.Millisecond, Loss: 0.0625, BtlBw: 12500000, Win: sizing.Window{Lo: 312, Hi: 532}}, // 100 Mbit/s
		{Hop: 1, MinRTT: 40 * time.Millisecond},
	}
	asked := 0
	srv.HopsFrom(func() []HopStatus { asked++; return in })
	if srv.Due() || cli.Due() || len(srv.Tell()) != 0 {
		t.Fatal("something to say of the hops with nobody asking")
	}
	if !cli.AskHops() || cli.AskHops() {
		t.Fatal("asked not at all, or twice before an answer")
	}
	ask := cli.Tell()
	if len(ask) != 1 {
		t.Fatalf("%d datagrams for the question", len(ask))
	}
	evs, err := srv.Decode(ask[0])
	if err != nil || asked != 1 || len(said(evs, EventAnswer)) != 1 {
		t.Fatalf("the question: %v, asked %d times, events %+v", err, asked, evs)
	}
	answer := srv.TellOn(0)
	if answer == nil {
		t.Fatal("no answer")
	}
	if len(answer) >= 312 && len(answer) <= 532 {
		t.Fatalf("the answer, of %d bytes, is of a size the path loses", len(answer))
	}
	evs, err = cli.Decode(answer)
	got := said(evs, EventHops)
	if err != nil || len(got) != 1 || len(got[0].Hops) != 2 {
		t.Fatalf("the answer: %v, %+v", err, evs)
	}
	if h := got[0].Hops; h[0].Hop != 0 || h[0].MinRTT != 137*time.Millisecond || h[0].Win != in[0].Win || h[0].BtlBw != 12500000 ||
		math.Abs(h[0].Loss-0.0625) > 1e-4 || h[1].Hop != 1 || h[1].MinRTT != 40*time.Millisecond {
		t.Fatalf("hops %+v, told as %+v", h, in)
	}
	if srv.TellOn(0) != nil {
		t.Fatal("answered twice")
	}
	if !cli.AskHops() {
		t.Fatal("not asked again once answered")
	}
	// An end with no hops beyond it answers that it has none.
	srv.AskHops()
	for _, w := range srv.Tell() {
		if _, err := cli.Decode(w); err != nil {
			t.Fatal(err)
		}
	}
	evs, err = srv.Decode(cli.TellOn(0))
	if got := said(evs, EventHops); err != nil || len(got) != 1 || len(got[0].Hops) != 0 {
		t.Fatalf("the answer of an end with none: %v, %+v", err, evs)
	}
}

// A keepalive delivers nothing, but says the peer is there.
func TestKeepaliveDecodesToItsOwnEvent(t *testing.T) {
	cli, srv := pair(t)
	evs, err := srv.Decode(probe(cli))
	if err != nil || len(evs) != 1 || evs[0].Type != EventKeepalive || evs[0].Data != nil {
		t.Fatalf("keepalive: events=%+v err=%v", evs, err)
	}
}

func TestProbeAndCfgDecode(t *testing.T) {
	cli, srv := pair(t)

	wire, err := cli.EncodeProbe(99, 533)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) != 533 {
		t.Fatalf("probe wire %d, want 533", len(wire))
	}
	evs, err := srv.Decode(wire)
	ev := one(t, evs, err)
	if ev.Type != EventProbe || ev.Gen != 99 || ev.ProbeSize != 533 {
		t.Fatalf("probe decode: %+v", ev)
	}

	reqWire, err := cli.EncodeProbeReq(7, []frame.ProbeSpec{{Size: 600, Count: 3}})
	if err != nil {
		t.Fatal(err)
	}
	evs, err = srv.Decode(reqWire)
	ev = one(t, evs, err)
	if ev.Type != EventProbeReq || ev.Gen != 7 || len(ev.Specs) != 1 || ev.Specs[0].Size != 600 {
		t.Fatalf("probereq decode: %+v", ev)
	}

	evs, err = srv.Decode(cli.EncodeShapeCfg(sizing.Window{Lo: 312, Hi: 532}, 1452))
	ev = declaredAs(t, evs, err, EventShapeCfg)
	if ev.Type != EventShapeCfg || ev.Win.Lo != 312 || ev.Win.Hi != 532 || ev.MaxWire != 1452 {
		t.Fatalf("shapecfg decode: %+v", ev)
	}

	evs, err = srv.Decode(cli.EncodeShapeCfg(sizing.Window{Lo: -1, Hi: 70000}, 70000))
	ev = declaredAs(t, evs, err, EventShapeCfg)
	if ev.Type != EventShapeCfg || ev.Win.Lo != 0 || ev.Win.Hi != 0xFFFF || ev.MaxWire != 0xFFFF {
		t.Fatalf("shapecfg clamp decode: %+v", ev)
	}

	evs, err = srv.Decode(cli.EncodeFecCfg(70000, 1_000_000))
	ev = declaredAs(t, evs, err, EventFecCfg)
	if ev.Type != EventFecCfg || ev.Redundancy != 0xFFFF || ev.LossPPM != 1_000_000 {
		t.Fatalf("feccfg clamp decode: %+v", ev)
	}

	hops := parseHops(appendHops(nil, []HopStatus{{
		Hop:    300,
		MinRTT: 70_000 * time.Millisecond,
		Loss:   2,
		BtlBw:  1e20,
		Win:    sizing.Window{Lo: 70000, Hi: 70001},
	}}))
	if h := hops[0]; len(hops) != 1 || h.Hop != 0xFF || h.MinRTT != 0xFFFF*time.Millisecond ||
		h.Loss != 1 || h.BtlBw != 0xFFFFFFFF*125 || h.Win.Lo != 0xFFFF || h.Win.Hi != 0xFFFF {
		t.Fatalf("a hop out of range: %+v", hops)
	}
}

func TestSetWindowFailureDoesNotPoisonPreviousSizing(t *testing.T) {
	cli, _ := pair(t)
	cli.EnableFEC(4, 2)
	wantParams := cli.Params()
	wantBase := cli.baseMaxWire

	if err := cli.SetWindow(sizing.Window{Lo: 312, Hi: 532}, 20); err == nil {
		t.Fatal("SetWindow accepted an MTU smaller than protocol overhead")
	}
	if got := cli.Params(); got != wantParams {
		t.Fatalf("failed SetWindow changed params: got %+v, want %+v", got, wantParams)
	}
	if cli.baseMaxWire != wantBase {
		t.Fatalf("failed SetWindow changed baseMaxWire to %d, want %d", cli.baseMaxWire, wantBase)
	}
	if err := cli.SetWindow(sizing.Window{Lo: 400, Hi: 600}, 0); err != nil {
		t.Fatalf("valid follow-up SetWindow inherited failed MTU: %v", err)
	}
}

func TestFECSettingsAreBoundedByGeneration(t *testing.T) {
	cli, _ := pair(t)
	cli.EnableFEC(4, 99)
	if cli.maxGen != 4 || cli.redundancy != 4 {
		t.Fatalf("EnableFEC stored maxGen=%d redundancy=%d, want 4/4", cli.maxGen, cli.redundancy)
	}
	cli.SetRedundancy(65535)
	if cli.redundancy != 4 {
		t.Fatalf("SetRedundancy stored %d, want generation cap 4", cli.redundancy)
	}
}

func TestConcurrentDecode(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(8, 2)
	srv.EnableFEC(8, 2)

	var wires [][]byte
	const messages = 64
	for i := 0; i < messages; i++ {
		ws, err := cli.Encode([]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		wires = append(wires, ws...)
	}
	wires = append(wires, cli.Flush()...)

	var wg sync.WaitGroup
	var mu sync.Mutex
	got := make(map[byte]bool)
	errCh := make(chan error, len(wires))
	// Concurrent scheduling may reorder every wire in a wave. Keep each wave
	// within the crypto layer's 64-packet replay window; 64 data messages plus
	// FEC repairs exceed that window and legitimately reject older packets.
	for start := 0; start < len(wires); start += 64 {
		for _, wire := range wires[start:min(start+64, len(wires))] {
			wire := wire
			wg.Add(1)
			go func() {
				defer wg.Done()
				evs, err := srv.Decode(wire)
				if err != nil {
					errCh <- err
					return
				}
				mu.Lock()
				for _, ev := range evs {
					if ev.Type == EventData && len(ev.Data) == 1 {
						got[ev.Data[0]] = true
					}
				}
				mu.Unlock()
			}()
		}
		wg.Wait()
	}
	close(errCh)
	for err := range errCh {
		t.Errorf("Decode: %v", err)
	}
	if len(got) != messages {
		t.Fatalf("concurrent Decode delivered %d/%d messages", len(got), messages)
	}
}

// TestFECLinkRecovery: with FEC on, encode several datagrams, drop one source
// on the wire, and confirm the repair lets the peer reconstruct it.
func TestFECLinkRecovery(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(4, 2) // 4 sources/generation, 2 repairs
	srv.EnableFEC(4, 2)

	var wires [][]byte
	msgs := [][]byte{[]byte("alpha"), []byte("bravo"), []byte("charlie"), []byte("delta")}
	for _, m := range msgs {
		w, err := cli.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		wires = append(wires, w...) // the 4th Encode fills the generation -> repairs appended
	}
	if len(wires) < len(msgs)+1 {
		t.Fatalf("expected sources + repairs, got %d datagrams", len(wires))
	}

	// Drop the 2nd source datagram; deliver everything else.
	got := make(map[string]bool)
	for i, w := range wires {
		if i == 1 {
			continue // simulate loss of one source
		}
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				got[string(ev.Data)] = true
			}
		}
	}
	for _, m := range msgs {
		if !got[string(m)] {
			t.Fatalf("message %q not delivered/recovered", m)
		}
	}
}

// How many datagrams the peer has sent is told by the highest number of one
// that came, in whatever order they do, and past the numbers' going round.
func TestHowManyThePeerHasSent(t *testing.T) {
	var l Link
	for i, c := range []struct {
		seq  uint32
		want uint64
	}{{0, 1}, {1, 2}, {3, 4}, {2, 4}, {4, 5}} {
		if l.came(c.seq); l.PeerSent() != c.want {
			t.Fatalf("step %d, number %d: %d sent, want %d", i, c.seq, l.PeerSent(), c.want)
		}
	}
	l.nSent.Store(1<<32 - 2)
	for _, c := range []struct {
		seq  uint32
		want uint64
	}{{1<<32 - 2, 1<<32 - 1}, {0, 1<<32 + 1}, {1<<32 - 1, 1<<32 + 1}, {5, 1<<32 + 6}} {
		if l.came(c.seq); l.PeerSent() != c.want {
			t.Fatalf("number %d: %d sent, want %d", c.seq, l.PeerSent(), c.want)
		}
	}
}
