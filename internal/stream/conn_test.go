// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/cc"
)

// simLink is one direction of an emulated path: a rate it serialises packets
// at, a queue that drops what would wait longer than queueLimit, a one-way
// delay, random loss, and a hook to drop chosen packets. Packets arrive in the
// order they were sent, as on a path that does not reorder.
type simLink struct {
	once       sync.Once
	fifo       chan timedPacket
	ended      chan struct{} // closed when run has returned
	mu         sync.Mutex
	rate       float64 // bytes per second; 0: no limit
	delay      time.Duration
	loss       float64
	queueLimit time.Duration
	rng        *mrand.Rand
	nextFree   time.Time
	drop       func(p []byte) bool
	watch      func(p []byte, lost bool) // told of each packet and whether loss or drop took it
	deliver    func([]byte)
	sent, lost int
	// slowShare of the packets take a second path, slowExtra longer than the
	// first: reordering, as packets spread over source ports would see.
	slowShare float64
	slowExtra time.Duration
	// hold, when set, keeps a packet back this much longer than the path would.
	hold func(p []byte) time.Duration
	// A limiter that queues nothing, when policeRate is set: tokens gather at
	// policeRate up to policeBurst bytes, and a packet with no tokens for it
	// is dropped.
	policeRate, policeBurst float64
	tokens                  float64
	tokensAt                time.Time
	policed                 int
	// The tunnel under the connections (way_test.go): this direction, and
	// the other, whose reports this one's packets take along.
	way, back *way
}

func (l *simLink) send(p []byte, filler bool) error {
	sentAt := time.Now()
	tp := timedPacket{p: append([]byte(nil), p...), ctr: l.way.sent(len(p), sentAt, filler), report: l.back.report(sentAt)}
	l.mu.Lock()
	l.sent++
	lost := l.rng.Float64() < l.loss || (l.drop != nil && l.drop(p))
	if l.watch != nil {
		l.watch(p, lost)
	}
	if lost {
		l.lost++
		l.mu.Unlock()
		return nil
	}
	now := time.Now()
	if l.policeRate > 0 {
		if l.tokensAt.IsZero() {
			l.tokens = l.policeBurst
		} else {
			l.tokens = min(l.policeBurst, l.tokens+now.Sub(l.tokensAt).Seconds()*l.policeRate)
		}
		l.tokensAt = now
		if l.tokens < float64(len(p)) {
			l.lost++
			l.policed++
			l.mu.Unlock()
			return nil
		}
		l.tokens -= float64(len(p))
	}
	start := now
	if l.nextFree.After(start) {
		start = l.nextFree
	}
	if l.queueLimit > 0 && start.Sub(now) > l.queueLimit {
		l.lost++
		l.mu.Unlock()
		return nil
	}
	if l.rate > 0 {
		start = start.Add(time.Duration(float64(len(p)) / l.rate * float64(time.Second)))
	}
	l.nextFree = start
	arrive := start.Add(l.delay)
	// Under the lock still: a test sets hold and the slow share under it.
	extra := time.Duration(0)
	if l.hold != nil {
		extra = l.hold(p)
	}
	if extra == 0 && l.slowShare > 0 && l.rng.Float64() < l.slowShare {
		extra = l.slowExtra
	}
	l.mu.Unlock()
	tp.arrive = arrive
	if extra > 0 {
		time.AfterFunc(time.Until(arrive.Add(extra)), func() { l.arrived(tp) })
		return nil
	}
	l.once.Do(func() {
		l.fifo, l.ended = make(chan timedPacket, 1<<16), make(chan struct{})
		go l.run()
	})
	l.fifo <- tp
	return nil
}

type timedPacket struct {
	p      []byte
	arrive time.Time
	ctr    uint64
	report *cc.Ack // of the other direction, as the far end's tunnel sent it along
}

// arrived is a packet at the far end: its tunnel counts it and takes the
// report that came with it, then the connection has the packet.
func (l *simLink) arrived(tp timedPacket) {
	now := time.Now()
	l.way.arrived(tp.ctr, len(tp.p), now)
	if tp.report != nil {
		l.back.est.OnAck(*tp.report, now)
	}
	l.mu.Lock()
	deliver := l.deliver
	l.mu.Unlock()
	deliver(tp.p)
}

// stop ends the delivery once nothing sends any more: for a test that waits
// for its goroutines to end (a bubble of testing/synctest).
func (l *simLink) stop() {
	l.once.Do(func() {})
	if l.fifo != nil {
		close(l.fifo)
		<-l.ended
	}
}

// run delivers in order, each packet at its time (or as soon after as the
// clock allows: what is due together goes together).
func (l *simLink) run() {
	defer close(l.ended)
	for tp := range l.fifo {
		if d := time.Until(tp.arrive); d > 0 {
			time.Sleep(d)
		}
		l.arrived(tp)
	}
}

type pathSpec struct {
	rate       float64
	delay      time.Duration
	loss       float64
	queueLimit time.Duration
}

// fresh is what c publishes at the end of a turn of its loop that ends after
// the call, so it counts all that had happened by then. Stats is what the
// loop published at the end of its last turn, and a reader the turn woke with
// data can get there first: on a slow machine it read the turn before's.
func fresh(t testing.TB, c *Conn) Stats {
	t.Helper()
	turns := func(st Stats) uint64 { return st.Turns[0] + st.Turns[1] + st.Turns[2] }
	before := turns(c.Stats())
	select {
	case c.wake <- struct{}{}:
	default:
	}
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(time.Millisecond) {
		if st := c.Stats(); turns(st) > before {
			return st
		}
	}
	t.Fatal("the connection's loop took no turn in 5 s")
	return Stats{}
}

// pair connects a client and a server over two simLinks.
func pair(t testing.TB, p pathSpec, mut func(*Config)) (*Conn, *Conn, *simLink, *simLink) {
	t.Helper()
	up := &simLink{rate: p.rate, delay: p.delay, loss: p.loss, queueLimit: p.queueLimit, rng: mrand.New(mrand.NewSource(1))}
	down := &simLink{rate: p.rate, delay: p.delay, loss: p.loss, queueLimit: p.queueLimit, rng: mrand.New(mrand.NewSource(2))}
	up.way, down.way = newWay(), newWay()
	up.back, down.back = down.way, up.way
	ccfg := Config{Client: true, Send: up.send, MaxPacket: func() int { return 1300 }}
	scfg := Config{Client: false, Send: down.send, MaxPacket: func() int { return 1300 }}
	up.way.config(&ccfg, down.way)
	down.way.config(&scfg, up.way)
	if mut != nil {
		mut(&ccfg)
		mut(&scfg)
	}
	cl, sv := New(ccfg), New(scfg)
	up.deliver, down.deliver = sv.Receive, cl.Receive
	t.Cleanup(func() { cl.Close(); sv.Close() })
	return cl, sv, up, down
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func accept(t *testing.T, c *Conn, within time.Duration) *Stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	s, err := c.Accept(ctx)
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	return s
}

// timedAttempts is how often, at most, a measurement that depends on the
// machine keeping time is tried.
const timedAttempts = 3

// timed runs a measurement of a simulated path. The paths here run in real
// time: on a machine that is busy, or a small one shared with others, a path
// delivers late what it was to deliver on time, and a rate or a count comes
// out wrong for that reason alone. attempt says what it found wrong, or
// nothing. The test passes once need attempts of timedAttempts have found
// nothing, and fails, with what the others found, when that many no longer
// can.
//
// need is 1 where the fault a test is for shows at every attempt, and 2
// where a faulty build gets through an attempt now and then: tried with the
// faults named at each test.
func timed(t *testing.T, need int, attempt func() string) {
	t.Helper()
	var found []string
	passed := 0
	for i := 0; i < timedAttempts && passed+timedAttempts-i >= need; i++ {
		why := attempt()
		if why != "" {
			found = append(found, why)
			continue
		}
		if passed++; passed == need {
			if len(found) > 0 {
				t.Logf("%d of %d attempts passed; the others: %s", passed, i+1, strings.Join(found, "; "))
			}
			return
		}
	}
	t.Fatalf("%d of %d attempts passed, %d needed: %s", passed, passed+len(found), need, strings.Join(found, "; "))
}

// A bulk transfer over a lossy, rate-limited path arrives whole and keeps most
// of the rate: random loss must not slow the sender down.
func TestBulkTransferUnderLossKeepsTheRate(t *testing.T) {
	const size = 6 << 20
	rate := 20e6 / 8 // 20 Mbit/s
	cl, sv, up, down := pair(t, pathSpec{rate: rate, delay: 50 * time.Millisecond, loss: 0.05, queueLimit: 100 * time.Millisecond}, nil)
	data := randomBytes(size)
	st, err := cl.Open("bulk.test:80")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = st.Write(data)
		_ = st.CloseWrite()
	}()
	ss := accept(t, sv, 5*time.Second)
	if ss.Addr() != "bulk.test:80" {
		t.Fatalf("addr %q", ss.Addr())
	}
	start := time.Now()
	got, err := io.ReadAll(ss)
	took := time.Since(start)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("data differs: got %d bytes", len(got))
	}
	mbps := float64(size) * 8 / took.Seconds() / 1e6
	up.mu.Lock()
	down.mu.Lock()
	t.Logf("%d MB in %v: %.1f Mbit/s of 20; up lost %d/%d, down lost %d/%d; %+v",
		size>>20, took.Round(time.Millisecond), mbps, up.lost, up.sent, down.lost, down.sent, cl.Stats())
	down.mu.Unlock()
	up.mu.Unlock()
	if mbps < 0.6*20 {
		t.Fatalf("%.1f Mbit/s is under 60%% of the path's 20", mbps)
	}
}

// Many streams at once, both ways: every byte comes back as it went.
func TestManyStreamsEchoBothWays(t *testing.T) {
	cl, sv, _, _ := pair(t, pathSpec{rate: 50e6 / 8, delay: 20 * time.Millisecond, loss: 0.03, queueLimit: 50 * time.Millisecond}, nil)
	go func() {
		for {
			s, err := sv.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(s, s)
				_ = s.CloseWrite()
			}()
		}
	}()
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			data := randomBytes(mrand.Intn(300 << 10))
			s, err := cl.Open("echo.test:7")
			if err != nil {
				errs <- err
				return
			}
			go func() {
				_, _ = s.Write(data)
				_ = s.CloseWrite()
			}()
			got, err := io.ReadAll(s)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, data) {
				errs <- errors.New("echo differs")
			}
		}(i)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		dump(t, "client", cl)
		dump(t, "server", sv)
		t.Fatal("echoes did not finish in 30 s")
	}
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

// What the opener writes at once reaches the far end in one trip, with the
// address: nothing waits for an answer first.
func TestOpenAndFirstBytesTakeOneTrip(t *testing.T) {
	const oneWay = 100 * time.Millisecond
	cl, sv, _, _ := pair(t, pathSpec{delay: oneWay}, nil)
	start := time.Now()
	s, err := cl.Open("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	ss := accept(t, sv, 2*time.Second)
	buf := make([]byte, 5)
	if _, err := io.ReadFull(ss, buf); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	if string(buf) != "hello" || ss.Addr() != "example.com:443" {
		t.Fatalf("got %q for %q", buf, ss.Addr())
	}
	if took > oneWay+60*time.Millisecond {
		t.Fatalf("first bytes took %v over a %v one-way path", took, oneWay)
	}
}

func TestResetReachesThePeer(t *testing.T) {
	cl, sv, _, _ := pair(t, pathSpec{delay: 10 * time.Millisecond, loss: 0.1}, nil)
	s, _ := cl.Open("x:1")
	_, _ = s.Write([]byte("abc"))
	ss := accept(t, sv, 2*time.Second)
	buf := make([]byte, 3)
	if _, err := io.ReadFull(ss, buf); err != nil {
		t.Fatal(err)
	}
	s.Reset(9)
	_ = ss.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := ss.Read(buf); !errors.Is(err, ErrReset) {
		t.Fatalf("read after the peer's reset: %v", err)
	}
}

// A reader that stops holds the writer back at the window; once it reads, all of it comes.
func TestFlowControlHoldsAndReleases(t *testing.T) {
	small := func(c *Config) { c.StreamWindow, c.ConnWindow, c.SendBuffer = 64<<10, 256<<10, 64<<10 }
	cl, sv, _, _ := pair(t, pathSpec{delay: 5 * time.Millisecond}, small)
	data := randomBytes(1 << 20)
	s, _ := cl.Open("x:1")
	wrote := make(chan int, 1)
	go func() {
		n, _ := s.Write(data)
		_ = s.CloseWrite()
		wrote <- n
	}()
	ss := accept(t, sv, 2*time.Second)
	select {
	case n := <-wrote:
		t.Fatalf("the writer finished (%d bytes) though nothing was read", n)
	case <-time.After(500 * time.Millisecond):
	}
	got, err := io.ReadAll(ss)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read %d bytes, err %v", len(got), err)
	}
	if n := <-wrote; n != len(data) {
		t.Fatalf("wrote %d", n)
	}
}

// The packet with the FIN is lost: the probe timeout sends it again.
func TestLostTailIsRecovered(t *testing.T) {
	cl, sv, up, _ := pair(t, pathSpec{delay: 30 * time.Millisecond}, nil)
	var once sync.Once
	up.drop = func(p []byte) bool {
		_, _, fs, err := parsePacket(p)
		if err != nil {
			return false
		}
		for _, f := range fs {
			if f.typ == fStream && f.fin {
				dropped := false
				once.Do(func() { dropped = true })
				return dropped
			}
		}
		return false
	}
	s, _ := cl.Open("x:1")
	_, _ = s.Write([]byte("the end"))
	_ = s.CloseWrite()
	ss := accept(t, sv, 2*time.Second)
	start := time.Now()
	got, err := io.ReadAll(ss)
	if err != nil || string(got) != "the end" {
		t.Fatalf("got %q, %v", got, err)
	}
	t.Logf("recovered the lost FIN in %v", time.Since(start).Round(time.Millisecond))
	if time.Since(start) > 3*time.Second {
		t.Fatal("too slow to recover the tail")
	}
}

// Heavy loss both ways: still every byte, in order.
func TestHeavyLossStillDelivers(t *testing.T) {
	cl, sv, _, _ := pair(t, pathSpec{rate: 10e6 / 8, delay: 40 * time.Millisecond, loss: 0.2, queueLimit: 100 * time.Millisecond}, nil)
	data := randomBytes(800 << 10)
	s, _ := cl.Open("x:1")
	go func() {
		_, _ = s.Write(data)
		_ = s.CloseWrite()
	}()
	ss := accept(t, sv, 5*time.Second)
	got, err := io.ReadAll(ss)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(got) != sha256.Sum256(data) {
		t.Fatalf("data differs (%d bytes)", len(got))
	}
}

// dump logs a connection's streams, for a test that stalls.
func dump(t *testing.T, name string, c *Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t.Logf("%s: inflight %d cwnd %d unacked %d ctrl %d connSent %d connPeerMax %d probes %d pto %d",
		name, c.pv.InFlight, c.pv.Window, len(c.unacked), len(c.ctrl), c.connSent, c.connPeerMax, c.probesDue, c.ptoCount)
	for id, s := range c.streams {
		s.mu.Lock()
		t.Logf("  %s stream %d local %v addr %q: sent %d (%d not yet there) buf %d wclosed %v finSent %v finAcked %v peerMax %d open %v/%v | recv next %d high %d max %d fin %v/%d segs %d readBuf %d consumed %d err %v",
			name, id, s.local, s.addr, s.sendNext, s.unacked, s.sendQ.len(), s.writeClosed, s.finSent, s.finAcked, s.peerMax, s.openSent, s.openAcked,
			s.recvNext, s.recvHigh, s.recvMax, s.finRecv, s.recvFinOff, len(s.segs), s.readQ.len(), s.consumed, s.err)
		s.mu.Unlock()
	}
}

// A FIN sent alone is lost while another stream keeps the connection busy, so
// it is found lost by later packets, not by a timeout: it must go again.
func TestLostLoneFINIsSentAgain(t *testing.T) {
	cl, sv, up, _ := pair(t, pathSpec{rate: 20e6 / 8, delay: 20 * time.Millisecond, queueLimit: 50 * time.Millisecond}, nil)
	var dropOnce sync.Once
	var armed sync.Mutex
	arm := false
	up.drop = func(p []byte) bool {
		armed.Lock()
		a := arm
		armed.Unlock()
		if !a {
			return false
		}
		_, _, fs, err := parsePacket(p)
		if err != nil {
			return false
		}
		for _, f := range fs {
			if f.typ == fStream && f.fin && len(f.data) == 0 {
				dropped := false
				dropOnce.Do(func() { dropped = true })
				return dropped
			}
		}
		return false
	}
	a, _ := cl.Open("a:1")
	_, _ = a.Write([]byte("short"))
	sa := accept(t, sv, 2*time.Second)
	buf := make([]byte, 5)
	if _, err := io.ReadFull(sa, buf); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the data is acknowledged: the FIN will go alone
	b, _ := cl.Open("b:1")
	go func() { _, _ = b.Write(randomBytes(4 << 20)) }()
	sb := accept(t, sv, 2*time.Second)
	go func() { _, _ = io.Copy(io.Discard, sb) }()
	time.Sleep(200 * time.Millisecond)
	armed.Lock()
	arm = true
	armed.Unlock()
	_ = a.CloseWrite()
	_ = sa.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := sa.Read(buf); err != io.EOF {
		t.Fatalf("read %d, %v: the FIN never came", n, err)
	}
}

func TestIdleTimeoutClosesAndKeepaliveHolds(t *testing.T) {
	cfg := func(c *Config) { c.IdleTimeout = 600 * time.Millisecond }
	cl, sv, _, _ := pair(t, pathSpec{delay: 10 * time.Millisecond}, cfg)
	s, _ := cl.Open("x:1")
	_, _ = s.Write([]byte("hi"))
	accept(t, sv, time.Second)
	select {
	case <-sv.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("an idle connection did not close")
	}

	ka := func(c *Config) { c.IdleTimeout, c.Keepalive = 600*time.Millisecond, 150*time.Millisecond }
	cl2, sv2, _, _ := pair(t, pathSpec{delay: 10 * time.Millisecond}, ka)
	s2, _ := cl2.Open("x:1")
	_, _ = s2.Write([]byte("hi"))
	accept(t, sv2, time.Second)
	select {
	case <-sv2.Done():
		t.Fatal("keepalives did not hold an open stream's connection")
	case <-cl2.Done():
		t.Fatal("keepalives did not hold an open stream's connection")
	case <-time.After(2 * time.Second):
	}
}

// After an idle spell with only pings crossing, a transfer goes at the path's
// rate again: what pings measure must not stand for the path's rate.
func TestRateRecoversAfterIdlePings(t *testing.T) {
	cl, sv, _, _ := pair(t, pathSpec{rate: 40e6 / 8, delay: 2 * time.Millisecond, queueLimit: 20 * time.Millisecond}, nil)
	s, _ := cl.Open("x:1")
	ss := (*Stream)(nil)
	transfer := func(n int) time.Duration {
		data := randomBytes(n)
		start := time.Now()
		go func() { _, _ = s.Write(data) }()
		if ss == nil {
			ss = accept(t, sv, 2*time.Second)
		}
		got := make([]byte, n)
		_ = ss.SetReadDeadline(time.Now().Add(20 * time.Second))
		if _, err := io.ReadFull(ss, got); err != nil {
			t.Fatalf("read: %v\nclient: %s", err, cl.Dump())
		}
		return time.Since(start)
	}
	first := transfer(2 << 20)
	for i := 0; i < 30; i++ {
		cl.Ping()
		time.Sleep(20 * time.Millisecond)
	}
	second := transfer(2 << 20)
	t.Logf("2 MB before the pings %v, after %v; %s", first.Round(time.Millisecond), second.Round(time.Millisecond), cl.Dump())
	if second > 2*first+200*time.Millisecond {
		t.Fatalf("after idle pings the transfer took %v, against %v before", second, first)
	}
}

// Pings whose acknowledgements come back late (the path stalled) must not be
// taken for the path's rate: a packet with no data in it measures the sender's
// pause.
func TestLatePingAcksDoNotLowerTheRate(t *testing.T) {
	cl, sv, _, down := pair(t, pathSpec{rate: 40e6 / 8, delay: 2 * time.Millisecond, queueLimit: 20 * time.Millisecond}, nil)
	s, _ := cl.Open("x:1")
	data := randomBytes(2 << 20)
	go func() { _, _ = s.Write(data) }()
	ss := accept(t, sv, 2*time.Second)
	if _, err := io.ReadFull(ss, make([]byte, len(data))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	before := cl.Stats().Bandwidth
	for i := 0; i < 15; i++ { // rounds go by with nothing but pings
		cl.Ping()
		time.Sleep(15 * time.Millisecond)
	}
	var stall sync.Mutex
	var held [][]byte
	holding := true
	deliver := down.deliver
	down.mu.Lock()
	down.deliver = func(p []byte) {
		stall.Lock()
		defer stall.Unlock()
		if holding {
			held = append(held, p)
			return
		}
		deliver(p)
	}
	down.mu.Unlock()
	cl.Ping()
	time.Sleep(800 * time.Millisecond) // the acknowledgements wait, as on a path that stalled
	stall.Lock()
	holding = false
	for _, p := range held {
		deliver(p)
	}
	stall.Unlock()
	time.Sleep(50 * time.Millisecond)
	after := cl.Stats().Bandwidth
	t.Logf("rate estimate %.0f before, %.0f after %d late acknowledgements", before, after, len(held))
	if after < before/2 {
		t.Fatalf("late acknowledgements of pings cut the rate estimate from %.0f to %.0f", before, after)
	}
}

// Which packets stand for the path's rate: one with stream data in it does;
// a ping, probe or window update does not, and the tunnel is told so with
// each.
func TestDatalessPacketsAreFillers(t *testing.T) {
	var fillers []bool
	c := newConn(Config{Client: true, Send: func(_ []byte, filler bool) error { fillers = append(fillers, filler); return nil }})
	now := time.Now()
	c.pingDue = true
	if sent, _ := c.sendPacket(now, 1200, true); !sent {
		t.Fatal("the ping did not go")
	}
	s, err := c.Open("x:1")
	if err != nil {
		t.Fatal(err)
	}
	s.sendQ.push(randomBytes(4000)) // as Write leaves it
	if sent, _ := c.sendPacket(now, 1200, true); !sent {
		t.Fatal("the data did not go")
	}
	c.ctrl = append(c.ctrl, ctrlFrame{typ: fMaxData, id: 0, max: 1 << 30})
	s.sendQ.reset()
	s.openSent = true
	if sent, _ := c.sendPacket(now, 1200, true); !sent {
		t.Fatal("the window update did not go")
	}
	if want := []bool{true, false, true}; fmt.Sprint(fillers) != fmt.Sprint(want) {
		t.Fatalf("a ping, a data packet and a window update went as fillers %v, want %v", fillers, want)
	}
}

// With SendBatch, what a turn sends goes in one call, and a lossy transfer
// still arrives whole at the path's rate.
func TestBatchedSending(t *testing.T) {
	spec := pathSpec{rate: 20e6 / 8, delay: 30 * time.Millisecond, loss: 0.05, queueLimit: 60 * time.Millisecond}
	var calls, pkts atomic.Int64
	batched := func(c *Config) {
		send := c.Send
		last := uint64(0)
		c.SendBatch = func(ps [][]byte, filler []bool) error {
			calls.Add(1)
			pkts.Add(int64(len(ps)))
			for i, p := range ps {
				// Every one is still what was built, after all of them were.
				pn, _, _, err := parsePacketInto(p, nil)
				if err != nil || pn != 0 && pn <= last {
					t.Errorf("packet %d of %d is number %d, after %d: %v", i+1, len(ps), pn, last, err)
				}
				last = max(last, pn)
				_ = send(p, filler[i])
			}
			return nil
		}
	}
	cl, sv, _, _ := pair(t, spec, batched)
	data := randomBytes(3 << 20)
	s, _ := cl.Open("x:1")
	go func() {
		_, _ = s.Write(data)
		_ = s.CloseWrite()
	}()
	ss := accept(t, sv, 2*time.Second)
	got, err := io.ReadAll(ss)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}
	if calls.Load() == 0 || pkts.Load() <= calls.Load() {
		t.Fatalf("%d packets in %d calls: nothing was batched", pkts.Load(), calls.Load())
	}
	t.Logf("%d packets in %d calls", pkts.Load(), calls.Load())
}

var lastTailDump [2]string

// The last data packet of a burst is lost: with tail repairs the receiver
// rebuilds it a one-way trip after the burst, where without them it waits
// for the sender to find the loss and send it again, a round trip and more.
func TestTailRepairRebuildsALostTail(t *testing.T) {
	const oneWay = 40 * time.Millisecond
	run := func(repair bool) (time.Duration, uint64) {
		cfg := func(c *Config) { c.TailRepair = repair }
		cl, sv, up, _ := pair(t, pathSpec{rate: 20e6 / 8, delay: oneWay, loss: 0.05, queueLimit: 100 * time.Millisecond}, cfg)
		s, _ := cl.Open("x:1")
		ss := (*Stream)(nil)
		// Warm up: the loss rate is measured, and the path's round trip.
		warm := randomBytes(1 << 20)
		go func() { _, _ = s.Write(warm) }()
		ss = accept(t, sv, 2*time.Second)
		if _, err := io.ReadFull(ss, make([]byte, len(warm))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		up.mu.Lock()
		up.loss = 0
		end := uint64(len(warm)) + 20000
		var once sync.Once
		up.drop = func(p []byte) bool {
			_, _, fs, err := parsePacket(p)
			if err != nil {
				return false
			}
			for _, f := range fs {
				if f.typ == fStream && len(f.data) > 0 && f.off+uint64(len(f.data)) == end {
					dropped := false
					once.Do(func() { dropped = true })
					return dropped
				}
			}
			return false
		}
		up.mu.Unlock()
		start := time.Now()
		if _, err := s.Write(randomBytes(20000)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(ss, make([]byte, 20000)); err != nil {
			t.Fatal(err)
		}
		took := time.Since(start)
		if repair {
			lastTailDump = [2]string{cl.Dump(), sv.Dump()}
		}
		rebuilt := fresh(t, sv).Rebuilt
		cl.Close()
		sv.Close()
		return took, rebuilt
	}
	with, rebuilt := run(true)
	without, _ := run(false)
	t.Logf("burst with its last packet lost: %v with tail repairs (%d rebuilt), %v without", with, rebuilt, without)
	// The burst takes 8 ms to serialise at 20 Mbit/s; then the quiet time and
	// the repairs. Without them: the time threshold, 9/8 of a round trip, and
	// the trip back.
	if rebuilt == 0 || with > oneWay+45*time.Millisecond || with > without/2 {
		t.Logf("sender: %s\nreceiver: %s", lastTailDump[0], lastTailDump[1])
		t.Fatalf("with repairs the burst took %v (%d rebuilt), over a %v one-way path", with, rebuilt, oneWay)
	}
	if without < 2*oneWay {
		t.Fatalf("without repairs the lost packet came back in %v: the test lost nothing", without)
	}
}

// A reader that closes its end of a stream the peer is still sending on stops
// the peer: its writes fail with a reset, as a TCP sender's would.
func TestClosingStopsThePeersSending(t *testing.T) {
	cl, sv, _, _ := pair(t, pathSpec{rate: 40e6 / 8, delay: 20 * time.Millisecond, queueLimit: 50 * time.Millisecond}, nil)
	s, _ := cl.Open("x:1")
	_, _ = s.Write([]byte("GET /big"))
	ss := accept(t, sv, 2*time.Second)
	werr := make(chan error, 1)
	go func() {
		buf := make([]byte, 256<<10)
		for i := 0; i < 400; i++ { // 100 MB: far more than the test waits for
			if _, err := ss.Write(buf); err != nil {
				werr <- err
				return
			}
		}
		werr <- nil
	}()
	if _, err := io.ReadFull(s, make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	select {
	case err := <-werr:
		if !errors.Is(err, ErrReset) {
			t.Fatalf("the sender's write ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the sender was still sending 5 s after the reader closed")
	}
}

// Pieces of a stream that overlap, repeat and arrive in any order come out as
// the stream, once.
func TestReassemblyOfOverlappingPieces(t *testing.T) {
	rng := mrand.New(mrand.NewSource(5))
	for round := 0; round < 50; round++ {
		c := newConn(Config{Send: func([]byte, bool) error { return nil }})
		s := newStream(c, 2, "x:1", false)
		data := randomBytes(20000 + rng.Intn(80000))
		type piece struct{ off, end int }
		var pieces []piece
		for covered := 0; covered < len(data); {
			n := 1 + rng.Intn(3000)
			start := max(0, covered-rng.Intn(1500)) // overlapping what came before
			end := min(len(data), start+n)
			pieces = append(pieces, piece{start, end})
			covered = max(covered, end)
		}
		for i := 0; i < len(pieces)/4; i++ { // and some again
			pieces = append(pieces, pieces[rng.Intn(len(pieces))])
		}
		rng.Shuffle(len(pieces), func(i, j int) { pieces[i], pieces[j] = pieces[j], pieces[i] })
		for _, p := range pieces {
			c.onStreamData(s, uint64(p.off), data[p.off:p.end], p.end == len(data))
		}
		got := s.readQ.appendAt(nil, 0, s.readQ.len())
		if !bytes.Equal(got, data) || len(s.segs) != 0 {
			t.Fatalf("round %d: %d bytes delivered of %d, %d segments left", round, len(got), len(data), len(s.segs))
		}
	}
	// A retransmission that starts where a shorter piece did and goes further:
	// the longer one is what fills the stream.
	c := newConn(Config{Send: func([]byte, bool) error { return nil }})
	s := newStream(c, 2, "x:1", false)
	data := randomBytes(3000)
	for _, p := range [][2]int{{1000, 1500}, {1000, 2000}, {0, 1000}, {2000, 3000}} {
		c.onStreamData(s, uint64(p[0]), data[p[0]:p[1]], p[1] == len(data))
	}
	if got := s.readQ.appendAt(nil, 0, s.readQ.len()); !bytes.Equal(got, data) {
		t.Fatalf("a longer copy at the same offset was not kept: %d bytes of %d", len(got), len(data))
	}
}

// Short responses on a lossy path, after a transfer that measured it: bursts
// too short to fill the path measure how fast they were sent, not the path,
// and the rate estimate must not shrink round after round on them.
func TestShortBurstsDoNotShrinkTheRate(t *testing.T) {
	cl, sv, _, _ := pair(t, pathSpec{rate: 20e6 / 8, delay: 30 * time.Millisecond, loss: 0.2, queueLimit: 60 * time.Millisecond}, nil)
	s, _ := cl.Open("x:1")
	_, _ = s.Write([]byte{1})
	ss := accept(t, sv, 2*time.Second)
	if _, err := io.ReadFull(ss, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	warm := randomBytes(3 << 20)
	go func() { _, _ = ss.Write(warm) }()
	if _, err := io.ReadFull(s, make([]byte, len(warm))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	before := sv.Stats().Bandwidth
	go func() {
		buf := make([]byte, 1)
		for {
			if _, err := io.ReadFull(ss, buf); err != nil {
				return
			}
			_, _ = ss.Write(make([]byte, 16<<10))
		}
	}()
	for i := 0; i < 60; i++ {
		_, _ = s.Write([]byte{1})
		if _, err := io.ReadFull(s, make([]byte, 16<<10)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	after := sv.Stats().Bandwidth
	t.Logf("rate estimate %.0f after the transfer, %.0f after 60 short responses", before, after)
	if after < before/2 {
		t.Fatalf("short responses shrank the rate estimate from %.0f to %.0f", before, after)
	}
}

// A burst of one packet is followed, once the sender has been silent for a
// moment, by the repairs that make it sure to arrive. A full packet: none
// where the path loses one in a hundred (it is sure enough alone), its two
// halves where it loses one in twenty, more where it loses more. A small
// one -- a request -- is made certain, which its two halves do already at
// one in a hundred. A sender that does not send repairs ahead of loss sends
// none.
func TestALonePacketIsFollowedByItsRepairs(t *testing.T) {
	for _, c := range []struct {
		loss  float64
		bytes int
		ahead bool
		want  int
	}{
		{0.01, 1100, true, 0},
		{0.05, 1100, true, 2},
		{0.30, 1100, true, 5},
		{0.01, 60, true, 2},
		{0.05, 60, true, 3},
		{0.30, 60, true, 8},
		{0.30, 60, false, 0},
	} {
		var out [][]byte
		conn := newConn(Config{Client: true, TailRepair: c.ahead, Send: func(p []byte, _ bool) error { out = append(out, append([]byte(nil), p...)); return nil }})
		conn.loss.share, conn.loss.seen = c.loss, lossSpan
		s, _ := conn.Open("x:1")
		s.sendQ.push(randomBytes(c.bytes))
		now := time.Now()
		conn.sendAll(now)
		if len(out) != 1 || !isData(out[0]) {
			t.Fatalf("loss %v: %d packets went for a write of %d bytes", c.loss, len(out), c.bytes)
		}
		// The silence is counted from when the send loop stopped, by the clock
		// it read itself after its last packet, not from the time it was given.
		due := conn.quietDue
		if due.Before(now.Add(stripeQuiet)) {
			t.Fatalf("loss %v: the silence that closes the stripe ends at %v, before %v from the write", c.loss, due.Sub(now), stripeQuiet)
		}
		conn.onTimers(due.Add(-stripeQuiet / 2))
		conn.stripesReview(now)
		if conn.stripeOwing() != nil {
			t.Fatalf("loss %v: repairs owed before the sender had been silent for %v", c.loss, stripeQuiet)
		}
		conn.onTimers(due)
		repairs := 0
		for {
			sent, _ := conn.sendPacket(due, 1300, true)
			if !sent {
				break
			}
			_, _, fs, err := parsePacket(out[len(out)-1])
			if err != nil || len(fs) != 1 || fs[0].typ != fRepair || fs[0].off != 1 || fs[0].max != 0 || fs[0].id != 1 {
				t.Fatalf("loss %v: what followed the packet was not a repair of it: %+v, %v", c.loss, fs, err)
			}
			if got, want := len(fs[0].data), (len(out[0])+1)/2+2; got != want {
				t.Fatalf("loss %v: a repair symbol of %d bytes for a packet of %d, want %d", c.loss, got, len(out[0]), want)
			}
			repairs++
		}
		if repairs != c.want {
			t.Errorf("loss %v, a packet of %d bytes, repairs ahead of loss %v: %d repairs followed it, want %d", c.loss, c.bytes, c.ahead, repairs, c.want)
		}
	}
}

// Responses on a warm connection with a packet lost in the middle: the
// repairs go out as the last of the data does -- also when pacing holds the
// loop back at that moment, as it does for responses paced out slowly -- and
// the response is whole in one round trip, not two.
func TestRepairsFollowTheLastPacketAtOnce(t *testing.T) {
	const oneWay = 60 * time.Millisecond
	cfg := func(c *Config) { c.TailRepair = true }
	cl, sv, up, down := pair(t, pathSpec{rate: 40e6 / 8, delay: oneWay, loss: 0.05, queueLimit: 100 * time.Millisecond}, cfg)
	const size = 32 << 10
	go func() {
		s, err := sv.Accept(t.Context())
		if err != nil {
			return
		}
		buf := make([]byte, 1)
		for {
			if _, err := io.ReadFull(s, buf); err != nil {
				return
			}
			_, _ = s.Write(make([]byte, size))
		}
	}()
	s, _ := cl.Open("x:1")
	get := func() time.Duration {
		start := time.Now()
		_, _ = s.Write([]byte{1})
		if _, err := io.ReadFull(s, make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	for i := 0; i < 20; i++ { // the loss rate and the round trip are measured
		get()
	}
	time.Sleep(200 * time.Millisecond)
	up.mu.Lock()
	up.loss = 0 // the request arrives: what is timed is the response
	up.mu.Unlock()
	down.mu.Lock()
	down.loss = 0
	var mu sync.Mutex
	n := 0
	down.drop = func(p []byte) bool {
		_, _, fs, err := parsePacket(p)
		if err != nil {
			return false
		}
		for _, f := range fs {
			if f.typ == fStream && len(f.data) > 0 {
				mu.Lock()
				defer mu.Unlock()
				n++
				return n == 10
			}
		}
		return false
	}
	down.mu.Unlock()
	took := get()
	t.Logf("a %d kB response with its 10th packet lost: %v over a %v round trip", size>>10, took, 2*oneWay)
	if took > 2*oneWay+50*time.Millisecond {
		t.Fatalf("the response took %v: the lost packet waited for a retransmission", took)
	}
}

// A sender with data that the peer's window holds back is not
// application-limited: it has data, and what it measures is the path. One
// with nothing to send is.
func TestFlowControlPausesAreNotAppLimited(t *testing.T) {
	c := newConn(Config{Client: true, Send: func([]byte, bool) error { return nil }})
	s, _ := c.Open("x:1")
	s.openSent = true
	s.peerMax = 0 // the peer's window is closed
	s.sendQ.push(randomBytes(4000))
	c.sendAll(time.Now())
	if c.limited {
		t.Fatal("data held back by the peer's window counted as nothing to send")
	}
	idle := newConn(Config{Client: true, Send: func([]byte, bool) error { return nil }})
	is, _ := idle.Open("x:1")
	is.openSent = true
	idle.sendAll(time.Now())
	if !idle.limited {
		t.Fatal("a sender with nothing to send was not application-limited")
	}
}

// startWindow is the goodput of the first 2.5 s of a transfer over spec, with
// the sender told r of the path (nil: nothing).
func startWindow(t *testing.T, spec pathSpec, r *cc.Resume) (float64, Stats) {
	cl, sv, _, _ := pair(t, spec, func(c *Config) {
		if c.Client {
			c.Resume = r
		}
	})
	s, _ := cl.Open("x:1")
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		buf := make([]byte, 256<<10)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := s.Write(buf); err != nil {
				return
			}
		}
	}()
	ss := accept(t, sv, 3*time.Second)
	start := time.Now()
	var got int64
	buf := make([]byte, 64<<10)
	for time.Since(start) < 2500*time.Millisecond {
		n, err := ss.Read(buf)
		got += int64(n)
		if err != nil {
			break
		}
	}
	mbps := float64(got) * 8 / time.Since(start).Seconds() / 1e6
	time.Sleep(10 * time.Millisecond)
	return mbps, cl.Stats()
}

var resumePath = pathSpec{rate: 40e6 / 8, delay: 115 * time.Millisecond, loss: 0.075, queueLimit: 200 * time.Millisecond}

// Told the path it is on, a connection starts near its rate: the first 2.5 s
// of a transfer, which a cold start spends finding the rate, go at it.
func TestResumeStartsNearTheRememberedRate(t *testing.T) {
	timed(t, 1, func() string { return resumedStart(t) })
}

func resumedStart(t *testing.T) string {
	cold, _ := startWindow(t, resumePath, nil)
	warm, st := startWindow(t, resumePath, &cc.Resume{Bandwidth: 5e6, MinRTT: 230 * time.Millisecond, Loss: 0.075})
	t.Logf("first 2.5 s: %.1f Mbit/s cold, %.1f Mbit/s resumed (%s)", cold, warm, st.Resume)
	if st.Resume != "validated" {
		t.Fatalf("resume outcome %q, want validated", st.Resume)
	}
	// A round trip to confirm the path, one at half the rate to validate it:
	// over 2.5 s on a 230 ms path, 1.4 times a cold start's is the least.
	// (Six runs each: cold 9.7-12.1 Mbit/s, resumed 17.2-21.5, the ratio
	// 1.48-2.2; it was 1.5 before a cold start stopped taking its first,
	// application-limited samples for the path's rate and became faster.
	// Resume not working gives about 1.)
	if underRace {
		return "" // both starts are held back by the detector, not by the path
	}
	if warm < 1.4*cold {
		return fmt.Sprintf("resumed start %.1f Mbit/s, not 1.4 times the cold start's %.1f", warm, cold)
	}
	return ""
}

// Told ten times the path's rate, a connection finds out within the
// validation round trip, retreats, and the transfer goes on. The round trip
// it paced at half the told rate overflowed the path, and repairing that is a
// cost of a memory this wrong (RFC 9959 accepts it): so what is checked is
// that it retreats and that 4 MB still arrive in a bounded time, not how fast
// the first seconds go.
func TestResumeRetreatsFromAnOverstatedMemory(t *testing.T) {
	cl, sv, _, _ := pair(t, resumePath, func(c *Config) {
		if c.Client {
			c.Resume = &cc.Resume{Bandwidth: 50e6, MinRTT: 230 * time.Millisecond, Loss: 0.075}
		}
	})
	data := randomBytes(4 << 20)
	s, _ := cl.Open("x:1")
	go func() { _, _ = s.Write(data) }()
	ss := accept(t, sv, 3*time.Second)
	start := time.Now()
	got := make([]byte, len(data))
	_ = ss.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.ReadFull(ss, got); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("4 MB after an overstated memory: %v", err)
	}
	took := time.Since(start)
	time.Sleep(10 * time.Millisecond)
	st := cl.Stats()
	t.Logf("4 MB in %v after a memory ten times the path's rate (%s)", took.Round(time.Millisecond), st.Resume)
	if st.Resume != "retreated" {
		t.Fatalf("resume outcome %q, want retreated", st.Resume)
	}
	if took > 10*time.Second {
		t.Fatalf("4 MB took %v at 40 Mbit/s", took)
	}
}

// On a path that loses a fifth of everything, a connection that ended before
// it had told the path's own loss from the rest remembers no random loss. Its
// successor's jump loses a fifth as well, and is judged against what was seen
// then: it stands. Against a memory that saw no loss at all the same jump
// retreats, as it should: the path has changed.
func TestResumeIsJudgedAgainstTheLossThatWasSeen(t *testing.T) {
	lossy := pathSpec{rate: 40e6 / 8, delay: 115 * time.Millisecond, loss: 0.18, queueLimit: 200 * time.Millisecond}
	_, st := startWindow(t, lossy, &cc.Resume{Bandwidth: 4e6, MinRTT: 230 * time.Millisecond, Seen: 0.18})
	if st.Resume != "validated" {
		t.Errorf("a path losing 18%%, remembered as losing 18%% of its packets: resume outcome %q, want validated", st.Resume)
	}
	_, st = startWindow(t, lossy, &cc.Resume{Bandwidth: 4e6, MinRTT: 230 * time.Millisecond})
	if st.Resume != "retreated" {
		t.Errorf("a path losing 18%%, remembered as losing nothing: resume outcome %q, want retreated", st.Resume)
	}
}

// A memory of another path (a round trip a tenth of this one's) is not used.
func TestResumeIgnoresAnotherPathsMemory(t *testing.T) {
	_, st := startWindow(t, resumePath, &cc.Resume{Bandwidth: 5e6, MinRTT: 23 * time.Millisecond, Loss: 0.075})
	if st.Resume != "not used: the round trip differs" {
		t.Fatalf("resume outcome %q", st.Resume)
	}
}

// Packets spread over two paths, one 15 ms slower than the other, arrive out
// of order: after the first ones counted missing turn up, the receiver waits
// as long as they were late, and repairs stop being sent for nothing.
func TestPacketsOverPathsOfDifferentDelayAreWaitedFor(t *testing.T) {
	timed(t, 1, func() string { return reorderedTransfer(t) })
}

func reorderedTransfer(t *testing.T) string {
	cl, sv, up, _ := pair(t, pathSpec{rate: 40e6 / 8, delay: 30 * time.Millisecond, queueLimit: 60 * time.Millisecond}, nil)
	up.mu.Lock()
	up.slowShare, up.slowExtra = 0.5, 15*time.Millisecond
	up.mu.Unlock()
	data := randomBytes(8 << 20)
	s, _ := cl.Open("x:1")
	go func() { _, _ = s.Write(data); _ = s.CloseWrite() }()
	ss := accept(t, sv, 2*time.Second)
	start := time.Now()
	got, err := io.ReadAll(ss)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read %d bytes: %v", len(got), err)
	}
	took := time.Since(start)
	st, late := fresh(t, cl), fresh(t, sv).Lateness
	up.mu.Lock()
	sent, dropped := up.sent, up.lost
	up.mu.Unlock()
	t.Logf("8 MB over reordering paths in %v (%.1f Mbit/s); %d packets sent, %d dropped by the queue, %d counted lost; packets out of order came up to %v late",
		took.Round(time.Millisecond), float64(len(data))*8/took.Seconds()/1e6, sent, dropped, st.Lost, late)
	if late == 0 {
		t.Fatal("no packet came late: the test reordered nothing")
	}
	if float64(int64(st.Lost)-int64(dropped)) > 0.02*float64(sent) {
		return fmt.Sprintf("%d of %d packets found lost beyond the %d the queue dropped", st.Lost, sent, dropped)
	}
	return ""
}

// Packets a tail repair rebuilt are acknowledged late, but nothing was
// reordered: on a path that keeps order the loss rules stay as they are.
func TestRebuiltPacketsAreNotTakenForReordering(t *testing.T) {
	timed(t, 1, func() string { return rebuiltResponses(t) })
}

func rebuiltResponses(t *testing.T) string {
	cl, sv, _, _ := pair(t, pathSpec{rate: 40e6 / 8, delay: 50 * time.Millisecond, loss: 0.15, queueLimit: 100 * time.Millisecond},
		func(c *Config) { c.TailRepair = true })
	s, _ := cl.Open("x:1")
	_, _ = s.Write([]byte{1})
	ss := accept(t, sv, 3*time.Second)
	req := make([]byte, 1)
	go func() {
		for {
			if _, err := io.ReadFull(ss, req); err != nil {
				return
			}
			if _, err := ss.Write(randomBytes(64 << 10)); err != nil {
				return
			}
		}
	}()
	for i := 0; i < 20; i++ {
		if i > 0 {
			_, _ = s.Write([]byte{1})
		}
		_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(s, make([]byte, 64<<10)); err != nil {
			t.Fatalf("response %d: %v", i, err)
		}
	}
	st, back := fresh(t, sv), fresh(t, cl)
	rebuilt, late := back.Rebuilt, back.Lateness
	t.Logf("20 responses of 64 kB at 15%% loss: %d counted lost, %d rebuilt by repairs; taken for late by %v", st.Lost, rebuilt, late)
	if rebuilt == 0 {
		t.Fatal("no packet was rebuilt: the test checks nothing")
	}
	if late > 0 {
		return fmt.Sprintf("rebuilt packets taken for %v late on a path that keeps order (%d rebuilt)", late, rebuilt)
	}
	return ""
}

// A response that lost fifteen of its fifty-odd packets is rebuilt from the
// repairs behind it, in one trip: the repairs are independent equations
// however many are needed (fec's mixed coefficients), and the receiver keeps
// a stripe's repairs until they suffice. And the sender hears that it is
// whole though the first report of it is lost: no repair goes afterwards to
// ask.
func TestRepairsRebuildAHeavilyDamagedResponse(t *testing.T) {
	timed(t, 2, func() string { return damagedResponse(t) })
}

func damagedResponse(t *testing.T) string {
	const oneWay = 50 * time.Millisecond
	cl, sv, up, down := pair(t, pathSpec{rate: 40e6 / 8, delay: oneWay, loss: 0.2, queueLimit: 100 * time.Millisecond},
		func(c *Config) { c.TailRepair = true })
	s, _ := cl.Open("x:1")
	_, _ = s.Write([]byte{1})
	ss := accept(t, sv, 3*time.Second)
	go func() {
		req := make([]byte, 1)
		for {
			if _, err := io.ReadFull(ss, req); err != nil {
				return
			}
			if _, err := ss.Write(randomBytes(64 << 10)); err != nil {
				return
			}
		}
	}()
	get := func() time.Duration {
		start := time.Now()
		_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(s, make([]byte, 64<<10)); err != nil {
			t.Fatalf("response: %v", err)
		}
		return time.Since(start)
	}
	get()
	for i := 0; i < 30; i++ { // the loss rate is learned
		_, _ = s.Write([]byte{1})
		get()
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	// The acknowledgements come back whole but for the first that reports
	// the stripe whole: the next must report it again, or the sender sends
	// another repair to ask, a round trip on.
	var reportsLost int
	up.mu.Lock()
	up.loss = 0
	up.drop = func(p []byte) bool {
		if namesWhole(p) && reportsLost == 0 {
			reportsLost++
			return true
		}
		return false
	}
	up.mu.Unlock()
	down.mu.Lock()
	down.loss = 0
	dropped, seen := 0, 0
	down.drop = func(p []byte) bool {
		_, _, fs, err := parsePacket(p)
		if err != nil {
			return false
		}
		for _, f := range fs {
			if f.typ == fStream && len(f.data) > 0 {
				seen++
				if seen%2 == 1 && dropped < 15 {
					dropped++
					return true
				}
			}
		}
		return false
	}
	down.mu.Unlock()
	rebuilt0 := cl.Stats().Rebuilt
	_, _ = s.Write([]byte{1})
	took := get()
	time.Sleep(oneWay / 2)
	repairs := sv.Stats().Repairs // all of the response's have gone by now
	time.Sleep(5 * oneWay)
	asked := sv.Stats().Repairs - repairs
	rebuilt := cl.Stats().Rebuilt - rebuilt0
	down.mu.Lock()
	n := dropped
	down.mu.Unlock()
	t.Logf("64 kB response with %d of its packets lost: %v, %d rebuilt, %d repairs sent afterwards", n, took.Round(time.Millisecond), rebuilt, asked)
	up.mu.Lock()
	rl := reportsLost
	up.mu.Unlock()
	if underRace {
		// Under the detector the repairs and the ACKs of the rebuilding come
		// too late for any of this to be told (on a small machine not one
		// packet was rebuilt in time): that run is for the detector's own
		// findings.
		return ""
	}
	if n != 15 || rebuilt != 15 || rl != 1 || asked != 0 || took > 2*oneWay+60*time.Millisecond {
		t.Logf("server: %s\nclient: %s", sv.Dump(), cl.Dump())
		return fmt.Sprintf("%d packets lost, %d rebuilt, in %v; %d reports lost, %d repairs sent afterwards", n, rebuilt, took.Round(time.Millisecond), rl, asked)
	}
	return ""
}

// A receiver acknowledges every eighth packet, at a gap, or when its timer
// runs out -- not each time it has read what arrived, which made one ACK for
// every two packets.
func TestAcknowledgementsAreSparse(t *testing.T) {
	cl, sv, up, down := pair(t, pathSpec{rate: 40e6 / 8, delay: 20 * time.Millisecond, queueLimit: 50 * time.Millisecond}, nil)
	data := randomBytes(4 << 20)
	s, _ := cl.Open("x:1")
	go func() { _, _ = s.Write(data); _ = s.CloseWrite() }()
	ss := accept(t, sv, 2*time.Second)
	got, err := io.ReadAll(ss)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read %d bytes: %v", len(got), err)
	}
	up.mu.Lock()
	down.mu.Lock()
	sent, back, dropped := up.sent, down.sent, up.lost
	down.mu.Unlock()
	up.mu.Unlock()
	t.Logf("4 MB: %d packets sent, %d dropped by the queue, %d sent back", sent, dropped, back)
	if back*5 > sent {
		t.Fatalf("%d packets sent back for %d sent", back, sent)
	}
}

// On a path whose window holds a handful of packets the sender asks for an
// ACK every packet or two (fAckFreq), not every eighth: waiting for the ACK
// timer every round trip held a 20 Mbit/s path of half a millisecond, whose
// window is four packets, to under half its rate.
//
// What the receiver ends on follows the sender's window, and on a busy
// machine ACKs come late and in clumps, the sender takes the path for a
// larger one and asks for every third packet or so. So the path is held to
// its rate and to an ACK asked for more often than the default, and the
// quarter of the window is checked where nothing is timed
// (TestAckEveryIsAQuarterOfTheWindow).
func TestSmallWindowsAskForFrequentAcks(t *testing.T) {
	timed(t, 1, func() string { return smallWindowTransfer(t) })
}

func smallWindowTransfer(t *testing.T) string {
	cl, sv, _, _ := pair(t, pathSpec{rate: 20e6 / 8, delay: 250 * time.Microsecond, queueLimit: 5 * time.Millisecond}, nil)
	data := randomBytes(4 << 20)
	s, _ := cl.Open("x:1")
	go func() { _, _ = s.Write(data); _ = s.CloseWrite() }()
	ss := accept(t, sv, 2*time.Second)
	start := time.Now()
	got, err := io.ReadAll(ss)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read %d bytes: %v", len(got), err)
	}
	mbps := float64(len(data)) * 8 / time.Since(start).Seconds() / 1e6
	t.Logf("4 MB at %.1f Mbit/s over a 20 Mbit/s path of 0.5 ms; the sender's window %d bytes, the receiver acknowledged every %d packets", mbps, cl.Stats().Cwnd, sv.ackThresh)
	if mbps < 15 || sv.ackThresh >= ackEvery {
		return fmt.Sprintf("%.1f Mbit/s over a 20 Mbit/s path, acknowledged every %d packets", mbps, sv.ackThresh)
	}
	return ""
}

func TestAckEveryIsAQuarterOfTheWindow(t *testing.T) {
	const mp = 1200
	for _, c := range []struct{ packets, want int }{
		{0, 1}, {1, 1}, {4, 1}, {7, 1}, {8, 2}, {11, 2}, {12, 3}, {14, 3}, {31, 7}, {32, 8}, {400, 8},
	} {
		if got := ackEveryFor(c.packets*mp, mp); got != c.want {
			t.Errorf("a window of %d packets: an ACK every %d, want every %d", c.packets, got, c.want)
		}
	}
}

// Nothing is sent twice. A packet lost, the repairs first sent for it lost
// as well, and the repairs sent after those lost again: the data arrives
// whole, and no byte of the stream went in more than one packet.
func TestNothingIsSentTwice(t *testing.T) {
	cl, sv, up, _ := pair(t, pathSpec{rate: 40e6 / 8, delay: 20 * time.Millisecond, queueLimit: 50 * time.Millisecond}, nil)
	var target uint64
	carried := map[uint64]int{} // stream offset: how many packets began a frame there
	repairsLost := 0
	up.mu.Lock()
	up.drop = func(p []byte) bool {
		_, _, fs, err := parsePacket(p)
		if err != nil {
			return false
		}
		for _, f := range fs {
			if f.typ == fRepair && target != 0 && repairsLost < 5 {
				repairsLost++ // the first round of repairs, whole, and most of the second
				return true
			}
			if f.typ != fStream || len(f.data) == 0 {
				continue
			}
			carried[f.off]++
			if target == 0 && f.off >= 20000 {
				target = f.off
				return true
			}
		}
		return false
	}
	up.mu.Unlock()
	data := randomBytes(64 << 10)
	s, _ := cl.Open("x:1")
	go func() { _, _ = s.Write(data); _ = s.CloseWrite() }()
	ss := accept(t, sv, 2*time.Second)
	_ = ss.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, err := io.ReadAll(ss)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read %d bytes: %v", len(got), err)
	}
	st, rebuilt := fresh(t, cl), fresh(t, sv).Rebuilt
	up.mu.Lock()
	defer up.mu.Unlock()
	t.Logf("the packet with the data at %d lost, and %d of the repairs after it: %d repairs sent, %d packets rebuilt at the far end", target, repairsLost, st.Repairs, rebuilt)
	if target == 0 || repairsLost != 5 || rebuilt == 0 {
		t.Fatalf("the test lost nothing: target %d, %d repairs lost, %d rebuilt", target, repairsLost, rebuilt)
	}
	for off, n := range carried {
		if n != 1 {
			t.Fatalf("the data at %d went in %d packets", off, n)
		}
	}
}

// A response one of whose packets is lost and twenty others held back past
// its repairs -- as those sent on a slower path are -- is rebuilt once the
// slow ones arrive, not a round trip later when the lost one has gone again:
// counted missing while they were on their way, they made the repairs too few.
func TestRepairsAreTriedAgainWhenSlowPacketsArrive(t *testing.T) {
	const oneWay = 50 * time.Millisecond
	cl, sv, up, down := pair(t, pathSpec{rate: 40e6 / 8, delay: oneWay, loss: 0.1, queueLimit: 100 * time.Millisecond},
		func(c *Config) { c.TailRepair = true })
	s, _ := cl.Open("x:1")
	_, _ = s.Write([]byte{1})
	ss := accept(t, sv, 3*time.Second)
	go func() {
		req := make([]byte, 1)
		for {
			if _, err := io.ReadFull(ss, req); err != nil {
				return
			}
			if _, err := ss.Write(randomBytes(64 << 10)); err != nil {
				return
			}
		}
	}()
	get := func() time.Duration {
		start := time.Now()
		_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(s, make([]byte, 64<<10)); err != nil {
			t.Fatalf("response: %v", err)
		}
		return time.Since(start)
	}
	get()
	for i := 0; i < 20; i++ { // the loss rate is learned
		_, _ = s.Write([]byte{1})
		get()
		time.Sleep(20 * time.Millisecond)
	}
	_, _ = s.Write([]byte{1, 1, 1, 1}) // and the repair budget filled
	for i := 0; i < 4; i++ {
		get()
	}
	time.Sleep(300 * time.Millisecond)
	up.mu.Lock()
	up.loss = 0
	up.mu.Unlock()
	down.mu.Lock()
	down.loss = 0
	seen := 0
	down.drop = func(p []byte) bool { // the 10th data packet of the next response
		if isData(p) {
			seen++
			return seen == 10
		}
		return false
	}
	down.hold = func(p []byte) time.Duration { // the 20th to the 39th, held past the repairs
		if isData(p) && seen >= 20 && seen < 40 {
			return 40 * time.Millisecond
		}
		return 0
	}
	down.mu.Unlock()
	rebuilt0 := cl.Stats().Rebuilt
	_, _ = s.Write([]byte{1})
	took := get()
	rebuilt := fresh(t, cl).Rebuilt - rebuilt0
	t.Logf("64 kB response, one packet lost and twenty held 40 ms: %v, %d rebuilt", took.Round(time.Millisecond), rebuilt)
	// The held packets come 40 ms late (with the repairs, the last of them
	// need not); the lost one, sent again, would take a round trip and more
	// after the repairs.
	late := took > 2*oneWay+100*time.Millisecond
	if underRace {
		late = false // how long it takes is the detector's doing there, not the path's
	}
	if rebuilt == 0 || late {
		t.Fatalf("%v, %d rebuilt over a %v one-way path", took, rebuilt, oneWay)
	}
}

// isData says whether a packet carries stream data.
func isData(p []byte) bool {
	_, _, fs, err := parsePacket(p)
	if err != nil {
		return false
	}
	for _, f := range fs {
		if f.typ == fStream && len(f.data) > 0 {
			return true
		}
	}
	return false
}

// Reports have no number: one that is lost leaves no gap in the packets that
// arrive, and the end that sends a download has nothing to answer. A gap is
// a numbered packet missing, and is told at once.
func TestReportsLeaveNoGapInThePacketNumbers(t *testing.T) {
	report := func(largest uint64) []byte {
		return reportPart(nil, appendTally(nil, &tally{largest: largest, settled: largest + 1, next: largest + 1}))
	}
	ping := func(pn uint64) []byte { return append(putUv(putUv(nil, pn), 0), fPing) }
	now := time.Unix(1_700_000_000, 0)

	c := newConn(Config{Client: true, Send: func([]byte, bool) error { return nil }})
	for i := uint64(1); i <= 5; i++ { // five of the peer's reports arrive, of however many it sent
		c.onPacket(report(i), now)
	}
	if c.ackNow || !c.ackDue.IsZero() || !c.arr.topAt.IsZero() {
		t.Fatalf("after reports alone: a report due (now %v), largest arrived %d", c.ackNow, c.arr.top)
	}
	c.onPacket(ping(1), now)
	if c.ackNow {
		t.Fatal("a packet in order was answered at once")
	}
	c.onPacket(ping(3), now)
	if !c.ackNow {
		t.Fatal("packet 2 missing, and not answered at once")
	}
}

// When the pacing holds back what there is to send, and the window would let
// it go, the path is told how long the sender went without sending: what it
// is to hold on the way out so as not to wait for the sender.
func TestThePathIsToldHowLongThePacingHeldTheSenderBack(t *testing.T) {
	w := newWay()
	cfg := Config{Client: true, Send: func([]byte, bool) error { return nil }, MaxPacket: func() int { return 1300 }}
	w.config(&cfg, newWay())
	c := newConn(cfg)
	s, _ := c.Open("x:1")
	s.openSent = true
	s.sendQ.push(randomBytes(64 << 10))
	t0 := time.Now()
	c.look()
	c.nextSend = t0.Add(10 * time.Millisecond) // the pacing holds what there is
	c.sendAll(t0)
	if c.heldAt.IsZero() {
		t.Fatal("held back by the pacing, and no note of when")
	}
	c.look()
	c.sendAll(t0.Add(12 * time.Millisecond))
	if k := w.est.View().Keep; k < 12*time.Millisecond {
		t.Fatalf("held back 12 ms with data and room, and the path keeps %v for it", k)
	}
}

// Trailing data that arrives after a stream is closed locally triggers a reset,
// and must still be credited as received and consumed so the peer's connection
// window is not permanently short by that segment.
func TestTrailingDataAfterCloseCreditsConnectionWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := newConn(Config{})
	s := c.peerStream(1)
	if s == nil {
		t.Fatal("peerStream(1) returned nil")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	seg := make([]byte, 1200)
	c.onStreamData(s, 0, seg, true)
	c.queueWindowUpdates(now)

	check := func(stage string) {
		t.Helper()
		s.mu.Lock()
		recvHigh, consumed, readLen, resetSent := s.recvHigh, s.consumed, s.readQ.len(), s.resetSent
		s.mu.Unlock()
		if recvHigh != 1200 || c.connRecvd != 1200 || consumed != 1200 || c.connConsumed != 1200 {
			t.Fatalf("%s: recvHigh=%d connRecvd=%d consumed=%d connConsumed=%d, want all 1200",
				stage, recvHigh, c.connRecvd, consumed, c.connConsumed)
		}
		if readLen != 0 {
			t.Fatalf("%s: readQ len = %d, want 0", stage, readLen)
		}
		if !resetSent {
			t.Fatalf("%s: resetSent = false, want true", stage)
		}
		resets := 0
		for _, f := range c.ctrl {
			if f.typ == fReset && f.id == 1 && f.code == resetStopped {
				resets++
			}
		}
		if resets != 1 {
			t.Fatalf("%s: queued resets = %d, want 1", stage, resets)
		}
	}
	check("after trailing segment")

	// A duplicate copy of the same segment must not double-count or emit another reset.
	c.onStreamData(s, 0, seg, true)
	c.queueWindowUpdates(now)
	check("after duplicate trailing segment")
}

// When a stream is blocked at its flow-control window, sendAll still offers its
// backlog to the path estimator, which can start Careful Resume while zero
// packets go out. Once MAX_DATA unblocks the stream after minRTT, Careful
// Resume must retreat cleanly rather than staying stuck in "jumped".
func TestCarefulResumeUnblocksAfterWindowStall(t *testing.T) {
	w := newWay()
	var dataSent int
	var sendNow time.Time
	cfg := Config{
		Client: true,
		Send: func(p []byte, filler bool) error {
			ctr := w.sent(len(p), sendNow, filler)
			w.arrived(ctr, len(p), sendNow.Add(50*time.Millisecond))
			if !filler {
				dataSent++
			}
			return nil
		},
		MaxPacket: func() int { return 1200 },
		Resume:    &cc.Resume{Bandwidth: 4e6, MinRTT: 100 * time.Millisecond, Loss: 0.1},
	}
	w.config(&cfg, newWay())
	c := newConn(cfg)

	t0 := time.Now().Add(-500 * time.Millisecond)

	// Establish minRTT = 100 ms via a filler packet.
	ctr := w.sent(64, t0, true)
	w.arrived(ctr, 64, t0.Add(50*time.Millisecond))
	w.owe(false)
	w.est.OnAck(*w.report(t0.Add(50 * time.Millisecond)), t0.Add(100*time.Millisecond))

	// Put a stream at its 8 MiB peer window with 64 KiB queued.
	s, _ := c.Open("x:1")
	s.mu.Lock()
	s.openSent = true
	s.sendNext = defaultStreamWindow
	s.peerMax = defaultStreamWindow
	s.heardAt = defaultStreamWindow
	s.sendQ.push(make([]byte, 64<<10))
	s.mu.Unlock()
	c.connSent = defaultStreamWindow

	sendNow = t0.Add(100 * time.Millisecond)
	c.look()
	c.sendAll(sendNow)
	if dataSent != 0 {
		t.Fatalf("sent %d data packets while blocked at stream window, want 0", dataSent)
	}
	if got := w.est.View().Resume; got != "jumped" {
		t.Fatalf("after blocked Offer: Resume = %q, want jumped", got)
	}

	// More than minRTT later, MAX_DATA opens the stream window and data flows.
	unblockAt := time.Now()
	c.onFrames([]frame{{typ: fMaxData, id: s.id, max: 2 * defaultStreamWindow}}, unblockAt)
	sendNow = unblockAt
	c.look()
	c.sendAll(unblockAt)
	if dataSent == 0 {
		t.Fatal("no data packets sent after MAX_DATA opened stream window")
	}
	w.owe(false)
	w.est.OnAck(*w.report(unblockAt.Add(50 * time.Millisecond)), unblockAt.Add(100*time.Millisecond))

	v := w.est.View()
	if v.Resume != "not used: nothing sent" {
		t.Fatalf("after unblocking and acking: Resume = %q, want %q", v.Resume, "not used: nothing sent")
	}
	if v.LossKnown || v.LossFactor != 1 {
		t.Fatalf("after empty validation retreat: LossKnown=%v LossFactor=%v, want false and 1", v.LossKnown, v.LossFactor)
	}
}

// namesWhole says whether a packet's report names a stripe whole.
func namesWhole(p []byte) bool {
	_, _, fs, err := parsePacket(p)
	if err != nil {
		return false
	}
	for _, f := range fs {
		if f.typ != fTally {
			continue
		}
		for _, st := range f.tally.stripes {
			if st.whole {
				return true
			}
		}
	}
	return false
}
