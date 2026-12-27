// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"errors"
	"slices"
	"time"
)

// A connection goes on in another process.
//
// A program that is to run another version of itself, or with other settings, begins anew
// in its own place (anew), and what is open is to outlive that. There is little to
// keep for it: how far each stream has got and the bytes that wait in it, and at either end
// the packets of stripes that are not whole. A report is the state of the far end's account
// and no list of what came (tally.go), so the first that is heard says all that is there.
// What was on its way is taken as lost and made good as that is, and what was measured of
// the paths is measured again.
//
// So a processor goes from one task to another: what is under way is let go, and the
// registers are kept.

// ErrHalted is what those who wait on a stream are told when the connection is to be frozen.
var ErrHalted = errors.New("stream: the connection goes on elsewhere")

// Frozen is what is kept of a connection.
type Frozen struct {
	PN, AfSeq, PeerAfSeq uint64
	AckThresh            int
	AckDelay             time.Duration
	NextID               uint64

	// What the far end lets this one send, each stream to begin with and all of them, and
	// what of that is spent.
	PeerWindow, PeerMax, Sent uint64
	SaidWindow                uint64 // how far the far end sends on a stream of its own, to begin with
	PeerTold, WindowsDue      bool
	// And what this end lets the far one: how far, how much has come, and how much of that
	// streams since forgotten had read.
	LetIn, Came, Read uint64

	Streams []frozenStream
	Gone    map[uint64]uint64 // the streams forgotten, with how far each had come
	Said    []frozenWord      // control frames still to go

	Stripes              []frozenStripe // sent, and not known to be whole
	LastMember, PeerMark uint64

	Top, Base uint64         // the largest number that has come, and the far end's watermark
	Here      []frozenPacket // what is here from there on
	Sets      []frozenSet
}

type frozenWord struct {
	Type         byte
	ID, Max, Off uint64
	Code         byte
}

type frozenStream struct {
	ID                       uint64
	Local, Accepted, Waiting bool // Waiting: for Accept
	Addr                     string

	Unsent                          []byte
	Next, Unacked, PeerMax, HeardAt uint64
	PeerTold, Closed                bool
	FinSent, FinAcked               bool
	OpenSent, OpenAcked             bool

	Unread                                []byte
	Consumed, RecvNext, High, Max, SaidAt uint64
	ReadClosed, Fin                       bool
	FinAt                                 uint64
	Ahead                                 []frozenBytes // what came ahead of a gap

	ResetSent, ResetRecv, ResetAcked, WantReset bool
	Cut, Stopped                                bool
	ResetCode                                   byte
	Datagrams                                   [][]byte
}

type frozenBytes struct {
	Off uint64
	B   []byte
}

type frozenStripe struct {
	First, Span          uint64
	Brief, Beside, Uncut bool
	Repairs              int // that have been made of it: the next is another
	Members              []frozenMember
}

type frozenMember struct {
	PN       uint64
	B        []byte // its own content
	Must, In bool
	Frames   []frozenFrame
}

type frozenFrame struct {
	Type    byte
	ID, Len uint64
	Fin     bool
}

type frozenPacket struct {
	PN, First uint64
	Index     int
	B         []byte
}

type frozenSet struct {
	First, Span         uint64
	Brief, Uncut, Whole bool
	K, E, Got, Next     int
	Path                uint8
	Seeds               []uint32
	Coded               [][]byte
}

// Halt has everybody who waits on the connection's streams return, with ErrHalted: a Read
// though there is more to read, which Freeze keeps, an Accept. A Write takes all that it
// was given. A stream that this end opened is for somebody in this program and goes on for
// nobody: it is reset before they close it, and it looks as if that was all.
func (c *Conn) Halt() {
	c.halted.Store(true)
	c.offer()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.streams {
		s.mu.Lock()
		if s.local && s.err == nil && !(s.writeClosed && s.readClosed) {
			s.wantReset, s.resetCode, s.err = true, resetEnded, ErrReset
		}
		s.cond.Broadcast()
		s.mu.Unlock()
	}
	c.signal()
}

// Freeze ends the connection without a word to the far end, and returns what Thaw goes on
// from: nil if it was over. Whoever used its streams has stopped (Halt).
func (c *Conn) Freeze() *Frozen {
	c.Halt()
	r := make(chan *Frozen, 1)
	select {
	case c.freezeReq <- r:
	case <-c.done:
		return nil
	}
	<-c.ended
	c.Drop()
	return <-r
}

// freeze is Freeze in the connection's goroutine, between two turns.
func (c *Conn) freeze() *Frozen {
	f := &Frozen{
		PN: c.pn, AfSeq: c.afSeq, PeerAfSeq: c.peerAfSeq, AckThresh: c.ackThresh, AckDelay: c.ackDelay,
		PeerMax: c.connPeerMax, Sent: c.connSent, PeerTold: c.connTold, WindowsDue: c.windowsDue, SaidWindow: c.saidWindow,
		LetIn: c.connRecvMax, Came: c.connRecvd, Read: c.connConsumedBase,
		LastMember: c.lastMember, PeerMark: c.peerMark,
		Top: c.arr.top, Base: c.store.base, Gone: map[uint64]uint64{},
	}
	for _, w := range c.ctrl {
		f.Said = append(f.Said, frozenWord{w.typ, w.id, w.max, w.off, w.code})
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	f.NextID, f.PeerWindow = c.nextID, c.peerWindow
	for id, g := range c.forgotten {
		f.Gone[id] = g.high
	}
	for _, s := range c.streams {
		z := s.freeze()
		z.Waiting = slices.Contains(c.opened, s)
		f.Streams = append(f.Streams, z)
	}
	for _, s := range c.stripes {
		if s.done || s.must == 0 {
			continue // datagrams are not asked for again
		}
		z := frozenStripe{First: s.first, Span: s.span, Brief: s.brief, Beside: s.beside, Uncut: s.uncut, Repairs: s.nextR}
		for i, p := range s.members {
			m := frozenMember{PN: p.pn, Must: p.must, In: p.in}
			switch {
			case p.b != nil:
				m.B = p.b[p.own:]
			case s.uncut:
				m.B = s.block.Source(i)
			default: // its two halves
				m.B = slices.Concat(s.block.Source(2*i), s.block.Source(2*i+1))
			}
			for _, fr := range p.frames {
				m.Frames = append(m.Frames, frozenFrame{fr.typ, fr.id, fr.len, fr.fin})
			}
			z.Members = append(z.Members, m)
		}
		f.Stripes = append(f.Stripes, z)
	}
	for i, sl := range c.store.slots {
		if sl.got {
			f.Here = append(f.Here, frozenPacket{c.store.base + uint64(i), sl.first, sl.index, sl.b})
		}
	}
	for _, s := range c.sets {
		z := frozenSet{First: s.first, Span: s.span, Brief: s.brief, Uncut: s.uncut, Whole: s.whole, K: s.k, E: s.e, Got: s.got, Next: s.next, Path: s.path}
		for _, r := range s.repairs {
			z.Seeds, z.Coded = append(z.Seeds, r.seed), append(z.Coded, r.coded)
		}
		f.Sets = append(f.Sets, z)
	}
	return f
}

func (s *Stream) freeze() frozenStream {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := frozenStream{
		ID: s.id, Local: s.local, Accepted: s.accepted, Addr: s.addr,
		Unsent: s.sendQ.appendAt(nil, 0, s.sendQ.len()),
		Next:   s.sendNext, Unacked: s.unacked, PeerMax: s.peerMax, HeardAt: s.heardAt, PeerTold: s.peerTold, Closed: s.writeClosed,
		FinSent: s.finSent, FinAcked: s.finAcked, OpenSent: s.openSent, OpenAcked: s.openAcked,
		Unread:   s.readQ.appendAt(nil, 0, s.readQ.len()),
		Consumed: s.consumed, RecvNext: s.recvNext, High: s.recvHigh, Max: s.recvMax, SaidAt: s.said,
		ReadClosed: s.readClosed, Fin: s.finRecv, FinAt: s.recvFinOff,
		ResetSent: s.resetSent, ResetRecv: s.resetRecv, ResetAcked: s.resetAcked, WantReset: s.wantReset, ResetCode: s.resetCode,
		Cut: s.cut, Stopped: s.stopped,
		Datagrams: s.dgIn,
	}
	for _, g := range s.segs {
		f.Ahead = append(f.Ahead, frozenBytes{g.off, g.b})
	}
	s.sendQ.reset() // it is not to be there twice
	s.readQ.reset()
	return f
}

// Thaw is a connection that goes on from where one was frozen, with its streams: those that
// had been accepted, or were opened by this end; the others are to be accepted. It says how
// it stands to the far end as soon as a packet can go.
func Thaw(cfg Config, f *Frozen) (*Conn, []*Stream) {
	c := newConn(cfg)
	now := time.Now()
	c.pn, c.afSeq, c.peerAfSeq, c.nextID = f.PN, f.AfSeq, f.PeerAfSeq, f.NextID
	c.ackThresh, c.ackDelay = f.AckThresh, f.AckDelay
	c.connPeerMax, c.connSent, c.connTold, c.peerWindow, c.windowsDue = f.PeerMax, f.Sent, f.PeerTold, f.PeerWindow, f.WindowsDue
	c.connRecvMax, c.connRecvd, c.connConsumedBase = f.LetIn, f.Came, f.Read
	c.saidWindow = max(c.saidWindow, f.SaidWindow)
	c.lastMember, c.peerMark = f.LastMember, f.PeerMark
	for _, w := range f.Said {
		c.ctrl = append(c.ctrl, ctrlFrame{w.Type, w.ID, w.Max, w.Off, w.Code})
	}
	for id, high := range f.Gone {
		c.forgotten[id] = goneStream{now, high}
	}
	var open []*Stream
	for i := range f.Streams {
		s := thawStream(c, &f.Streams[i])
		if c.streams[s.id] = s; !s.local {
			c.theirs++
		}
		if f.Streams[i].Waiting {
			c.opened = append(c.opened, s)
		} else if s.local || s.accepted {
			open = append(open, s)
		}
	}
	for _, z := range f.Stripes {
		s := &stripe{first: z.First, span: z.Span, on: c.lane, k: len(z.Members), brief: z.Brief, beside: z.Beside, uncut: z.Uncut,
			nextR: z.Repairs, closed: true, began: now}
		for _, m := range z.Members {
			p := &sentPacket{pn: m.PN, at: now, size: len(m.B), st: s, on: c.lane, b: m.B, must: m.Must, in: m.In}
			for _, fr := range m.Frames {
				p.frames = append(p.frames, sentFrame{fr.ID, fr.Len, fr.Type, fr.Fin})
			}
			if m.Must {
				s.must++
			}
			s.members, s.size, s.longest = append(s.members, p), s.size+len(m.B), max(s.longest, len(m.B))
		}
		s.fly = s.k // until the far end says what it has of it
		c.stripes = append(c.stripes, s)
		c.live++
	}
	c.store.base = f.Base
	for _, p := range f.Here {
		c.store.put(p.PN, p.B, p.First, p.Index)
	}
	for _, z := range f.Sets {
		s := &recvSet{first: z.First, span: z.Span, brief: z.Brief, uncut: z.Uncut, whole: z.Whole, k: z.K, e: z.E, got: z.Got, next: z.Next, path: z.Path}
		for i := range z.Seeds {
			s.repairs = append(s.repairs, recvRepair{z.Seeds[i], z.Coded[i]})
		}
		c.sets = append(c.sets, s)
	}
	if f.Top > 0 {
		c.arr.top, c.arr.topAt, c.arr.settled, c.arr.below = f.Top, now, f.Top+1, f.Top+1 // what has not come by now does not
		c.ackNow, c.news = true, true
	}
	c.thawed, c.pingDue, c.lastEliciting = true, true, now
	if len(c.opened) > 0 {
		c.offer()
	}
	go c.run()
	return c, open
}

func thawStream(c *Conn, f *frozenStream) *Stream {
	s := newStream(c, f.ID, f.Addr, f.Local)
	s.accepted = f.Accepted
	s.sendQ.push(f.Unsent)
	s.sendNext, s.unacked, s.peerMax, s.heardAt, s.peerTold, s.writeClosed = f.Next, f.Unacked, f.PeerMax, f.HeardAt, f.PeerTold, f.Closed
	s.finSent, s.finAcked, s.openSent, s.openAcked = f.FinSent, f.FinAcked, f.OpenSent, f.OpenAcked
	s.readQ.push(f.Unread)
	s.consumed, s.recvNext, s.recvHigh, s.recvMax, s.said = f.Consumed, f.RecvNext, f.High, f.Max, f.SaidAt
	s.readClosed, s.finRecv, s.recvFinOff = f.ReadClosed, f.Fin, f.FinAt
	s.resetSent, s.resetRecv, s.resetAcked, s.wantReset, s.resetCode = f.ResetSent, f.ResetRecv, f.ResetAcked, f.WantReset, f.ResetCode
	if s.cut, s.stopped = f.Cut, f.Stopped; s.resetSent || s.resetRecv || s.wantReset || s.cut {
		s.err = ErrReset
	}
	s.dgIn = f.Datagrams
	for _, p := range s.dgIn {
		s.dgHeld += len(p)
	}
	for _, g := range f.Ahead {
		s.segs = append(s.segs, segment{g.Off, g.B})
	}
	return s
}
