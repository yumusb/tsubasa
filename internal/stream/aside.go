// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import "time"

// A batch of packets takes the loop as long to seal and to hand to the kernel as to build. When
// there is more to send than one, that is done by a goroutine beside the loop, which builds the
// next meanwhile. A single batch the loop sends itself: another would have to be woken for it.

// batch is packets of one path that go out together.
type batch struct {
	path   uint8
	pkts   [][]byte
	filler []bool   // whether each is one (Config.Send)
	size   int      // the bytes of them all, on the wire
	freed  [][]byte // buffers that nothing holds any more when it has gone
	err    error
}

// sender sends what it is handed, in that order.
type sender struct {
	work, back chan *batch
	going      []*batch // handed to it, and not back yet
	empty      []*batch
}

// hand gives it a batch, and returns an empty one. It waits while another waits already.
func (s *sender) hand(b *batch, send func(uint8, [][]byte, []bool) error) *batch {
	if s.work == nil {
		s.work, s.back = make(chan *batch, 1), make(chan *batch, 3) // one being sent, one waiting, and this
		go func() {
			for b := range s.work {
				b.err = send(b.path, b.pkts, b.filler)
				s.back <- b
			}
		}()
	}
	s.going = append(s.going, b)
	s.work <- b
	if k := len(s.empty); k > 0 {
		b, s.empty = s.empty[k-1], s.empty[:k-1]
		return b
	}
	return new(batch)
}

// ends waits until all has gone.
func (s *sender) ends() {
	if s.work != nil {
		close(s.work)
		for range s.going {
			<-s.back
		}
	}
}

// flush sends the batch that is being filled; more says that there is more to come.
func (c *Conn) flush(now time.Time, more bool) {
	c.takeSent(now)
	b := c.out
	if len(b.pkts) == 0 {
		if len(c.aside.going) == 0 { // what was freed may wait in one of those
			c.reclaim(b)
		}
		return
	}
	c.flushes++
	if more && c.parallel || len(c.aside.going) > 0 {
		c.out = c.aside.hand(b, c.cfg.SendBatch)
		c.out.path = b.path
		return
	}
	b.err = c.cfg.SendBatch(b.path, b.pkts, b.filler)
	c.emptied(b, now)
}

// takeSent takes back the batches that have been sent.
func (c *Conn) takeSent(now time.Time) {
	for len(c.aside.going) > 0 {
		select {
		case b := <-c.aside.back:
			c.emptied(b, now)
			c.aside.empty = append(c.aside.empty, b)
			c.aside.going = c.aside.going[:copy(c.aside.going, c.aside.going[1:])]
		default:
			return
		}
	}
}

// emptied empties a batch that has been sent.
func (c *Conn) emptied(b *batch, now time.Time) {
	if b.err != nil {
		c.sendFailed(now, len(b.pkts), b.err)
	}
	clear(b.pkts)
	b.pkts, b.filler, b.size, b.err = b.pkts[:0], b.filler[:0], 0, nil
	c.reclaim(b)
}

// reclaim takes back the buffers freed with a batch.
func (c *Conn) reclaim(b *batch) {
	for i, f := range b.freed {
		c.spare.put(f)
		b.freed[i] = nil
	}
	b.freed = b.freed[:0]
}

// handed is the bytes of what is to go by a path and has not been counted there yet: it is when
// it is sealed. What is being sent counts twice.
func (c *Conn) handed(path uint8) (n int) {
	for _, b := range c.aside.going {
		if b.path == path {
			n += b.size
		}
	}
	return n
}
