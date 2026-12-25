// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"sync"

	"github.com/AFK-in-RL/tsubasa/internal/near"
)

// byteQueue is a FIFO of bytes kept in fixed-size chunks. A slice that is
// appended at the back and cut at the front copies everything still in it
// whenever it outgrows its array: for a send buffer of megabytes, several
// bytes copied for every byte written. Here a byte is copied in and copied
// out, once each.
type byteQueue struct {
	chunks []*[]byte // each queueChunk long but the last, which fills up
	head   int       // bytes of *chunks[0] already taken
	n      int
}

const queueChunk = 32 << 10

var chunkPool = sync.Pool{New: func() any { b := make([]byte, 0, queueChunk); return &b }}

func (q *byteQueue) len() int { return q.n }

func (q *byteQueue) push(p []byte) {
	q.n += len(p)
	for len(p) > 0 {
		if k := len(q.chunks); k > 0 {
			last := *q.chunks[k-1]
			if room := cap(last) - len(last); room > 0 {
				m := min(room, len(p))
				*q.chunks[k-1] = append(last, p[:m]...)
				p = p[m:]
				continue
			}
		}
		c := chunkPool.Get().(*[]byte)
		*c = (*c)[:0]
		q.chunks = append(q.chunks, c)
	}
}

// appendAt appends n bytes starting off bytes from the front to dst.
func (q *byteQueue) appendAt(dst []byte, off, n int) []byte {
	off += q.head
	for _, cp := range q.chunks {
		if n == 0 {
			break
		}
		c := *cp
		if off >= len(c) {
			off -= len(c)
			continue
		}
		m := min(len(c)-off, n)
		dst = append(dst, c[off:off+m]...)
		n -= m
		off = 0
	}
	return dst
}

// ahead has the processor fetch the n bytes at the front, which another
// core may have written.
func (q *byteQueue) ahead(n int) {
	if len(q.chunks) > 0 {
		c := (*q.chunks[0])[q.head:]
		near.Read(c[:min(n, len(c))])
	}
}

// discard drops n bytes from the front.
func (q *byteQueue) discard(n int) {
	if n > q.n {
		n = q.n
	}
	q.n -= n
	for n > 0 {
		cp := q.chunks[0]
		left := len(*cp) - q.head
		if n < left {
			q.head += n
			return
		}
		n -= left
		q.head = 0
		*cp = (*cp)[:0]
		chunkPool.Put(cp)
		q.chunks[0] = nil
		q.chunks = q.chunks[1:]
	}
	if q.n == 0 && len(q.chunks) > 0 && q.head == len(*q.chunks[0]) {
		q.reset()
	}
}

// read moves up to len(p) bytes from the front into p.
func (q *byteQueue) read(p []byte) int {
	m := min(len(p), q.n)
	q.appendAt(p[:0], 0, m)
	q.discard(m)
	return m
}

// reset empties the queue, its chunks going back to the pool.
func (q *byteQueue) reset() {
	for _, cp := range q.chunks {
		*cp = (*cp)[:0]
		chunkPool.Put(cp)
	}
	q.chunks, q.head, q.n = nil, 0, 0
}
