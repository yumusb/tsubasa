// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import "sync"

// byteQueue is a FIFO of bytes kept in fixed-size chunks. A slice that is
// appended at the back and cut at the front copies everything still in it
// whenever it outgrows its array: for a send buffer of megabytes, several
// bytes copied for every byte written. Here a byte is copied in and copied
// out, once each.
type queueBuf struct {
	b [queueChunk]byte
}

type queueEntry struct {
	buf *queueBuf
	n   int
}

type byteQueue struct {
	chunks []queueEntry // each queueChunk long but the last, which fills up
	head   int          // bytes of chunks[0] already taken
	n      int
}

const queueChunk = 32 << 10

var chunkPool = sync.Pool{New: func() any { return new(queueBuf) }}

func (q *byteQueue) len() int { return q.n }

func (q *byteQueue) push(p []byte) {
	q.n += len(p)
	for len(p) > 0 {
		if k := len(q.chunks); k > 0 {
			e := &q.chunks[k-1]
			if room := queueChunk - e.n; room > 0 {
				m := copy(e.buf.b[e.n:], p)
				e.n += m
				p = p[m:]
				continue
			}
		}
		buf := chunkPool.Get().(*queueBuf)
		m := copy(buf.b[:], p)
		q.chunks = append(q.chunks, queueEntry{buf: buf, n: m})
		p = p[m:]
	}
}

// appendAt appends n bytes starting off bytes from the front to dst.
func (q *byteQueue) appendAt(dst []byte, off, n int) []byte {
	off += q.head
	for i := range q.chunks {
		if n == 0 {
			break
		}
		e := &q.chunks[i]
		if off >= e.n {
			off -= e.n
			continue
		}
		m := min(e.n-off, n)
		dst = append(dst, e.buf.b[off:off+m]...)
		n -= m
		off = 0
	}
	return dst
}

// discard drops n bytes from the front.
func (q *byteQueue) discard(n int) {
	if n > q.n {
		n = q.n
	}
	q.n -= n
	for n > 0 {
		e := q.chunks[0]
		left := e.n - q.head
		if n < left {
			q.head += n
			return
		}
		n -= left
		q.head = 0
		chunkPool.Put(e.buf)
		q.chunks[0] = queueEntry{}
		q.chunks = q.chunks[1:]
	}
	if q.n == 0 && len(q.chunks) > 0 && q.head == q.chunks[0].n {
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
	for i := range q.chunks {
		if q.chunks[i].buf != nil {
			chunkPool.Put(q.chunks[i].buf)
			q.chunks[i] = queueEntry{}
		}
	}
	q.chunks, q.head, q.n = q.chunks[:0], 0, 0
}
