// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"bytes"
	"testing"
)

func TestByteQueueOperations(t *testing.T) {
	// Cross-chunk push, appendAt, partial discard, and read.
	src := make([]byte, 2*queueChunk+12345)
	for i := range src {
		src[i] = byte(i*31 + 7)
	}

	var q byteQueue
	// Push in uneven pieces crossing chunk boundaries.
	for off := 0; off < len(src); {
		step := min(10000, len(src)-off)
		q.push(src[off : off+step])
		off += step
	}
	if q.len() != len(src) {
		t.Fatalf("len = %d, want %d", q.len(), len(src))
	}

	// Cross-chunk appendAt spanning chunk 0 -> chunk 1 -> chunk 2.
	window := q.appendAt(nil, queueChunk-500, queueChunk+1000)
	if !bytes.Equal(window, src[queueChunk-500:2*queueChunk+500]) {
		t.Fatal("cross-chunk appendAt mismatch")
	}

	// Partial discard within chunk 0, then cross-chunk read, then partial discard again.
	q.discard(777)
	pos := 777
	if q.len() != len(src)-pos {
		t.Fatalf("after partial discard: len = %d, want %d", q.len(), len(src)-pos)
	}
	buf := make([]byte, queueChunk+2500)
	n := q.read(buf)
	if n != len(buf) || !bytes.Equal(buf[:n], src[pos:pos+n]) {
		t.Fatalf("cross-chunk read: n=%d, mismatch=%v", n, !bytes.Equal(buf[:n], src[pos:pos+n]))
	}
	pos += n

	// Read the rest in small uneven chunks.
	small := make([]byte, 1024)
	for q.len() > 0 {
		m := q.read(small)
		if !bytes.Equal(small[:m], src[pos:pos+m]) {
			t.Fatalf("small read mismatch at offset %d", pos)
		}
		pos += m
	}
	if pos != len(src) || q.len() != 0 {
		t.Fatalf("finished at pos=%d len=%d, want pos=%d len=0", pos, q.len(), len(src))
	}

	// Reset mid-queue and push fresh data reusing pooled chunks.
	q.push(src[:queueChunk+5000])
	q.discard(1234)
	q.reset()
	if q.len() != 0 {
		t.Fatalf("after reset: len = %d, want 0", q.len())
	}
	fresh := make([]byte, queueChunk+4096)
	for i := range fresh {
		fresh[i] = byte(i*17 + 3)
	}
	q.push(fresh)
	got := make([]byte, len(fresh))
	if m := q.read(got); m != len(fresh) || !bytes.Equal(got, fresh) {
		t.Fatalf("after reset-then-push: read %d bytes, equal=%v", m, bytes.Equal(got, fresh))
	}
	// Discarding past empty is a safe no-op.
	q.discard(100)
	if q.len() != 0 {
		t.Fatalf("after over-discard: len = %d, want 0", q.len())
	}
}

// Reusing the pooled *[]byte directly avoids heap-allocating a 24-byte slice
// header on every partial or full discard.
func TestByteQueuePoolAllocs(t *testing.T) {
	if underRace {
		t.Skip("allocation counts are not stable under -race")
	}
	payload := make([]byte, queueChunk)
	var q byteQueue
	// Warm the pool before measuring.
	q.push(payload)
	q.discard(len(payload))

	allocs := testing.AllocsPerRun(100, func() {
		q.push(payload)
		for i := 0; i < 32; i++ {
			q.discard(1024)
		}
	})
	if allocs > 1 {
		t.Fatalf("32 KiB push + 32x 1 KiB discard: %.0f allocs/run, want <= 1", allocs)
	}
}

func BenchmarkByteQueue(b *testing.B) {
	payload := make([]byte, queueChunk)
	var q byteQueue
	q.push(payload)
	q.discard(len(payload))
	b.SetBytes(queueChunk)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q.push(payload)
		for j := 0; j < 32; j++ {
			q.discard(1024)
		}
	}
}
