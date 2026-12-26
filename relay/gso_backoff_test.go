// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"testing"
	"time"
)

func TestGSOBackoff(t *testing.T) {
	var b gsoBackoff
	now := time.Unix(100, 0)
	if !b.ready(now) {
		t.Fatal("a fresh backoff must be ready")
	}
	b.failed(now)
	if b.ready(now.Add(999 * time.Millisecond)) {
		t.Fatal("backoff retried before one second")
	}
	if !b.ready(now.Add(time.Second)) {
		t.Fatal("backoff did not expire after one second")
	}
	b.failed(now.Add(time.Second))
	if b.ready(now.Add(2 * time.Second)) {
		t.Fatal("backoff did not grow to two seconds")
	}
	if !b.ready(now.Add(2*time.Second + 2*time.Second)) {
		t.Fatal("backoff did not expire after two seconds")
	}
	b.succeeded()
	if !b.ready(now.Add(4*time.Second)) || b.step != 0 || !b.until.IsZero() {
		t.Fatal("success did not reset backoff")
	}
}
