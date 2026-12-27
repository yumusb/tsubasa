// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"testing"
	"time"
)

func TestStreamWireFeedback(t *testing.T) {
	var w streamWireBudget
	now := time.Now()
	check := func(want int) {
		t.Helper()
		if got := int(w.limit.Load()); got != want {
			t.Fatalf("limit %d, want %d", got, want)
		}
	}
	w.route = 1372
	w.update(now, 1452, 0.12, true)
	check(1372)
	w.update(now, 1452, 0.12, true)
	check(1308)
	w.update(now, 1452, 0.12, true)
	check(1308)
	for i := 0; i < 5; i++ {
		w.update(now.Add(10*time.Second), 1452, 0, true)
	}
	check(1340)
	w.update(now, 1200, 0, false)
	check(1200)
	for i := 0; i < 20; i++ {
		w.update(now.Add(time.Minute), 1200, 0.2, true)
	}
	check(1200)
}
