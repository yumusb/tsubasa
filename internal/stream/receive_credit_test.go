// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"testing"
	"time"
)

func TestAdaptiveReceiveCredit(t *testing.T) {
	var credit receiveCredit
	now := time.Now()
	steps := []struct{ read, held, want uint64 }{
		{0, 0, 8},
		{8, 0, 16},
		{32, 0, 16},
		{0, 0, 8},
	}
	for i, step := range steps {
		credit.update(now, 150*time.Millisecond, step.read<<20, 16<<20, step.held<<20)
		if credit.limit != step.want<<20 {
			t.Fatalf("step %d: got %d MiB, want %d MiB (read=%d held=%d)", i, credit.limit>>20, step.want, step.read, step.held)
		}
		now = now.Add(time.Second)
	}
}

// A reader that falls behind stops the cap from growing.
func TestAdaptiveReceiveCreditStopsForABlockedReader(t *testing.T) {
	var credit receiveCredit
	now := time.Now()
	credit.update(now, 150*time.Millisecond, 0, 24<<20, 0)
	if credit.limit != 12<<20 {
		t.Fatalf("initial cap: got %d MiB", credit.limit>>20)
	}

	now = now.Add(time.Second)
	credit.update(now, 150*time.Millisecond, 10<<20, 24<<20, 20<<20)
	if credit.limit != 12<<20 {
		t.Fatalf("blocked reader grew cap: got %d MiB", credit.limit>>20)
	}

	now = now.Add(time.Second)
	credit.update(now, 150*time.Millisecond, 24<<20, 24<<20, 0)
	if credit.limit != 20<<20 {
		t.Fatalf("reader recovery did not grow cap: got %d MiB", credit.limit>>20)
	}
}
