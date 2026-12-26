// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"time"
)

// gsoBackoff keeps a failed segmentation path from being retried on every
// batch. A size refusal usually belongs to the current route, so retrying too
// often can turn a temporary MTU change into a stream of failed sends.
type gsoBackoff struct {
	until time.Time
	step  time.Duration
}

func (b *gsoBackoff) failed(now time.Time) {
	if b.step <= 0 {
		b.step = time.Second
	}
	b.until = now.Add(b.step)
	if b.step < time.Minute {
		b.step *= 2
		if b.step > time.Minute {
			b.step = time.Minute
		}
	}
}

func (b *gsoBackoff) ready(now time.Time) bool {
	return b.until.IsZero() || !now.Before(b.until)
}

func (b *gsoBackoff) succeeded() {
	b.until = time.Time{}
	b.step = 0
}
