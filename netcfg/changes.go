// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"context"
	"sync/atomic"
	"time"
)

// changesSettle is what is told once of what changes together: a run's own
// routes come by the thousand.
const changesSettle = 100 * time.Millisecond

// Changes says when this machine's interfaces, addresses or routes have
// changed: something comes on the channel it returns, once for all that
// changed within a tenth of a second, until ctx is done. It hears from when it
// returns on: a caller that waits for a state looks for it after that and
// before it waits. Where the system does not say, it comes once a second.
func Changes(ctx context.Context) <-chan struct{} { return changes(ctx, hearChanges) }

// changes is Changes with what hears of them: hear begins to listen, and has
// changed called for each until what it returned, called with ctx, is done.
func changes(ctx context.Context, hear func(changed func()) (func(context.Context), error)) <-chan struct{} {
	ch := make(chan struct{}, 1)
	tell := func() {
		select {
		case ch <- struct{}{}:
		default: // one is waiting to be taken, and stands for this too
		}
	}
	var settling atomic.Bool
	listen, err := hear(func() {
		if !settling.Swap(true) {
			time.AfterFunc(changesSettle, func() { settling.Store(false); tell() })
		}
	})
	go func() {
		if err == nil {
			listen(ctx) // until ctx is done, or the system says no more
		}
		for t := time.NewTicker(time.Second); ; {
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
				tell()
			}
		}
	}()
	return ch
}
