// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package conf

import (
	"context"
	"os"
	"path/filepath"
	"time"
)

// Changes comes when the file at path is another than before, whoever wrote
// it: a program that replaced it, or an editor that wrote into it. It listens
// by the time it returns, and until ctx ends.
func Changes(ctx context.Context, path string) <-chan struct{} {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	c, stirred := make(chan struct{}, 1), make(chan struct{}, 1)
	var again <-chan time.Time
	if err := watch(ctx, filepath.Dir(path), path, func() {
		select {
		case stirred <- struct{}{}:
		default:
		}
	}); err != nil { // the system does not say: looked at as before
		t := time.NewTicker(2 * time.Second)
		context.AfterFunc(ctx, t.Stop)
		again = t.C
	}
	last := stampOf(path)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-again:
			case <-stirred:
				time.Sleep(100 * time.Millisecond) // an editor writes in more than one go
			}
			if now := stampOf(path); now != last {
				last = now
				select {
				case c <- struct{}{}:
				default:
				}
			}
		}
	}()
	return c
}

type stamp struct{ mod, size int64 }

func stampOf(path string) stamp {
	fi, err := os.Stat(path)
	if err != nil {
		return stamp{}
	}
	return stamp{fi.ModTime().UnixNano(), fi.Size()}
}
