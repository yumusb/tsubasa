// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"testing"
	"time"
)

// A reader that keeps up should grow the receive cap on a long path.
func TestAdaptiveCreditFollowsReader(t *testing.T) {
	cl, sv, _, _ := pair(t, pathSpec{rate: 1e9 / 8, delay: 100 * time.Millisecond, queueLimit: 60 * time.Millisecond}, func(c *Config) {
		if c.Client {
			c.ConnWindow = 16 << 20
			c.AdaptiveCredit = true
		}
	})
	s, err := cl.Open("credit.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ss := accept(t, sv, 3*time.Second)
	defer ss.Close()
	data := randomBytes(64 << 20)
	go func() { _, _ = ss.Write(data); _ = ss.CloseWrite() }()

	buf := make([]byte, 64<<10)
	var got int64
	deadline := time.Now().Add(25 * time.Second)
	for got < int64(len(data)) && time.Now().Before(deadline) {
		n, err := s.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		got += int64(n)
		if got > 24<<20 {
			st := fresh(t, cl)
			if st.ReceiveCap <= 4<<20 {
				t.Fatalf("credit did not grow: %d", st.ReceiveCap)
			}
			t.Logf("after %d MiB, receive cap=%d MiB", got>>20, st.ReceiveCap>>20)
			return
		}
	}
	t.Fatalf("only read %d bytes", got)
}
