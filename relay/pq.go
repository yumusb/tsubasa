// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"errors"
	"fmt"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/link"
)

// pqTimeout is how long the initiating end gives the post-quantum exchange
// before it gives the session up and dials again.
var pqTimeout = 8 * time.Second // a variable for the tests

// pqWait is how long the initiator waits for the other end before sending more:
// a little over the round trip the handshake just measured.
func pqWait(rtt time.Duration) time.Duration {
	return min(max(rtt+rtt/4+20*time.Millisecond, 60*time.Millisecond), time.Second)
}

// pqIO is the wire the exchange runs over.
type pqIO struct {
	read  func([]byte) (int, error)
	write func([]byte) error
	// deadline bounds the next read. Nil on a wire that loses nothing (a stream):
	// there the exchange needs no timer, only its two flights.
	deadline func(time.Time) error
}

// upgradeLink runs the initiator's side of the post-quantum exchange on a link
// just made, and returns once the session has its second keys. It does nothing
// on a session whose ends did not both announce the exchange. rtt is the round
// trip of the handshake.
func upgradeLink(io pqIO, l *link.Link, rtt time.Duration) error {
	first, err := l.PQInitiate()
	if err != nil {
		return err
	}
	if !l.PQPending() {
		return nil
	}
	send := func(wires [][]byte) error {
		for _, w := range wires {
			if err := io.write(w); err != nil {
				return err
			}
		}
		return nil
	}
	if err := send(first); err != nil {
		return err
	}
	wait := pqWait(rtt)
	end := time.Now().Add(pqTimeout)
	next := time.Now().Add(wait)
	buf := make([]byte, maxDatagram)
	for l.PQPending() {
		if err := l.PQErr(); err != nil {
			return fmt.Errorf("post-quantum exchange: %w", err)
		}
		now := time.Now()
		if !now.Before(end) {
			return errors.New("post-quantum exchange: no answer in time")
		}
		if io.deadline != nil {
			if !now.Before(next) {
				if err := send(l.PQTick()); err != nil {
					return err
				}
				next = now.Add(wait)
			}
			until := next
			if end.Before(until) {
				until = end
			}
			if err := io.deadline(until); err != nil {
				return err
			}
		}
		n, err := io.read(buf)
		if err != nil {
			if io.deadline != nil && isTimeout(err) {
				continue
			}
			return err
		}
		// A datagram that does not open is one under the keys this end is about to
		// have, or noise: neither ends the exchange.
		evs, _ := l.Decode(buf[:n])
		for _, ev := range evs {
			if ev.Type == link.EventReply {
				if err := send(ev.Reply); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// announced is caps as this configuration announces them: tests take parts out.
func (c Config) announced(caps crypto.Caps) crypto.Caps {
	if c.bare {
		caps |= crypto.CapCarry
	}
	if c.relays {
		caps |= crypto.CapHops
	}
	if c.FEC.Enabled {
		caps |= crypto.CapAlong
	}
	return caps &^ c.without
}

// newInitiator is a handshake initiator announcing what this configuration does.
func (c Config) newInitiator() (*crypto.Initiator, error) {
	i, err := crypto.NewInitiator(c.PSK)
	if err == nil {
		i.Announce(c.announced(crypto.Capabilities))
	}
	if err == nil && c.without&(crypto.CapPQ|crypto.Cap312) == 0 {
		err = i.InPieces()
	}
	return i, err
}
