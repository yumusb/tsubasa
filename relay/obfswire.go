// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/mimic"
	"github.com/AFK-in-RL/tsubasa/internal/obfs"
)

// wireConn is the client/segment side of the tsubasa wire (a connected UDP
// socket to the server), optionally wrapped in the outer obfuscation layer.
// Read/Write carry one inner wire datagram each.
type wireConn interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// plainWire is a wireConn over a connected datagram socket (UDP or fake-TCP) with
// no obfuscation.
type plainWire struct{ c wireConn }

func (w plainWire) Read(p []byte) (int, error)        { return w.c.Read(p) }
func (w plainWire) Write(p []byte) (int, error)       { return w.c.Write(p) }
func (w plainWire) SetReadDeadline(t time.Time) error { return w.c.SetReadDeadline(t) }
func (w plainWire) Close() error                      { return w.c.Close() }

// writeBare sends b bare where the wire is a chain's channel, and as Write
// does elsewhere.
func (w plainWire) writeBare(b []byte) (int, error) {
	if bw, ok := w.c.(bareWire); ok {
		return bw.writeBare(b)
	}
	return w.c.Write(b)
}

// shapedWire wraps a connected datagram socket (UDP or fake-TCP): what is written
// goes out under s, and what is read has s taken off. A datagram that is not one of
// s's -- a stray, a late copy of the server's handshake flight -- is passed over and
// not reported: the relay loops take a read error for a broken socket and reconnect.
type shapedWire struct {
	c wireConn
	s wireShaper
}

// shapePool is where a datagram is wrapped on its way out.
var shapePool = sync.Pool{New: func() any { b := make([]byte, wrapRoom+maxDatagram); return &b }}

// Read reads into p and unwraps there: several goroutines may read one wire (pumpWire
// and drainOld while a session is made in another's place), each with a p of its own.
func (w *shapedWire) Read(p []byte) (int, error) {
	for {
		n, err := w.c.Read(p)
		if err != nil {
			return 0, err // propagate timeouts etc. unchanged
		}
		if inner, err := w.s.UnwrapIn(p[:n]); err == nil {
			return copy(p, inner), nil
		} // else the read deadline still bounds the wait
	}
}

func (w *shapedWire) Write(p []byte) (int, error) {
	bp := shapePool.Get().(*[]byte)
	defer shapePool.Put(bp)
	b := (*bp)[:wrapRoom+copy((*bp)[wrapRoom:], p)]
	if _, err := w.c.Write(w.s.WrapIn(b, wrapRoom)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *shapedWire) SetReadDeadline(t time.Time) error { return w.c.SetReadDeadline(t) }
func (w *shapedWire) Close() error                      { return w.c.Close() }

// obfsMode is what a datagram begins with under the obfuscation: what c says, or else what suits
// the wire. In places a TCP flow is blocked whose first data looks random, and not one that begins
// as TLS; over UDP nothing begins as a TLS record does.
func (c Config) obfsMode() obfs.Mode {
	if c.ObfsPrefix == "tls" || c.ObfsPrefix == "" && c.Transport == "faketcp" {
		return obfs.ModeTLS
	}
	return obfs.ModePlain
}

// newObf builds the Obfuscator an initiator OWNS across re-handshakes, so an
// autotuned shaping mode survives reconnects (the obfuscator stores its mode
// atomically and is reused by every fresh wire). Returns nil where nothing is
// tuned: each wire then has one of its own.
func (c Config) newObf() *obfs.Obfuscator {
	if c.Obfs && c.Autotune > 0 {
		return obfs.New(c.PSK, c.obfsMode())
	}
	return nil
}

// shaper is what stands between a client of c and the wire: what the datagrams of a
// handshake go in, and the packets of a session, or, short, of one with short headers
// (crypto.Cap312). If obf is non-nil it is reused (so the caller's persistent,
// possibly-tuned shaping mode carries across a reconnect); otherwise a fresh obfuscator
// is derived from c.
func (c Config) shaper(obf *obfs.Obfuscator, short bool) wireShaper {
	var s wireShaper = unwrapped{}
	switch {
	case c.lookSegments():
		s = mimic.NewRecordShaper(c.PSK)
	case c.lookQUIC():
		s = mimic.NewDataShaper(c.PSK, true)
	case c.Obfs && obf != nil:
		s = obf
	case c.Obfs:
		s = obfs.New(c.PSK, c.obfsMode())
	}
	if short {
		return shorter(s)
	}
	return s
}

// shorter is s for the packets of a session with short headers.
func shorter(s wireShaper) wireShaper {
	switch s := s.(type) {
	case *obfs.Obfuscator:
		return s.Short()
	case *mimic.DataShaper:
		return s.Short()
	case *mimic.RecordShaper:
		return s.Short()
	}
	return s
}

// wrapWire turns a freshly-dialed UDP socket into a wireConn, with cfg's shaper on it.
func wrapWire(c wireConn, cfg Config, obf *obfs.Obfuscator, short bool) wireConn {
	if way, ok := c.(*wayConn); ok {
		return way // it goes inside another session
	}
	c = whole(c)
	if cfg.shaped() {
		return &shapedWire{c: c, s: cfg.shaper(obf, short)}
	}
	return plainWire{c: c}
}
