// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"net"
	"sync"
	"time"

	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
)

// datagrams is the datagrams of a stream between two nodes as a UDP socket: one to a Read
// and one to a Write. One that is too long for a packet goes in pieces, as over a network
// it would: each datagram on the stream begins with a byte, 0 before one that is whole,
// and before a piece the number of the datagram it is of, behind which are the piece's
// own and how many there are.
type datagrams struct {
	s datagramStream
	n byte // the number of the last that Write has cut

	// Read's: the datagram whose pieces are coming. One that lacks a piece when the next
	// begins is lost.
	of     byte
	pieces [][]byte
	left   int
}

type datagramStream interface {
	SendDatagrams(ps [][]byte) error
	ReadDatagram() ([]byte, error)
	WaitDatagram()
	MaxDatagram() int
	SetReadDeadline(t time.Time) error
	Reset(code byte)
	Close() error
}

const pieceHead = 3

func (d *datagrams) Write(p []byte) (int, error) { return len(p), d.SendDatagram(p) }

// SendDatagrams is Write of several, which go together.
func (d *datagrams) SendDatagrams(ps [][]byte) error {
	most := d.s.MaxDatagram()
	o := outPool.Get().(*outPieces)
	defer outPool.Put(o)
	o.buf, o.each = o.buf[:0], o.each[:0]
	for _, p := range ps {
		size := most - pieceHead
		switch {
		case len(p) < most:
			o.add(p, 0)
			continue
		case size <= 0 || len(p) > 255*size:
			continue // lost: there is no session, or it is longer than any
		}
		if d.n++; d.n == 0 {
			d.n = 1
		}
		count := (len(p) + size - 1) / size
		for i := range count {
			o.add(p[i*size:min((i+1)*size, len(p))], d.n, byte(i), byte(count))
		}
	}
	err := d.s.SendDatagrams(o.each)
	if err == rstream.ErrDatagramTooLarge {
		return nil // one that no longer fits, the way having changed, is lost, and the flow is not
	}
	return err
}

// outPieces is what goes at once, each behind its head. No flow keeps one.
type outPieces struct {
	buf  []byte
	each [][]byte
}

var outPool = sync.Pool{New: func() any { return new(outPieces) }}

func (o *outPieces) add(p []byte, head ...byte) {
	at := len(o.buf)
	o.buf = append(append(o.buf, head...), p...)
	o.each = append(o.each, o.buf[at:]) // where buf has grown, what was added before stays in the old one
}

func (d *datagrams) Read(b []byte) (int, error) {
	p, err := d.next()
	return copy(b, p), err
}

// WaitRead is ferry.Waiter's.
func (d *datagrams) WaitRead() bool { d.s.WaitDatagram(); return true }

// stream is the one they are on, of those that a node has opened to this one.
func (d *datagrams) stream() *rstream.Stream { s, _ := d.s.(*rstream.Stream); return s }

func (d *datagrams) next() ([]byte, error) {
	for {
		p, err := d.s.ReadDatagram()
		if err != nil {
			return nil, err
		}
		if len(p) > 0 && p[0] == 0 {
			return p[1:], nil
		}
		if len(p) < pieceHead || p[1] >= p[2] {
			continue
		}
		if p[0] != d.of || len(d.pieces) != int(p[2]) {
			d.of, d.pieces, d.left = p[0], make([][]byte, p[2]), int(p[2])
		}
		if d.pieces[p[1]] == nil {
			d.pieces[p[1]] = p[pieceHead:]
			d.left--
		}
		if d.left == 0 {
			all := bytes.Join(d.pieces, nil)
			d.of, d.pieces = 0, nil
			return all, nil
		}
	}
}

func (d *datagrams) SendDatagram(p []byte) error        { return d.SendDatagrams([][]byte{p}) }
func (d *datagrams) ReadDatagram() ([]byte, error)      { return d.next() }
func (d *datagrams) Reset(code byte)                    { d.s.Reset(code) }
func (d *datagrams) Close() error                       { return d.s.Close() }
func (d *datagrams) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (d *datagrams) RemoteAddr() net.Addr               { return &net.UDPAddr{} }
func (d *datagrams) SetDeadline(t time.Time) error      { return d.s.SetReadDeadline(t) }
func (d *datagrams) SetReadDeadline(t time.Time) error  { return d.s.SetReadDeadline(t) }
func (d *datagrams) SetWriteDeadline(t time.Time) error { return nil }
