// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package relay

import "net"

func routePayload(*net.UDPAddr) int { return 0 }

// batchWriter is Linux's sendmmsg; elsewhere there is none and datagrams go
// one at a time.
type batchWriter struct{}

const (
	gsoMaxSegments      = 8
	gsoMaxSegmentsClean = 32
)

func newBatchWriter(packetWire) *batchWriter { return nil }

func (b *batchWriter) write([][]byte, []*net.UDPAddr, bool) error { return nil }

func (b *batchWriter) takeRefusal() error { return nil }
func (b *batchWriter) takeLong() int      { return 0 }

func wrapBatchRead(c wireConn) wireConn { return c }

type serverBatchReader struct{}

func newServerBatchReader(packetWire) *serverBatchReader { return nil }

func (r *serverBatchReader) readEach(func([]byte, *net.UDPAddr)) error { return nil }
