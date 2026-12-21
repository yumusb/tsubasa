// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux

package relay

import (
	"net"

	"golang.org/x/net/ipv4"
)

// batchWriter is Linux's sendmmsg; elsewhere there is none and datagrams go
// one at a time.
type batchWriter struct{}

func newBatchWriter(packetWire) *batchWriter { return nil }

func (b *batchWriter) write([][]byte, []*net.UDPAddr, bool) error { return nil }

func (b *batchWriter) takeRefusal() error { return nil }

func wrapBatchRead(c wireConn) wireConn { return c }

type serverBatchReader struct{}

func newServerBatchReader(packetWire) *serverBatchReader { return nil }

func (r *serverBatchReader) readBatch() ([]ipv4.Message, error) { return nil, nil }
