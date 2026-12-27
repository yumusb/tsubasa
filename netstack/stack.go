// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netstack

import (
	"errors"
	"io"
	"net"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/waiter"
)

// overTCP and overUDP are connections that somebody has with the stack, as ferry carries them.
func overTCP(wq *waiter.Queue, ep tcpip.Endpoint) net.Conn {
	return stackTCP{gonet.NewTCPConn(wq, ep), endpoint{wq, ep}}
}

func overUDP(wq *waiter.Queue, ep tcpip.Endpoint) net.Conn {
	return stackUDP{gonet.NewUDPConn(wq, ep), endpoint{wq, ep}}
}

type (
	stackTCP struct {
		*gonet.TCPConn
		endpoint
	}
	stackUDP struct {
		*gonet.UDPConn
		endpoint
	}
	endpoint struct {
		wq *waiter.Queue
		ep tcpip.Endpoint
	}
)

func (e endpoint) WaitRead() bool {
	const news = waiter.ReadableEvents | waiter.EventHUp | waiter.EventErr
	entry, told := waiter.NewChannelEntry(news)
	e.wq.EventRegister(&entry)
	defer e.wq.EventUnregister(&entry)
	if e.ep.Readiness(news) == 0 {
		<-told
	}
	return true
}

var errReset = errors.New("the connection was reset")

// Read says of a connection that was reset that it was. The stack tells that once, to a Write
// if one is first, and to a Read after it that there is no more.
func (t stackTCP) Read(p []byte) (int, error) {
	n, err := t.TCPConn.Read(p)
	if err == io.EOF && tcp.EndpointState(t.ep.State()) == tcp.StateError {
		err = errReset
	}
	return n, err
}

// Cut resets the connection once what was written to it has been taken: what is not out by
// then never goes. With two bytes for a send buffer the stack tells of room in it when nothing
// is left, and only then.
func (t stackTCP) Cut() {
	small := func() { t.ep.SocketOptions().SetSendBufferSize(2, true) }
	small() // the stack sets it too, up to here, and may be at it
	small()
	entry, told := waiter.NewChannelEntry(waiter.WritableEvents | waiter.EventHUp | waiter.EventErr)
	t.wq.EventRegister(&entry)
	defer t.wq.EventUnregister(&entry)
	small() // and it tells of it now, if that is so already
	if s := tcp.EndpointState(t.ep.State()); s != tcp.StateError && s != tcp.StateClose {
		<-told
	}
	t.ep.Abort()
}
