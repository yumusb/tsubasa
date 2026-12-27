// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/mesh"
)

// Where a server's clients go out.
//
// What a server's clients send to the internet goes out there, by its own line; or, where
// its owner says so, at another node that is an exit (NodeExit), and by way of one more if
// that is said as well. It is for the clients that have a password, and not for the other
// nodes: one of those that goes out here has named this one, and goes out by this one's
// line. A client's ping goes to no other node.

// ByName is what of a name says which nodes a way out is by: NAME, or BY>NAME, in at the
// one and out at the other. by is zero for the first.
func (x *Mesh) ByName(name string) (to, by mesh.ID, err error) {
	nodes := x.State().Nodes
	find := func(name string) (mesh.ID, error) {
		i := slices.IndexFunc(nodes, func(n mesh.Node) bool { return n.Cert.Name == name && n.Cert.Can&mesh.Revoked == 0 })
		if i < 0 {
			return mesh.ID{}, fmt.Errorf("there is no machine %q in the network", name)
		}
		return nodes[i].ID, nil
	}
	if first, last, ok := strings.Cut(name, ">"); ok {
		if name = last; first == last {
			return to, by, fmt.Errorf("by way of %q to itself", first)
		}
		if by, err = find(first); err != nil {
			return to, by, err
		}
	}
	to, err = find(name)
	return to, by, err
}

// clientsWay is a way out of the clients'.
type clientsWay struct {
	name string
	ctx  context.Context
	stop context.CancelFunc
	e    atomic.Pointer[NodeExit] // nil: not there yet, and nothing goes out meanwhile
	in   chan []byte              // the packets that go out by it
	hub  *tunHub
}

// ClientsOut has what the clients of this node's server send to the internet go out at the
// node of a name (ByName); "": here. What is open goes on as it is, for a while. The error
// is why nothing goes out there yet; it is tried on.
func (x *Mesh) ClientsOut(name string) error {
	var w *clientsWay
	if name != "" {
		w = &clientsWay{name: name, in: make(chan []byte, muxQueueOut), hub: x.server.hub}
		w.ctx, w.stop = context.WithCancel(x.ctx)
	}
	if was := x.clients.Swap(w); was != nil {
		time.AfterFunc(10*time.Minute, was.stop)
	}
	if w == nil {
		return nil
	}
	err := w.begin(x)
	if err != nil {
		go func() {
			for err := err; err != nil; err = w.begin(x) {
				select {
				case <-w.ctx.Done():
					return
				case <-x.news.Next():
				case <-time.After(10 * time.Second):
				}
			}
		}()
	}
	return err
}

const muxQueueOut = 1024

func (w *clientsWay) begin(x *Mesh) error {
	to, by, err := x.ByName(w.name)
	if err != nil {
		return err
	}
	e, err := x.Exit(to, by, w)
	if err != nil {
		return err
	}
	w.e.Store(e)
	go func() {
		if err := e.Start(w.ctx); err != nil && w.ctx.Err() == nil {
			x.cfg.notef("the clients' way out at %s: %v", w.name, err)
		}
	}()
	return nil
}

// ClientsWay is the name of the clients' way out, and whether it is there.
func (x *Mesh) ClientsWay() (name string, there bool) {
	w := x.clients.Load()
	if w == nil {
		return "", true
	}
	e := w.e.Load()
	if e == nil {
		return w.name, false
	}
	l, _, _, _ := e.session()
	return w.name, l != nil
}

var errNoWay = errors.New("the way out of this server's clients is not there")

// dial opens what a client's stream asks for.
func (w *clientsWay) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	e := w.e.Load()
	if e == nil {
		return nil, errNoWay
	}
	return exitDialer{e}.DialContext(ctx, network, addr)
}

// takes a client's packet, if it is for the internet.
func (w *clientsWay) takes(pkt []byte) bool {
	_, dst, ok := innerIPs(pkt)
	if !ok || !open(dst) {
		return false
	}
	offer(w.in, slices.Clone(pkt), "of the clients', for another machine")
	return true
}

// ReadPacket and WritePacket are the application's of that way out (NodeExit): the
// clients, by their addresses.
func (w *clientsWay) ReadPacket() ([]byte, error) {
	select {
	case p := <-w.in:
		return p, nil
	case <-w.ctx.Done():
		return nil, ErrNoPacket
	}
}

func (w *clientsWay) WritePacket(pkt []byte) error {
	_, dst, ok := innerIPs(pkt)
	if !ok || w.hub == nil {
		return nil
	}
	w.hub.mu.RLock()
	r := w.hub.byIP[dst]
	w.hub.mu.RUnlock()
	if r.deliver != nil {
		r.deliver(pkt, nil)
	}
	return nil
}

func (w *clientsWay) Close() error { return nil }
