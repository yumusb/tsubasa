// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"errors"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

const noVersion = "no protocol version in common"

// A peer with the right key and no protocol version this server speaks gets an
// answer saying so, and both ends' logs name the reason. Without it the peer
// sees silence, which is also what a wrong password, a filtered port and a dead
// server look like.
func TestPeerWithNoCommonVersionIsToldSo(t *testing.T) {
	for _, obfs := range []bool{false, true} {
		name := "plain"
		if obfs {
			name = "obfs"
		}
		t.Run("udp/"+name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var srvLog, cliLog syncBuffer
			cfg := Config{
				PSK:     crypto.DerivePSK("version test pre-shared key, long enough"),
				MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second, Obfs: obfs,
			}
			scfg := cfg
			scfg.Logger = log.New(&srvLog, "", 0)
			srvConn := udpListen(t)
			defer srvConn.Close()
			srv := NewServer(srvConn, startEcho(ctx, t), scfg)
			srv.keys.resp.Speak(3, 3) // a server that has stopped speaking version 2
			go srv.Run(ctx)

			ccfg := cfg
			ccfg.Logger = log.New(&cliLog, "", 0)
			local := udpListen(t)
			defer local.Close()
			cctx, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer stop()
			err := NewClient(local, srvConn.LocalAddr().(*net.UDPAddr), ccfg, 0).Start(cctx)
			if err == nil {
				t.Fatal("the client started a tunnel")
			}
			// The client keeps trying (a server may be upgraded), so what it has
			// learned is in its log: the reason, not a read timeout.
			if got := cliLog.String(); !strings.Contains(got, noVersion) || !strings.Contains(got, "the peer speaks 3 to 3") {
				t.Errorf("client log does not name the reason:\n%s", got)
			}
			if strings.Contains(cliLog.String(), "timeout") {
				t.Errorf("the client waited out a timeout instead of being told:\n%s", cliLog.String())
			}
			if got := srvLog.String(); !strings.Contains(got, noVersion) || !strings.Contains(got, "the peer speaks 2 to 2") {
				t.Errorf("server log does not name the reason:\n%s", got)
			}
		})
	}

	t.Run("stream", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var srvLog syncBuffer
		cfg := Config{
			PSK: crypto.DerivePSK("version test pre-shared key, long enough"),
			Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
		}
		scfg := cfg
		scfg.Logger = log.New(&srvLog, "", 0)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		srv := NewStreamServer(ln, startEcho(ctx, t), scfg)
		srv.keys.resp.Speak(3, 3)
		go srv.Run(ctx)

		app := &chanApp{in: make(chan []byte, 4), out: make(chan []byte, 4)}
		err = NewStreamClient(app, StreamDialer(ln.Addr().String(), nil), cfg).Start(ctx)
		var ve *crypto.VersionError
		if !errors.As(err, &ve) || ve.PeerMin != 3 || ve.PeerMax != 3 {
			t.Fatalf("stream client start: %v, want a version error naming 3 to 3", err)
		}
		deadline := time.Now().Add(time.Second)
		for !strings.Contains(srvLog.String(), noVersion) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !strings.Contains(srvLog.String(), noVersion) {
			t.Errorf("server log does not name the reason:\n%s", srvLog.String())
		}
	})
}

// The answer goes to a peer this server would serve. One under a key it refuses
// in silence hears nothing here either.
func TestRefusedKeyGetsNoVersionAnswer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served, refused := crypto.DerivePSK("version test, the key that is served"), crypto.DerivePSK("version test, the key that is refused")
	cfg := Config{
		PSK: served, Peers: []Peer{{Name: "gone", PSK: refused, Refuse: "this client was taken off the server"}},
		MaxWire: 1452, Policy: sizing.Auto, Idle: 30 * time.Second,
	}
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)

	answered := func(psk []byte) bool {
		init, err := crypto.NewInitiator(psk)
		if err != nil {
			t.Fatal(err)
		}
		init.Offer(9, 9) // a version the server does not speak
		hello, _ := init.Hello()
		c, err := net.DialUDP("udp", nil, srvConn.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write(hello)
		_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		_, err = c.Read(make([]byte, 2048))
		return err == nil
	}
	if !answered(served) {
		t.Fatal("a peer on the served key got no answer about versions")
	}
	if answered(refused) {
		t.Fatal("a peer on the refused key got an answer")
	}
}
