// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command tsubasa-server terminates tsubasa sessions and forwards their decrypted
// UDP payloads to an upstream service (your real WireGuard/QUIC/game
// server). Run it on the far endpoint of the filtered path. With a calibrating
// client (the default) the server is told the window to shape its egress to, so
// -window can be left at 'auto'.
//
//	TSUBASA_PASSWORD=… tsubasa-server -listen :15300 -upstream 127.0.0.1:51820
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/version"
)

func main() {
	cfgPath := flag.String("config", "", "load settings from a TOML/INI file (keys = flag names; CLI flags override)")
	listen := flag.String("listen", ":15300", "wire address to listen on (UDP or fake-TCP data port). HOST:FIRST-LAST listens on a range of ports (64 at most) as one: a client of this build then tries flows to any of them over UDP and keeps, for each way, the ones that lose least, and makes a new session on one that answers when its port stops answering (fake-TCP too)")
	upstream := flag.String("upstream", "", "upstream UDP address to forward payloads to (host:port, required)")
	window := flag.String("window", "auto", "starting drop window as IPv4 total length LO-HI; 'auto' waits for a calibrating client to set it")
	fecOn := flag.Bool("fec", false, "forward error correction: recover loss without retransmits (set on both ends)")
	fecGen := flag.Int("fec-gen", 16, "FEC sources per generation")
	fecMin := flag.Int("fec-min", 0, "FEC: the least repairs per generation asked of the peer. It governs the redundancy the PEER adds to its egress: each side measures its own inbound loss and tells the sender what to use, so raise this here to get better protection on what you receive. 0: one, and once the path has lost nothing of some thousands of packets (3 over -fec-target) a repair only where it costs little, until a packet goes missing again: a full stream keeps one to a wider generation, a thin one sends none; 1 or more: never fewer")
	fecTarget := flag.Float64("fec-target", 0.001, "FEC residual-loss budget: the fraction of datagrams the redundancy asked of the peer may still leave unrecovered (0.001 = 99.9% delivered). Repairs are sized for the tail of the measured loss, not its mean; like -fec-min, this governs what you receive")
	harq := flag.Bool("harq", true, "FEC HARQ: ask the peer for fresh repairs for generations still undecodable, and answer its requests (with -fec; takes effect only when both ends run it; -harq=false turns it off)")
	ccOn := flag.Bool("cc", false, "EXPERIMENTAL: pace datagrams at the path's measured rate (see docs/how-it-works.md; set on both ends)")
	mtu := flag.Int("mtu", 1452, "max UDP payload to put on the wire (avoid IP fragmentation)")
	policy := flag.String("policy", "auto", "reshaping policy: auto|padup|split")
	obfsOn := flag.Bool("obfs", false, "wrap the wire in PSK-keyed obfuscation (set on both ends)")
	look := flag.String("look", "", "how the wire looks to someone watching it (set on both ends): empty, as -obfs says; quic, a session opens as a browser's QUIC handshake and every packet after is a QUIC short-header packet, in the obfuscation's place. UDP transport only; the handshake's datagrams are 1250 bytes, so the path must carry those")
	lookSite := flag.String("look-site", "", "with -look quic: the real site, host:port (UDP, as for HTTP/3), that flights which are not handshakes of this build are carried to, so that whoever probes the port talks to that site; it is sent at most three times what it sent. Over fake-TCP the same host:port over TCP, where a stranger's connection, its SYN not a client's, is carried. Empty: such flights get no answer, and a stranger's SYN none")
	obfsPrefix := flag.String("obfs-prefix", "none", "obfs prefix for this node's egress: none|tls (the client decodes either, so it need NOT match)")
	transport := flag.String("transport", "udp", "wire transport: udp | faketcp | auto. faketcp carries the wire under TCP headers, for paths that discard UDP (Linux, root); auto listens on both UDP and faketcp.")
	reorder := flag.Bool("reorder", true, "resequence received DATA so path reordering does not false-trigger retransmits in an inner TCP tunnel")
	reorderHold := flag.Duration("reorder-hold", 0, "how long the receiver waits for a missing datagram before giving it up and passing on what is held behind it (0 = the default, 40ms)")
	reorderDepth := flag.Int("reorder-depth", 0, "how many datagrams ahead of a missing one the receiver holds before giving it up without waiting longer (0 = the default, 256; made a power of two)")
	workers := flag.Int("workers", 1, "parallel receive workers via SO_REUSEPORT for multi-core (Linux; 1 = single)")
	idle := flag.Duration("idle", 2*time.Minute, "drop sessions idle longer than this")
	password := flag.String("password", "", "PSK password (prefer TSUBASA_PASSWORD env)")
	verbose := flag.Bool("v", false, "verbose logging")
	showVersion := flag.Bool("version", false, "print the version and the wire protocol it speaks, and exit")
	flag.Parse()
	if *showVersion {
		version.Print("tsubasa-server")
		return
	}

	if *cfgPath != "" {
		d, err := conf.ParseFile(*cfgPath)
		if err != nil {
			log.Fatalf("tsubasa-server: %v", err)
		}
		if err := conf.ApplyToFlags(flag.CommandLine, d, func(f string, a ...any) { log.Printf("tsubasa-server: config: "+f, a...) }); err != nil {
			log.Fatalf("tsubasa-server: %v", err)
		}
	}

	if *upstream == "" {
		log.Fatal("tsubasa-server: -upstream is required")
	}
	if w := relay.ObfsWarning(*obfsOn || *look != "", *listen); w != "" {
		log.Printf("tsubasa-server: %s", w)
	}
	pw, err := relay.Password(*password)
	if err != nil {
		log.Fatalf("tsubasa-server: %v", err)
	}
	win, err := relay.ParseWindowIPTotal(*window)
	if err != nil {
		log.Fatalf("tsubasa-server: %v", err)
	}
	pol, err := relay.ParsePolicy(*policy)
	if err != nil {
		log.Fatalf("tsubasa-server: %v", err)
	}

	upAddr, err := net.ResolveUDPAddr("udp", *upstream)
	if err != nil {
		log.Fatalf("tsubasa-server: resolve upstream: %v", err)
	}
	cfg := relay.Config{
		PSK:         crypto.DerivePSK(pw),
		Win:         win,
		MaxWire:     *mtu,
		Policy:      pol,
		Idle:        *idle,
		FEC:         relay.FECConfig{Enabled: *fecOn, MaxGen: *fecGen, MinRedundancy: *fecMin, ResidualTarget: *fecTarget, HARQ: *harq},
		CC:          *ccOn,
		Measure:     *ccOn,
		Workers:     *workers,
		Obfs:        *obfsOn,
		ObfsPrefix:  *obfsPrefix,
		Look:        *look,
		LookTarget:  *lookSite,
		Transport:   *transport,
		Reorder:     *reorder,
		ReorderHold: *reorderHold, ReorderDepth: *reorderDepth,
	}
	if *verbose {
		cfg.Logger = log.New(os.Stderr, "tsubasa-server ", log.LstdFlags|log.Lmsgprefix)
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("tsubasa-server: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The listeners close before main reports a failure: log.Fatalf skips deferred
	// calls, and closing a fake-TCP listener is what removes its iptables rule.
	serve := func() error {
		if *transport == "auto" {
			udpConn, err := relay.ListenPorts(*listen, *workers > 1)
			if err != nil {
				return fmt.Errorf("udp listen: %w", err)
			}
			defer udpConn.Close()
			ftConn, err := relay.ListenFakeTCP(*listen)
			if err != nil {
				return fmt.Errorf("faketcp listen: %w", err)
			}
			defer ftConn.Close()

			udpCfg := cfg
			udpCfg.Transport = "udp"
			ftCfg := cfg
			ftCfg.Transport = "faketcp"
			type runResult struct {
				name string
				err  error
			}
			runDone := make(chan runResult, 2)
			go func() { runDone <- runResult{"UDP", relay.NewServer(udpConn, upAddr, udpCfg).Run(ctx)} }()
			go func() { runDone <- runResult{"fake-TCP", relay.NewServer(ftConn, upAddr, ftCfg).Run(ctx)} }()
			log.Printf("tsubasa-server dual UDP+faketcp: %s -> %s | window IPtot %s (wire [%d,%d]) | fec=%v | mtu %d | policy %s",
				*listen, upAddr, *window, win.Lo, win.Hi, *fecOn, *mtu, pol)
			select {
			case <-ctx.Done():
				return nil
			case result := <-runDone:
				if result.err != nil {
					return fmt.Errorf("%s listener: %w", result.name, result.err)
				}
				return fmt.Errorf("%s listener stopped unexpectedly", result.name)
			}
		}

		conn, err := relay.ListenWire(*listen, *transport, *workers > 1)
		if err != nil {
			return fmt.Errorf("listen: %w", err)
		}
		defer conn.Close()
		log.Printf("tsubasa-server [%s]: %s -> %s | window IPtot %s (wire [%d,%d]) | fec=%v | mtu %d | policy %s",
			*transport, conn.LocalAddr(), upAddr, *window, win.Lo, win.Hi, *fecOn, *mtu, pol)
		relay.WarnPackets("tsubasa-server", "tsubasa-client and tsubasa-server have none", "use tsubasa-tun here, with -streams, and yamabiko at the other end")
		return relay.NewServer(conn, upAddr, cfg).Run(ctx)
	}
	if err := serve(); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatalf("tsubasa-server: %v", err)
	}
}
