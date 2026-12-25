// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command tsubasa-middle is a chained relay node: it terminates a downstream
// tsubasa session (from a client or another middle) and, per session, originates
// an upstream tsubasa session to the next hop, splicing application payloads
// between them. Each segment keeps its own size-window shaping, FEC and
// congestion control, so a multi-hop chain (e.g. front relay -> exchange entry -> exit) is fully
// self-controlled end to end, and every segment is unreliable so the nesting
// cannot meltdown the way nested reliable tunnels do.
//
// Run one on each intermediate node, pointing -next at the next hop's
// tsubasa-server (or tsubasa-middle); run a plain tsubasa-server on the final
// landing node and a tsubasa-client at the origin. Each middle reports its
// upstream-segment quality downstream, so the client's scorecard shows a per-hop
// picture of the whole chain.
//
// Toward the client side a middle listens as tsubasa-server does (-transport),
// and toward -next it is a client as tsubasa-client is (-up-transport, -paths,
// -keepalive, -hop, several addresses): each hop of a chain is set
// for the path it crosses.
//
//	TSUBASA_PASSWORD=… tsubasa-middle -listen :15300 -next landing.example:15300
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
	"strings"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/version"
)

func main() {
	cfgPath := flag.String("config", "", "load settings from a TOML/INI file (keys = flag names; CLI flags override)")
	listen := flag.String("listen", ":15300", "downstream UDP address to listen on (faces the client side); HOST:FIRST-LAST for a range of ports, as on tsubasa-server")
	next := flag.String("next", "", "next-hop tsubasa-server/middle address(es) (host:port, comma-separated: one is used at a time, and the next when it falls silent; required)")
	transport := flag.String("transport", "udp", "wire transport to listen with, as on tsubasa-server: udp | faketcp | auto. faketcp carries the wire under TCP headers, for paths that discard UDP (Linux, root); auto listens on both UDP and faketcp")
	upTransport := flag.String("up-transport", "", "wire transport toward -next, as on tsubasa-client: udp | faketcp | auto (UDP, and fake-TCP where it is counted to deliver more). Empty: udp where -transport is auto, and otherwise what -transport says")
	keepalive := flag.Duration("keepalive", 15*time.Second, "toward -next: keepalive interval, so that a chain that sits idle keeps its session there (0 disables)")
	hop := flag.Duration("hop", 0, "toward -next: after about this long (give or take a third) a session that has carried something is left for a new one, from fresh source ports and with a handshake of its own (0: never)")
	window := flag.String("window", "auto", "drop window as IPv4 total length LO-HI; 'auto' lets calibration set it")
	calibrate := flag.Bool("calibrate", true, "self-calibrate the upstream segment: probe and track the next hop's drop window")
	pmtu := flag.Bool("pmtu", true, "during upstream calibration, also discover the path MTU to the next hop")
	fecOn := flag.Bool("fec", false, "forward error correction on both segments: recover loss without retransmits")
	fecGen := flag.Int("fec-gen", 16, "FEC sources per generation")
	fecMin := flag.Int("fec-min", 0, "FEC: the least repairs per generation asked of the peer. It governs the redundancy the PEER adds to its egress: each side measures its own inbound loss and tells the sender what to use, so raise this here to get better protection on what you receive. 0: one, and once the path has lost nothing of some thousands of packets (3 over -fec-target) a repair only where it costs little, until a packet goes missing again: a full stream keeps one to a wider generation, a thin one sends none; 1 or more: never fewer")
	fecTarget := flag.Float64("fec-target", 0.001, "FEC residual-loss budget: the fraction of datagrams the redundancy asked of the peer may still leave unrecovered (0.001 = 99.9% delivered). Repairs are sized for the tail of the measured loss, not its mean; like -fec-min, this governs what you receive")
	harq := flag.Bool("harq", true, "FEC HARQ: ask the peer for fresh repairs for generations still undecodable, and answer its requests (with -fec; takes effect only when both ends run it; -harq=false turns it off)")
	ccOn := flag.Bool("cc", false, "EXPERIMENTAL: pace datagrams at each segment's measured rate (see docs/how-it-works.md)")
	obfsOn := flag.Bool("obfs", false, "wrap both segments' wire in PSK-keyed obfuscation")
	look := flag.String("look", "", "how the wire looks to someone watching it (set on both ends): empty, as -obfs says; quic, a session opens as a browser's QUIC handshake and every packet after is a QUIC short-header packet, in the obfuscation's place. UDP transport only; the handshake's datagrams are 1250 bytes, so the path must carry those")
	lookName := flag.String("look-name", "", "with -look quic: the server name this node's handshake to the next hop asks for")
	lookSite := flag.String("look-site", "", "with -look quic: the real site, host:port (UDP, as for HTTP/3), that flights which are not handshakes of this build are carried to, so that whoever probes the port talks to that site; it is sent at most three times what it sent. Empty: such flights get no answer")
	obfsPrefix := flag.String("obfs-prefix", "none", "obfs prefix for this node's egress: none|tls (peers decode either, so it need NOT match)")
	paths := flag.Int("paths", 1, "towards the next hop: sockets to open to the server, each a path of the one session with a source port of its own. Routers send different source ports over different links, which lose differently: each end measures every path and sends on those that lose least. 1 = one path. UDP transport only")
	reorder := flag.Bool("reorder", true, "resequence received DATA on both segments so path reordering does not false-trigger retransmits in an inner TCP tunnel")
	reorderHold := flag.Duration("reorder-hold", 0, "how long the receiver waits for a missing datagram before giving it up and passing on what is held behind it (0 = the default, 40ms)")
	reorderDepth := flag.Int("reorder-depth", 0, "how many datagrams ahead of a missing one the receiver holds before giving it up without waiting longer (0 = the default, 256; made a power of two)")
	mtu := flag.Int("mtu", 1452, "max UDP payload to put on the wire (avoid IP fragmentation)")
	policy := flag.String("policy", "auto", "reshaping policy: auto|padup|split")
	idle := flag.Duration("idle", 2*time.Minute, "drop downstream sessions idle longer than this")
	workers := flag.Int("workers", 1, "parallel downstream receive workers via SO_REUSEPORT for multi-core (Linux; 1 = single)")
	password := flag.String("password", "", "downstream PSK password (prefer TSUBASA_PASSWORD env)")
	upPassword := flag.String("up-password", "", "upstream PSK password toward -next (prefer TSUBASA_UP_PASSWORD env; defaults to downstream password)")
	verbose := flag.Bool("v", false, "verbose logging")
	showVersion := flag.Bool("version", false, "print the version and the wire protocol it speaks, and exit")
	flag.Parse()
	if *showVersion {
		version.Print("tsubasa-middle")
		return
	}

	if *cfgPath != "" {
		d, err := conf.ParseFile(*cfgPath)
		if err != nil {
			log.Fatalf("tsubasa-middle: %v", err)
		}
		if err := conf.ApplyToFlags(flag.CommandLine, d, func(f string, a ...any) { log.Printf("tsubasa-middle: config: "+f, a...) }); err != nil {
			log.Fatalf("tsubasa-middle: %v", err)
		}
	}

	if *next == "" {
		log.Fatal("tsubasa-middle: -next is required")
	}
	downPw, err := relay.Password(*password)
	if err != nil {
		log.Fatalf("tsubasa-middle: %v", err)
	}
	upPw := relay.UpstreamPassword(*upPassword, downPw)
	win, err := relay.ParseWindowIPTotal(*window)
	if err != nil {
		log.Fatalf("tsubasa-middle: %v", err)
	}
	pol, err := relay.ParsePolicy(*policy)
	if err != nil {
		log.Fatalf("tsubasa-middle: %v", err)
	}

	// A listener's auto is both wires at once, which is not a client's auto.
	up := *upTransport
	if up == "" {
		if up = *transport; up == "auto" {
			up = "udp"
		}
	}
	var nexts []*net.UDPAddr
	for _, a := range strings.Split(*next, ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		addr, err := net.ResolveUDPAddr("udp", a)
		if err != nil {
			log.Fatalf("tsubasa-middle: resolve next %q: %v", a, err)
		}
		if w := relay.ObfsWarning(*obfsOn || *look != "", a); w != "" {
			log.Printf("tsubasa-middle: %s", w)
		}
		if w := relay.FakeTCPWarning(up, *obfsOn, *obfsPrefix, *look, a); w != "" {
			log.Printf("tsubasa-middle: %s", w)
		}
		nexts = append(nexts, addr)
	}
	if len(nexts) == 0 {
		log.Fatal("tsubasa-middle: -next is required")
	}
	if w := relay.ObfsWarning(*obfsOn || *look != "", *listen); w != "" {
		log.Printf("tsubasa-middle: %s", w)
	}
	fec := relay.FECConfig{Enabled: *fecOn, MaxGen: *fecGen, MinRedundancy: *fecMin, ResidualTarget: *fecTarget, HARQ: *harq}
	// Downstream-facing: we are the responder; the downstream peer calibrates and
	// tells us its window, so we do not calibrate this side.
	downCfg := relay.Config{
		PSK: crypto.DerivePSK(downPw),
		Win: win, MaxWire: *mtu, Policy: pol,
		Idle: *idle, FEC: fec, CC: *ccOn, Workers: *workers, Obfs: *obfsOn, ObfsPrefix: *obfsPrefix,
		Look: *look, LookTarget: *lookSite,
		Transport:   *transport,
		Reorder:     *reorder,
		ReorderHold: *reorderHold, ReorderDepth: *reorderDepth,
	}
	// Upstream-facing: we are the initiator toward the next hop, so we calibrate
	// this segment ourselves (just like a client does).
	upCfg := relay.Config{
		PSK: crypto.DerivePSK(upPw), Win: win, MaxWire: *mtu, Policy: pol,
		Calibrate: *calibrate, FEC: fec, CC: *ccOn, Obfs: *obfsOn, ObfsPrefix: *obfsPrefix,
		Look: *look, LookName: *lookName,
		Transport: up, Hop: *hop,
		Reorder: *reorder, ReorderHold: *reorderHold, ReorderDepth: *reorderDepth, Paths: *paths,
	}
	upCfg.Calib.DiscoverMTU = *pmtu
	if *verbose {
		downCfg.Logger = log.New(os.Stderr, "tsubasa-middle ", log.LstdFlags|log.Lmsgprefix)
		upCfg.Logger = downCfg.Logger
		upCfg.Calib.Logger = downCfg.Logger
	}
	if err := downCfg.Validate(); err != nil {
		log.Fatalf("tsubasa-middle: downstream config: %v", err)
	}
	if err := upCfg.Validate(); err != nil {
		log.Fatalf("tsubasa-middle: upstream config: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The listeners close before main reports a failure: log.Fatalf skips deferred
	// calls, and closing a fake-TCP listener is what removes its iptables rule.
	serve := func() error {
		relay.WarnPackets("tsubasa-middle", "for every client that has this relay for its server", "name the server behind the chain at the client (via= in the link of a yamabiko node), and -carry-listen at that server")
		run := func(conn wire, cfg relay.Config) error {
			m := relay.NewMiddleTo(conn, nexts, cfg, upCfg)
			m.SetKeepalive(*keepalive)
			log.Printf("tsubasa-middle [%s]: %s <- downstream | upstream [%s] -> %v | window IPtot %s (wire [%d,%d]) | fec=%v | cc=%v | mtu %d",
				cfg.Transport, conn.LocalAddr(), up, nexts, *window, win.Lo, win.Hi, *fecOn, *ccOn, *mtu)
			return m.Run(ctx)
		}
		if *transport != "auto" {
			conn, err := relay.ListenWire(*listen, *transport, *workers > 1)
			if err != nil {
				return fmt.Errorf("listen: %w", err)
			}
			defer conn.Close()
			return run(conn, downCfg)
		}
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
		udpCfg, ftCfg := downCfg, downCfg
		udpCfg.Transport, ftCfg.Transport = "udp", "faketcp"
		stopped := make(chan error, 2)
		go func() { stopped <- fmt.Errorf("UDP listener: %w", orStopped(run(udpConn, udpCfg))) }()
		go func() { stopped <- fmt.Errorf("fake-TCP listener: %w", orStopped(run(ftConn, ftCfg))) }()
		select {
		case <-ctx.Done():
			return nil
		case err := <-stopped:
			return err
		}
	}
	if err := serve(); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatalf("tsubasa-middle: %v", err)
	}
}

// wire is what the relay listens on: a UDP socket, one for each port of a
// range, or a fake-TCP listener.
type wire interface {
	ReadFromUDP(b []byte) (int, *net.UDPAddr, error)
	WriteToUDP(b []byte, addr *net.UDPAddr) (int, error)
	SetReadDeadline(t time.Time) error
	LocalAddr() net.Addr
	Close() error
}

// orStopped is err, or that a listener which was to run until told to stop has
// stopped by itself.
func orStopped(err error) error {
	if err == nil {
		return errors.New("stopped unexpectedly")
	}
	return err
}
