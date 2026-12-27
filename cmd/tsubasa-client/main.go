// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command tsubasa-client accepts plain UDP on a local port and tunnels it to a
// tsubasa-server, reshaping every datagram to dodge the path's drop window. By
// default it self-calibrates: it probes the path, discovers the window, and
// tells the server to shape the return path too. Point your real client
// (WireGuard peer endpoint, QUIC application, game) at the listen address.
//
//	TSUBASA_PASSWORD=… tsubasa-client -listen 127.0.0.1:15301 -server vps.example:15300
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/metrics"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/version"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:15301", "local UDP address to accept application traffic on")
	server := flag.String("server", "", "tsubasa-server address(es) (host:port, comma-separated for multi-route failover; required)")
	window := flag.String("window", "auto", "drop window as IPv4 total length LO-HI; 'auto' discovers it, 'none' disables")
	calibrate := flag.Bool("calibrate", true, "self-calibrate: probe the path and discover/track the drop window")
	pmtu := flag.Bool("pmtu", true, "during calibration, also discover the path MTU (largest non-fragmenting wire size)")
	fecOn := flag.Bool("fec", false, "forward error correction: recover loss without retransmits (set on both ends)")
	fecGen := flag.Int("fec-gen", 16, "FEC sources per generation (with a peer of 312 or before)")
	fecMin := flag.Int("fec-min", 0, "FEC: the least repairs per generation asked of the peer. It governs the redundancy the PEER adds to its egress: each side measures its own inbound loss and tells the sender what to use, so raise this here to get better protection on what you receive. 0: one, and once the path has lost nothing of some thousands of packets (3 over -fec-target) a repair only where it costs little, until a packet goes missing again: a full stream keeps one to a wider generation, a thin one sends none; 1 or more: never fewer (with a peer of 312 or before)")
	fecTarget := flag.Float64("fec-target", 0.001, "FEC residual-loss budget: the fraction of datagrams the redundancy asked of the peer may still leave unrecovered (0.001 = 99.9% delivered). Repairs are sized for the tail of the measured loss, not its mean; like -fec-min, this governs what you receive (with a peer of 312 or before)")
	harq := flag.Bool("harq", true, "FEC HARQ: ask the peer for fresh repairs for generations still undecodable, and answer its requests (with -fec; takes effect only when both ends run it; -harq=false turns it off) (with a peer of 312 or before)")
	report := flag.Duration("report", 0, "emit a path scorecard every interval (e.g. 1h; 0 disables)")
	ccOn := flag.Bool("cc", false, "EXPERIMENTAL: pace datagrams at the path's measured rate (see docs/how-it-works.md; set on both ends)")
	autotune := flag.Duration("autotune", 0, "try both prefixes of the obfuscation on the path, keep the one that loses less, and again this often (e.g. 30m; 0=off; needs -obfs)")
	mtu := flag.Int("mtu", 1452, "max UDP payload to put on the wire (avoid IP fragmentation)")
	policy := flag.String("policy", "auto", "reshaping policy: auto|padup|split")
	obfsOn := flag.Bool("obfs", false, "wrap the wire in PSK-keyed obfuscation (a server older than 312.25 has to be given it too)")
	look := flag.String("look", "", "how the wire looks to someone watching it: empty, as -obfs says; quic, a session opens as a browser's QUIC handshake and every packet after is a QUIC short-header packet, in the obfuscation's place. The handshake's datagrams are 1250 bytes, so the path must carry those. A server older than 312.25 has to be given it too")
	lookName := flag.String("look-name", "", "with -look quic: the name of the site the handshake asks for: one that serves HTTP/3, and that someone here might plausibly ask the server's address for. A server with no -look-site carries strangers there")
	obfsPrefix := flag.String("obfs-prefix", "", "what a datagram begins with under the obfuscation: none, or tls, as a TLS record does. Left out it is what suits the wire: nothing over UDP, and a TLS record's header under TCP headers. The other end reads either; with -autotune the client tries both")
	transport := flag.String("transport", "udp", "wire transport: udp | faketcp | auto. faketcp carries the wire under TCP headers, for paths that discard UDP (Linux as root, or Windows as administrator with WinDivert.dll and WinDivert64.sys beside the executable); auto is UDP, and faketcp where it is counted to deliver more: the server has to listen with auto too.")
	paths := flag.Int("paths", 1, "sockets to open to the server, each a path of the one session with a source port of its own. Routers send different source ports over different links, which lose differently: each end measures every path and sends on those that lose least. 1 = one path")
	reorder := flag.Bool("reorder", true, "resequence received DATA so path reordering does not false-trigger retransmits in an inner TCP tunnel")
	reorderHold := flag.Duration("reorder-hold", 0, "how long the receiver waits for a missing datagram before giving it up and passing on what is held behind it (0 = the default, 40ms)")
	reorderDepth := flag.Int("reorder-depth", 0, "how many datagrams ahead of a missing one the receiver holds before giving it up without waiting longer (0 = the default, 256; made a power of two)")
	keepalive := flag.Duration("keepalive", 15*time.Second, "keepalive interval (0 to disable); under -look quic 27s, unless this is under 15s")
	hop := flag.String("hop", "", "after about this long (give or take a third) a session that has carried something is left, at its next rest, for a new one, from fresh source ports and with a handshake of its own; the new one serves before the old is let go, and streams go on across it. A session is then a flow of minutes to one port, not of days. 0: never. Unless given, 15m with -look, and never without")
	metricsAddr := flag.String("metrics", "", "serve metrics at this address (e.g. 127.0.0.1:9300; JSON at /, Prometheus at /metrics)")
	password := flag.String("password", "", "PSK password (prefer TSUBASA_PASSWORD env)")
	verbose := flag.Bool("v", false, "verbose logging")
	showVersion := flag.Bool("version", false, "print the version and the wire protocol it speaks, and exit")
	flag.Parse()
	if *showVersion {
		version.Print("tsubasa-client")
		return
	}

	if *server == "" {
		log.Fatal("tsubasa-client: -server is required")
	}
	pw, err := relay.Password(*password)
	if err != nil {
		log.Fatalf("tsubasa-client: %v", err)
	}
	win, err := relay.ParseWindowIPTotal(*window)
	if err != nil {
		log.Fatalf("tsubasa-client: %v", err)
	}
	pol, err := relay.ParsePolicy(*policy)
	if err != nil {
		log.Fatalf("tsubasa-client: %v", err)
	}
	every, err := relay.ParseHop(*hop)
	if err != nil {
		log.Fatalf("tsubasa-client: -hop: %v", err)
	}

	listenAddr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		log.Fatalf("tsubasa-client: resolve listen: %v", err)
	}
	var servers []*net.UDPAddr
	for _, s := range strings.Split(*server, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		a, err := net.ResolveUDPAddr("udp", s)
		if err != nil {
			log.Fatalf("tsubasa-client: resolve server %q: %v", s, err)
		}
		if w := relay.ObfsWarning(*obfsOn || *look != "", s); w != "" {
			log.Printf("tsubasa-client: %s", w)
		}
		if w := relay.PrefixWarning(*transport, *obfsOn, *obfsPrefix, *look, s); w != "" {
			log.Printf("tsubasa-client: %s", w)
		}
		servers = append(servers, a)
	}
	if len(servers) == 0 {
		log.Fatal("tsubasa-client: -server is required")
	}

	cfg := relay.Config{
		PSK:         crypto.DerivePSK(pw),
		Win:         win,
		MaxWire:     *mtu,
		Policy:      pol,
		Calibrate:   *calibrate,
		FEC:         relay.FECConfig{Enabled: *fecOn, MaxGen: *fecGen, MinRedundancy: *fecMin, ResidualTarget: *fecTarget, HARQ: *harq},
		CC:          *ccOn,
		Measure:     *report > 0 || *ccOn || *autotune > 0,
		Report:      *report,
		Autotune:    *autotune,
		Obfs:        *obfsOn,
		ObfsPrefix:  *obfsPrefix,
		Look:        *look,
		LookName:    *lookName,
		Transport:   *transport,
		Reorder:     *reorder,
		ReorderHold: *reorderHold, ReorderDepth: *reorderDepth,
		Paths: *paths,
		Hop:   every,
	}
	cfg.Calib.DiscoverMTU = *pmtu
	if *report > 0 {
		cfg.OnReport = func(s string) { fmt.Print(s) }
	}
	if *verbose {
		cfg.Logger = log.New(os.Stderr, "tsubasa-client ", log.LstdFlags|log.Lmsgprefix)
		cfg.Calib.Logger = cfg.Logger
	}
	if !*calibrate && win.Hi <= 0 {
		log.Print("tsubasa-client: warning: calibration off and no -window set -> no size shaping")
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("tsubasa-client: %v", err)
	}
	// The application's datagrams queue here whenever the client falls behind for a
	// moment, so it gets the wire sockets' buffer, not the OS default.
	conn, err := relay.ListenUDP(listenAddr.String(), false)
	if err != nil {
		log.Fatalf("tsubasa-client: listen: %v", err)
	}
	defer conn.Close()

	relay.GoFirst()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Printf("tsubasa-client: %s -> %v | window %s (wire [%d,%d]) | calibrate=%v | fec=%v | mtu %d | policy %s",
		conn.LocalAddr(), servers, *window, win.Lo, win.Hi, *calibrate, *fecOn, *mtu, pol)
	relay.WarnPackets("tsubasa-client", "tsubasa-client and tsubasa-server have none", "use yamabiko here, and tsubasa-tun with -streams at the server")
	client := relay.NewMultiClient(conn, servers, cfg, *keepalive)
	if err := client.Start(ctx); err != nil {
		log.Fatalf("tsubasa-client: %v", err)
	}
	if *metricsAddr != "" {
		stop, err := metrics.Serve(*metricsAddr, client.Stats, client.Hops)
		if err != nil {
			log.Fatalf("tsubasa-client: metrics: %v", err)
		}
		defer stop()
		log.Printf("tsubasa-client: metrics at http://%s/ (Prometheus at /metrics)", *metricsAddr)
	}
	<-ctx.Done()
}
