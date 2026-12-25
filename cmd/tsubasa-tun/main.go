// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command tsubasa-tun runs tsubasa in VPN mode: it opens a TUN interface and
// carries the whole IP flow (TCP, UDP, ICMP) over the tsubasa wire, so you don't
// need to stack WireGuard on top. Because tsubasa stays unreliable (FEC, never
// retransmit), the inner TCP does its own end-to-end retransmit -- TCP over a
// FEC-improved lossy link, no TCP-over-TCP meltdown.
//
// Linux (root/CAP_NET_ADMIN) and Windows (Administrator + Wintun) are supported.
// The default server is point-to-point; -multi enables inner-IP demultiplexing
// for multiple clients.
//
//	# landing (server):
//	TSUBASA_PASSWORD=… tsubasa-tun -mode server -listen :15300 -tun-addr 10.9.0.1/24
//	# origin (client):
//	TSUBASA_PASSWORD=… tsubasa-tun -mode client -server far:15300 -tun-addr 10.9.0.2/24
//	# then e.g.  ping 10.9.0.1   (from the client)
//
// On Linux, -gateway enables forwarding and NAT for the tunnel subnet; client
// -route flags install selected routes through the TUN. Both are reverted on
// clean exit.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/metrics"
	"github.com/AFK-in-RL/tsubasa/netcfg"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/tsubasa/tun"
	"github.com/AFK-in-RL/tsubasa/version"
)

func main() {
	cfgPath := flag.String("config", "", "load settings from a TOML/INI file (keys = flag names; CLI flags override)")
	mode := flag.String("mode", "", "client | server (required)")
	listen := flag.String("listen", ":15300", "server: address to listen on. HOST:FIRST-LAST listens on a range of ports (64 at most) as one: a client of this build then tries flows to any of them over UDP and keeps, for each way, the ones that lose least, and makes a new session on one that answers when its port stops answering (fake-TCP too)")
	server := flag.String("server", "", "client: tsubasa-tun server address(es), comma-separated for failover")
	ifname := flag.String("tun", "tsub0", "TUN interface name")
	tunAddr := flag.String("tun-addr", "", "TUN interface address in CIDR, e.g. 10.9.0.2/24 (required). An IPv6 one may follow a comma, and the tunnel then carries IPv6 too: 10.9.0.2/24,fd09::2/64, a network of the same kind at both ends (run on Linux, FreeBSD and Windows; on macOS the address and routes passed their test on a Mac)")
	tunMTU := flag.Int("tun-mtu", 1380, "TUN interface MTU (keep below the wire MTU minus tsubasa overhead)")
	window := flag.String("window", "auto", "drop window as IPv4 total length LO-HI; 'auto' discovers it")
	calibrate := flag.Bool("calibrate", true, "client: self-calibrate the drop window + path MTU")
	pmtu := flag.Bool("pmtu", true, "client: discover the path MTU during calibration")
	fecOn := flag.Bool("fec", false, "forward error correction (set on both ends)")
	fecGen := flag.Int("fec-gen", 16, "FEC sources per generation")
	fecMin := flag.Int("fec-min", 0, "FEC: the least repairs per generation asked of the peer. It governs the redundancy the PEER adds to its egress: each side measures its own inbound loss and tells the sender what to use, so raise this here to get better protection on what you receive. 0: one, and once the path has lost nothing of some thousands of packets (3 over -fec-target) a repair only where it costs little, until a packet goes missing again: a full stream keeps one to a wider generation, a thin one sends none; 1 or more: never fewer")
	fecTarget := flag.Float64("fec-target", 0.001, "FEC residual-loss budget: the fraction of datagrams the redundancy asked of the peer may still leave unrecovered (0.001 = 99.9% delivered). Repairs are sized for the tail of the measured loss, not its mean; like -fec-min, this governs what you receive")
	harq := flag.Bool("harq", true, "FEC HARQ: ask the peer for fresh repairs for generations still undecodable, and answer its requests (with -fec; takes effect only when both ends run it; -harq=false turns it off)")
	ccOn := flag.Bool("cc", false, "EXPERIMENTAL: pace datagrams at the path's measured rate (see docs/how-it-works.md; set on both ends). A server of several clients (-multi) does not pace what it sends them")
	autotune := flag.Duration("autotune", 0, "try both prefixes of the obfuscation on the path, keep the one that loses less, and again this often (e.g. 30m; 0=off; needs -obfs). The client tries; on a server this only turns on the reports the client measures by")
	report := flag.Duration("report", 0, "emit a path scorecard every interval (0 disables). The client emits it; on a server this only turns on the reports the client measures by")
	mtu := flag.Int("mtu", 1452, "max UDP payload to put on the wire")
	policy := flag.String("policy", "auto", "reshaping policy: auto|padup|split")
	obfsOn := flag.Bool("obfs", false, "wrap the wire in PSK-keyed obfuscation (set on both ends)")
	look := flag.String("look", "", "how the wire looks to someone watching it (set on both ends): empty, as -obfs says; quic, a session opens as a browser's QUIC handshake and every packet after is a QUIC short-header packet, in the obfuscation's place. UDP transport only; the handshake's datagrams are 1250 bytes, so the path must carry those")
	lookName := flag.String("look-name", "", "client: "+"with -look quic: the server name the handshake asks for, the name of the site the server's -look-site is")
	lookSite := flag.String("look-site", "", "server: "+"with -look quic: the real site, host:port (UDP, as for HTTP/3), that flights which are not handshakes of this build are carried to, so that whoever probes the port talks to that site; it is sent at most three times what it sent. Over fake-TCP the same host:port over TCP, where a stranger's connection, its SYN not a client's, is carried. Empty: such flights get no answer, and a stranger's SYN none")
	obfsPrefix := flag.String("obfs-prefix", "none", "obfs prefix for this node's egress: none|tls (the peer decodes either, so it need NOT match)")
	paths := flag.Int("paths", 1, "client: sockets to open to the server, each a path of the one session with a source port of its own. Routers send different source ports over different links, which lose differently: each end measures every path and sends on those that lose least. 1 = one path. UDP transport only")
	reorder := flag.Bool("reorder", true, "resequence the received inner stream so path reordering doesn't make the inner TCP false-retransmit (each end, for what it receives; in-order traffic is unaffected)")
	reorderHold := flag.Duration("reorder-hold", 0, "how long the receiver waits for a missing datagram before giving it up and passing on what is held behind it (0 = the default, 40ms)")
	reorderDepth := flag.Int("reorder-depth", 0, "how many datagrams ahead of a missing one the receiver holds before giving it up without waiting longer (0 = the default, 256; made a power of two)")
	transport := flag.String("transport", "udp", "wire transport: udp | faketcp | auto. faketcp carries the wire under TCP headers, for paths that discard UDP (Linux as root, or Windows as administrator with WinDivert.dll and WinDivert64.sys beside the executable). auto, on a client, is UDP, and faketcp where it is counted to deliver more (a UDP that loses is tried against it now and then, and one that answers nothing is left at once); on a server it listens on both, which such a client needs.")
	keepalive := flag.Duration("keepalive", 15*time.Second, "client: keepalive interval (0 disables)")
	hop := flag.Duration("hop", 0, "client: after about this long (give or take a third) a session that has carried something is left for a new one, from fresh source ports and with a handshake of its own; the new one serves before the old is let go, and streams go on across it. A session is then a flow of minutes to one port, not of days (0: never)")
	metricsAddr := flag.String("metrics", "", "client: serve metrics at this address (JSON at /, Prometheus at /metrics)")
	idle := flag.Duration("idle", 2*time.Minute, "server: drop sessions idle longer than this")
	tailRepair := flag.Bool("tail-repair", true, "server, with -streams: send repair packets behind what streams send, ahead of its loss, so that what is lost is rebuilt on arrival; without it repairs go once a loss is found, a round trip later")
	maxRate := flag.String("max-rate", "", "server: the most the streams sent to clients take on the wire, in bits a second with IP and UDP headers counted, as 100M (k, M, G): the machine's port speed, which the stream rate control then never goes above. Shared by the clients: what one does not use, the others may. What goes as packets is not held to it")
	connWindow := flag.String("conn-window", "32M", "server, with -streams: how far a client's streams may run ahead of what is read here, all together, as 32M (K, M, G): what each client's streams may make this server hold. One stream has a quarter of it at the most; over a long, fast path more of it lets one go faster")
	streams := flag.Bool("streams", false, "server: take TCP connections from clients as reliable streams and open them here, resolving names here too (yamabiko's SOCKS mode uses them when this is on); off, TCP is carried inside the tunnel")
	gateway := flag.Bool("gateway", false, "server: act as an internet gateway (enable ip_forward + NAT the tunnel subnet; auto-reverted on exit)")
	multi := flag.Bool("multi", false, "server: serve many clients over one TUN, demuxed by inner address (each client needs a distinct tun-addr)")
	peersPath := flag.String("peers", "", "server: file giving each client a password of its own and the inner addresses it may use (one [name] section each: password, ips); implies -multi. Without it every client shares the one password, and any of them can take over another's inner address. With it, the shared password may be left out, and then only the listed clients are served")
	controlAddr := flag.String("control", "", "server: serve the local control interface here, a loopback address (127.0.0.1:PORT) or unix:PATH: POST /v1/reload reads the -peers file again (as SIGHUP does), GET /v1/users counts each client, GET /v1/flows lists the connections the server has open for them (docs/how-it-works.md)")
	tcpListen := flag.String("tcp-listen", "", "server: also accept the TCP/TLS stream transport here (e.g. :443) — the UDP-blocked fallback, sharing one TUN (implies multi)")
	clientToClient := flag.Bool("client-to-client", false, "server: clients reach each other through the server: a packet from one for another's inner address is handed to that client here, on any system and without -gateway. Off, such a packet is dropped and a stream to another client's address refused (implies -multi)")
	carryListen := flag.String("carry-listen", "", "server: also take clients that come through a chain of relays which carries their sessions (a client's -via). The chain's last hop comes here as to a tsubasa-server, under -carry-password, and a client that came through it is a client like the others, under its own password (implies -multi). HOST:FIRST-LAST listens on a range of ports")
	carryPassword := flag.String("carry-password", "", "server: the password of the chain's last hop (prefer TSUBASA_CARRY_PASSWORD). The chain's, and none of the server's own: a relay that held one of those could answer the server's clients in its place")
	via := flag.String("via", "", "client: reach the server through a chain of relays that carries the session: the address(es) of the chain's first relay, comma-separated for failover, in place of -server. The session is with the server at the chain's end (its -carry-listen), under -password, and no relay reads it or passes for the client. What is set for the wire (-fec, -obfs, -look, -transport, -paths, -window, -cc) is then for the hop to the first relay, under -via-password")
	viaPassword := flag.String("via-password", "", "client: the password of the chain's first relay (prefer TSUBASA_VIA_PASSWORD)")
	tcpCert := flag.String("tcp-cert", "", "server: PEM certificate for the TCP listener (with -tcp-key enables TLS; omit for plain TCP)")
	tcpKey := flag.String("tcp-key", "", "server: PEM private key for the TCP listener")
	routes := flag.String("routes", "", "client: route these CIDRs through the tunnel, comma-separated (auto-reverted; '0.0.0.0/0' = full tunnel, pins the server IPs via the old gateway first; IPv6 ones too, '::/0' for all of it)")
	linkFor := flag.String("link", "", "server: print what the clients of a server with these settings paste into yamabiko, and exit: a tsubasa:// link with its address, password and disguise and the client's address in the tunnel, or one for each client of -peers. The value is where clients reach the server, HOST, or HOST:PORT where that is another port than -listen has")
	password := flag.String("password", "", "PSK password (prefer TSUBASA_PASSWORD env)")
	verbose := flag.Bool("v", false, "verbose logging")
	showVersion := flag.Bool("version", false, "print the version and the wire protocol it speaks, and exit")
	flag.Usage = usageByMode(flag.CommandLine)
	flag.Parse()
	if *showVersion {
		version.Print("tsubasa-tun")
		return
	}

	if *cfgPath != "" {
		d, err := conf.ParseFile(*cfgPath)
		if err != nil {
			log.Fatalf("tsubasa-tun: %v", err)
		}
		if err := conf.ApplyToFlags(flag.CommandLine, d, func(f string, a ...any) { log.Printf("tsubasa-tun: config: "+f, a...) }); err != nil {
			log.Fatalf("tsubasa-tun: %v", err)
		}
	}

	if err := validateTransportFlags(*mode, *transport, *tcpListen); err != nil {
		log.Fatal("tsubasa-tun: " + err.Error())
	}
	for _, w := range wrongModeFlags(flag.CommandLine, *mode) {
		log.Printf("tsubasa-tun: %s", w)
	}
	if err := validateTCPFlags(*tcpListen, *tcpCert, *tcpKey); err != nil {
		log.Fatal("tsubasa-tun: " + err.Error())
	}
	if err := validateLookFlags(*look, *tcpCert); err != nil {
		log.Fatal("tsubasa-tun: " + err.Error())
	}
	if *tunAddr == "" {
		log.Fatal("tsubasa-tun: -tun-addr is required (e.g. 10.9.0.1/24)")
	}
	if *linkFor != "" {
		if *mode != "server" {
			log.Fatal("tsubasa-tun: -link is for -mode server")
		}
		s := served{listen: *listen, transport: *transport, obfs: *obfsOn, look: *look, lookSite: *lookSite,
			tunAddr: *tunAddr, multi: *multi || *clientToClient}
		s.password, _ = relay.Password(*password) // without one, links says so
		if *peersPath != "" {
			d, err := conf.ParseFile(*peersPath)
			if err != nil {
				log.Fatalf("tsubasa-tun: %v", err)
			}
			s.peers = d
		}
		links, err := s.links(*linkFor)
		if err != nil {
			log.Fatalf("tsubasa-tun: -link: %v", err)
		}
		fmt.Println(strings.Join(links, "\n"))
		return
	}
	var peers []relay.Peer
	if *peersPath != "" {
		if *mode != "server" {
			log.Fatal("tsubasa-tun: -peers is for -mode server")
		}
		loaded, perr := loadPeers(*peersPath)
		if perr != nil {
			log.Fatalf("tsubasa-tun: %v", perr)
		}
		peers, *multi = loaded, true
	}
	if *clientToClient {
		*multi = true // clients that reach each other are several
	}
	pw, err := relay.Password(*password)
	if err != nil && len(peers) == 0 { // a server with peers may do without the shared password
		log.Fatalf("tsubasa-tun: %v", err)
	}
	win, err := relay.ParseWindowIPTotal(*window)
	if err != nil {
		log.Fatalf("tsubasa-tun: %v", err)
	}
	pol, err := relay.ParsePolicy(*policy)
	if err != nil {
		log.Fatalf("tsubasa-tun: %v", err)
	}

	var psk []byte
	if pw != "" {
		psk = crypto.DerivePSK(pw)
	}
	cfg := relay.Config{
		PSK: psk, Peers: peers, Win: win, MaxWire: *mtu, Policy: pol,
		FEC: relay.FECConfig{Enabled: *fecOn, MaxGen: *fecGen, MinRedundancy: *fecMin, ResidualTarget: *fecTarget, HARQ: *harq},
		CC:  *ccOn, Measure: *report > 0 || *ccOn || *autotune > 0, Report: *report,
		Autotune: *autotune, Obfs: *obfsOn, ObfsPrefix: *obfsPrefix, Look: *look,
		Reorder: *reorder, ReorderHold: *reorderHold, ReorderDepth: *reorderDepth, Transport: *transport, Idle: *idle,
	}
	if *mode != "server" {
		cfg.Paths = *paths
		cfg.Hop = *hop
		cfg.LookName = *lookName
	} else {
		cfg.Streams = *streams
		cfg.ClientToClient = *clientToClient
		cfg.NoTailRepair = !*tailRepair
		cfg.LookTarget = *lookSite
		if runtime.GOOS == "linux" {
			cfg.Workers = min(runtime.NumCPU(), 4)
		}
		if cfg.MaxRate, err = relay.ParseRate(*maxRate); err != nil {
			log.Fatalf("tsubasa-tun: -max-rate: %v", err)
		}
		if cfg.ConnWindow, err = relay.ParseConnWindow(*connWindow); err != nil {
			log.Fatalf("tsubasa-tun: -conn-window: %v", err)
		}
	}
	if *verbose {
		cfg.Logger = log.New(os.Stderr, "tsubasa-tun ", log.LstdFlags|log.Lmsgprefix)
		cfg.Calib.Logger = cfg.Logger
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("tsubasa-tun: %v", err)
	}
	// A chain that carries sessions: its last hop, at a server; its first, at
	// a client.
	var relays []*net.UDPAddr
	var chainKey []byte
	switch {
	case *carryListen != "":
		if chainKey = chainPSK(*carryPassword, "TSUBASA_CARRY_PASSWORD"); chainKey == nil {
			log.Fatal("tsubasa-tun: -carry-listen needs the password of the chain's last hop: -carry-password or TSUBASA_CARRY_PASSWORD")
		}
		for _, own := range append([]relay.Peer{{PSK: psk}}, peers...) {
			if bytes.Equal(own.PSK, chainKey) {
				log.Fatal("tsubasa-tun: -carry-password is one of the server's own passwords: a relay that holds it could answer the server's clients in its place. Give the chain another")
			}
		}
		*multi = true
	case *via != "":
		if *server != "" {
			log.Fatal("tsubasa-tun: -via and -server: the session goes through the chain to the server at its end, or straight to -server")
		}
		if chainKey = chainPSK(*viaPassword, "TSUBASA_VIA_PASSWORD"); chainKey == nil {
			log.Fatal("tsubasa-tun: -via needs the password of the chain's first relay: -via-password or TSUBASA_VIA_PASSWORD")
		}
		for _, a := range strings.Split(*via, ",") {
			if a = strings.TrimSpace(a); a == "" {
				continue
			}
			addr, err := net.ResolveUDPAddr("udp", a)
			if err != nil {
				log.Fatalf("tsubasa-tun: resolve the relay %q: %v", a, err)
			}
			if w := relay.ObfsWarning(*obfsOn || *look != "", a); w != "" {
				log.Printf("tsubasa-tun: %s", w)
			}
			if w := relay.FakeTCPWarning(*transport, *obfsOn, *obfsPrefix, *look, a); w != "" {
				log.Printf("tsubasa-tun: %s", w)
			}
			relays = append(relays, addr)
		}
		if len(relays) == 0 {
			log.Fatal("tsubasa-tun: -via names no relay")
		}
		// Unless set, the TUN's MTU is what a carried session takes, less than over one hop.
		mtuSet := false
		flag.Visit(func(f *flag.Flag) { mtuSet = mtuSet || f.Name == "tun-mtu" })
		if !mtuSet {
			_, *tunMTU = relay.CarriedSizes(*mtu)
		}
	}

	dev, err := tun.Open(*ifname)
	if err != nil {
		log.Fatalf("tsubasa-tun: open TUN (needs root on Linux and FreeBSD, Administrator on Windows): %v", err)
	}
	defer dev.Close()
	if err := netcfg.SetupTun(dev.Name(), *tunAddr, *tunMTU); err != nil {
		log.Fatalf("tsubasa-tun: configure %s: %v", dev.Name(), err)
	}
	log.Printf("tsubasa-tun: %s up, addr %s mtu %d", dev.Name(), *tunAddr, *tunMTU)
	tunSubnet, err := netcfg.TunSubnets(*tunAddr)
	if err != nil {
		log.Fatalf("tsubasa-tun: -tun-addr %q: %v", *tunAddr, err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *controlAddr != "" && *mode != "server" {
		log.Fatal("tsubasa-tun: -control is for -mode server")
	}
	if *mode == "server" {
		cfg.Users = relay.NewUsers()
		ctl := control{users: cfg.Users, peers: func() ([]relay.Peer, error) {
			if *peersPath == "" {
				return nil, errors.New("the server was started without -peers: it has no clients of their own to read")
			}
			return loadPeers(*peersPath)
		}}
		if *controlAddr != "" {
			ln, err := controlListen(*controlAddr)
			if err != nil {
				log.Fatalf("tsubasa-tun: %v", err)
			}
			defer ln.Close()
			go ctl.serve(ctx, ln)
			log.Printf("tsubasa-tun server: the control interface is on %s", ln.Addr())
		}
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP) // never comes on Windows
		go func() {
			for range hup {
				ctl.logReload()
			}
		}()
		if w := relay.ObfsWarning(*obfsOn || *look != "", *listen); w != "" {
			log.Printf("tsubasa-tun: %s", w)
		}
		if *carryListen != "" {
			last, err := relay.ListenPorts(*carryListen, false)
			if err != nil {
				log.Fatalf("tsubasa-tun: -carry-listen: %v", err)
			}
			defer last.Close()
			cfg.Carried = &relay.Carried{Conn: last, PSK: chainKey}
			log.Printf("tsubasa-tun server: the last hop of chains that carry sessions comes to %s", last.LocalAddr())
		}
		if !*streams {
			relay.WarnPackets("tsubasa-tun", "this server was started without -streams", "add -streams (streams = true in a config file), and use yamabiko at the other end")
		}
		err := runTunServer(ctx, dev, cfg, tunServerOptions{
			listen: *listen, transport: *transport, idle: *idle, gateway: *gateway,
			tunSubnet: tunSubnet, multi: *multi, tcpListen: *tcpListen,
			tcpCert: *tcpCert, tcpKey: *tcpKey,
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			log.Fatalf("tsubasa-tun: %v", err)
		}
		return
	}

	// client
	if *server == "" && relays == nil {
		log.Fatal("tsubasa-tun: -server is required in client mode (or -via, through a chain of relays)")
	}
	relay.WarnPackets("tsubasa-tun", "tsubasa-tun has none as a client, whatever the server takes", "use yamabiko here, and -streams at the server")
	cfg.Calibrate = *calibrate
	cfg.Calib.DiscoverMTU = *pmtu
	if *report > 0 {
		cfg.OnReport = func(s string) { fmt.Print(s) }
	}
	var servers []*net.UDPAddr
	for _, s := range strings.Split(*server, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		a, err := net.ResolveUDPAddr("udp", s)
		if err != nil {
			log.Fatalf("tsubasa-tun: resolve server %q: %v", s, err)
		}
		if w := relay.ObfsWarning(*obfsOn || *look != "", s); w != "" {
			log.Printf("tsubasa-tun: %s", w)
		}
		if w := relay.FakeTCPWarning(*transport, *obfsOn, *obfsPrefix, *look, s); w != "" {
			log.Printf("tsubasa-tun: %s", w)
		}
		servers = append(servers, a)
	}
	// The adapter's addresses, which a server of several clients is told when
	// the session is made: it sends this client what is for them from then.
	if v4, v6, err := netcfg.TunAddrs(*tunAddr); err == nil {
		for _, p := range []netip.Prefix{v4, v6} {
			if p.IsValid() {
				cfg.Inner = append(cfg.Inner, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
			}
		}
	}
	var conn *relay.Client
	if relays != nil {
		// The wire's settings are for the hop to the first relay.
		hop, inner := cfg, cfg
		hop.PSK = chainKey
		inner.MaxWire, _ = relay.CarriedSizes(cfg.MaxWire)
		conn = relay.NewTunClientVia(dev, relays, hop, inner, *keepalive)
		servers = relays // the routes keep what goes to the relay outside the tunnel
		log.Printf("tsubasa-tun client: through the chain at %v, the session its own", relays)
	} else {
		conn = relay.NewTunClient(dev, servers, cfg, *keepalive)
	}
	log.Printf("tsubasa-tun client: %s <-> %v", dev.Name(), servers)
	if err := conn.Start(ctx); err != nil {
		log.Fatalf("tsubasa-tun: %v", err)
	}
	if *metricsAddr != "" {
		stop, err := metrics.Serve(*metricsAddr, conn.Stats, conn.Hops)
		if err != nil {
			log.Fatalf("tsubasa-tun: metrics: %v", err)
		}
		defer stop()
		log.Printf("tsubasa-tun: metrics at http://%s/ (Prometheus at /metrics)", *metricsAddr)
	}
	if *routes != "" {
		var cidrs []string
		for _, c := range strings.Split(*routes, ",") {
			if c = strings.TrimSpace(c); c != "" {
				cidrs = append(cidrs, c)
			}
		}
		revert, err := netcfg.SetupRoutes(cidrs, dev.Name(), servers)
		if err != nil {
			log.Fatalf("tsubasa-tun: route setup: %v", err)
		}
		defer revert()
		log.Printf("tsubasa-tun: routing %v through %s", cidrs, dev.Name())
	}
	<-ctx.Done()
}

type tunServerOptions struct {
	listen, transport, tunSubnet string
	idle                         time.Duration
	gateway, multi               bool
	tcpListen, tcpCert, tcpKey   string
}

func runTunServer(ctx context.Context, dev *tun.Device, cfg relay.Config, opts tunServerOptions) error {
	cfg.Idle = opts.idle
	if opts.gateway {
		revert, err := netcfg.SetupGateway(opts.tunSubnet)
		if err != nil {
			return fmt.Errorf("gateway setup: %w", err)
		}
		defer revert() // runs before main reports any later listener/runtime error
	}
	if !cfg.ClientToClient && (opts.multi || opts.tcpListen != "" || opts.transport == "auto") {
		log.Print("tsubasa-tun: clients of this server are kept apart; -client-to-client lets them reach each other")
	}
	if opts.tcpListen != "" {
		udpConn, err := relay.ListenPorts(opts.listen, false)
		if err != nil {
			return fmt.Errorf("UDP listen: %w", err)
		}
		defer udpConn.Close()
		var tcpLn net.Listener
		if opts.tcpCert != "" {
			certPEM, readErr := os.ReadFile(opts.tcpCert)
			if readErr != nil {
				return fmt.Errorf("read TCP certificate: %w", readErr)
			}
			keyPEM, readErr := os.ReadFile(opts.tcpKey)
			if readErr != nil {
				return fmt.Errorf("read TCP key: %w", readErr)
			}
			tlsConf, tlsErr := streamconn.ServerTLSConfig(certPEM, keyPEM)
			if tlsErr != nil {
				return fmt.Errorf("TCP TLS: %w", tlsErr)
			}
			tcpLn, err = tls.Listen("tcp", opts.tcpListen, tlsConf)
		} else {
			tcpLn, err = net.Listen("tcp", opts.tcpListen)
		}
		if err != nil {
			return fmt.Errorf("TCP listen: %w", err)
		}
		defer tcpLn.Close()
		log.Printf("tsubasa-tun dual server: UDP %s + TCP %s (tls=%v) | %s -> kernel | gateway=%v",
			opts.listen, opts.tcpListen, opts.tcpCert != "", dev.Name(), opts.gateway)
		return relay.RunDualTunServer(ctx, udpConn, tcpLn, dev, cfg)
	}
	if opts.transport == "auto" {
		udpConn, err := relay.ListenPorts(opts.listen, false)
		if err != nil {
			return fmt.Errorf("UDP listen: %w", err)
		}
		defer udpConn.Close()
		ftConn, err := relay.ListenFakeTCP(opts.listen)
		if err != nil {
			return fmt.Errorf("fake-TCP listen: %w", err)
		}
		defer ftConn.Close()
		log.Printf("tsubasa-tun dual UDP+faketcp server: %s | %s -> kernel | gateway=%v", opts.listen, dev.Name(), opts.gateway)
		return relay.RunDualUDPFakeTCPServer(ctx, udpConn, ftConn, dev, cfg)
	}
	conn, err := relay.ListenWire(opts.listen, opts.transport, false)
	if err != nil {
		return fmt.Errorf("listen (%s): %w", opts.transport, err)
	}
	defer conn.Close()
	var srv *relay.Server
	if opts.multi {
		srv = relay.NewMultiTunServer(conn, dev, cfg)
	} else {
		srv = relay.NewTunServer(conn, dev, cfg)
	}
	log.Printf("tsubasa-tun server [%s]: %s <- wire | %s -> kernel | gateway=%v multi=%v", opts.transport, conn.LocalAddr(), dev.Name(), opts.gateway, opts.multi)
	return srv.Run(ctx)
}

func validateTransportFlags(mode, transport, tcpListen string) error {
	if mode != "client" && mode != "server" {
		return fmt.Errorf("-mode must be client or server")
	}
	switch transport {
	case "udp", "faketcp", "auto":
	default:
		return fmt.Errorf("invalid -transport %q (want udp, faketcp, or auto)", transport)
	}
	if mode == "server" && tcpListen != "" && transport != "udp" {
		return fmt.Errorf("-transport %s cannot be combined with -tcp-listen (use -transport udp for UDP+TCP stream, or -transport auto for UDP+fake-TCP)", transport)
	}
	return nil
}

// validateLookFlags: under a look the TCP listener answers as the look's site
// does, so a certificate of this server's own has no place there.
func validateLookFlags(look, cert string) error {
	if look != "" && cert != "" {
		return fmt.Errorf("-tcp-cert/-tcp-key cannot be combined with -look: under a look the TCP listener opens as the look's site does, with that site's certificate for anyone who is not a client")
	}
	return nil
}

func validateTCPFlags(tcpListen, cert, key string) error {
	if (cert == "") != (key == "") {
		return fmt.Errorf("-tcp-cert and -tcp-key must be provided together")
	}
	if cert != "" && tcpListen == "" {
		return fmt.Errorf("-tcp-cert/-tcp-key require -tcp-listen")
	}
	return nil
}

// chainPSK is the key of a chain's hop from its password: the flag's, or the
// environment's; nil when neither is set.
func chainPSK(flagValue, env string) []byte {
	pw := flagValue
	if pw == "" {
		pw = os.Getenv(env)
	}
	if pw == "" {
		return nil
	}
	return crypto.DerivePSK(pw)
}
