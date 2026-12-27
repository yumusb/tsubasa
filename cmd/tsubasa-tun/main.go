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
	"encoding/gob"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/anew"
	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/mesh"
	"github.com/AFK-in-RL/tsubasa/metrics"
	"github.com/AFK-in-RL/tsubasa/netcfg"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/tun"
	"github.com/AFK-in-RL/tsubasa/version"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "mesh" { // a network of one's own machines, by hand
		if err := meshMain(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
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
	fecGen := flag.Int("fec-gen", 16, "FEC sources per generation (with a peer of 312 or before)")
	fecMin := flag.Int("fec-min", 0, "FEC: the least repairs per generation asked of the peer. It governs the redundancy the PEER adds to its egress: each side measures its own inbound loss and tells the sender what to use, so raise this here to get better protection on what you receive. 0: one, and once the path has lost nothing of some thousands of packets (3 over -fec-target) a repair only where it costs little, until a packet goes missing again: a full stream keeps one to a wider generation, a thin one sends none; 1 or more: never fewer (with a peer of 312 or before)")
	fecTarget := flag.Float64("fec-target", 0.001, "FEC residual-loss budget: the fraction of datagrams the redundancy asked of the peer may still leave unrecovered (0.001 = 99.9% delivered). Repairs are sized for the tail of the measured loss, not its mean; like -fec-min, this governs what you receive (with a peer of 312 or before)")
	harq := flag.Bool("harq", true, "FEC HARQ: ask the peer for fresh repairs for generations still undecodable, and answer its requests (with -fec; takes effect only when both ends run it; -harq=false turns it off) (with a peer of 312 or before)")
	ccOn := flag.Bool("cc", false, "EXPERIMENTAL: pace datagrams at the path's measured rate (see docs/how-it-works.md; set on both ends). A server of several clients (-multi) does not pace what it sends them")
	autotune := flag.Duration("autotune", 0, "try both prefixes of the obfuscation on the path, keep the one that loses less, and again this often (e.g. 30m; 0=off; needs -obfs). The client tries; on a server this only turns on the reports the client measures by")
	report := flag.Duration("report", 0, "emit a path scorecard every interval (0 disables). The client emits it; on a server this only turns on the reports the client measures by")
	mtu := flag.Int("mtu", 1452, "max UDP payload to put on the wire")
	policy := flag.String("policy", "auto", "reshaping policy: auto|padup|split")
	obfsOn := flag.Bool("obfs", false, "client: wrap the wire in PSK-keyed obfuscation (a server older than 312.25 has to be given it too). Server: a server knows which of its clients obfuscate and answers them so, with or without this; kept for command lines that have it")
	look := flag.String("look", "", "client: how the wire looks to someone watching it: empty, as -obfs says; quic, a session opens as a browser's QUIC handshake and every packet after is a QUIC short-header packet, in the obfuscation's place. The handshake's datagrams are 1250 bytes, so the path must carry those. A server older than 312.25 has to be given it too. Server: only what -link prints for its clients; it answers each in whatever look the client has")
	lookName := flag.String("look-name", "", "client: "+"with -look quic: the name of the site the handshake asks for: one that serves HTTP/3, and that someone here might plausibly ask the server's address for. A server with no -look-site carries strangers there")
	lookSite := flag.String("look-site", "", "server: "+"the real site, host:port, that who comes and is no client is carried to, so that whoever probes the port talks to that site: over UDP, as for HTTP/3, where he is sent at most three times what he sent, and over TCP where this server listens there too (-transport auto or faketcp). A site on this machine that would want the same port can listen on another and be given here. Empty: the site the clients' looks ask for (-look-name, look-name in yamabiko), once one has, at port 443")
	obfsPrefix := flag.String("obfs-prefix", "", "what a datagram begins with under the obfuscation: none, or tls, as a TLS record does. Left out it is what suits the wire: nothing over UDP, and a TLS record's header under TCP headers. The other end reads either")
	paths := flag.Int("paths", 1, "client: sockets to open to the server, each a path of the one session with a source port of its own. Routers send different source ports over different links, which lose differently: each end measures every path and sends on those that lose least, streams on all that add something. 1 = one path")
	reorder := flag.Bool("reorder", true, "resequence the received inner stream so path reordering doesn't make the inner TCP false-retransmit (each end, for what it receives; in-order traffic is unaffected)")
	reorderHold := flag.Duration("reorder-hold", 0, "how long the receiver waits for a missing datagram before giving it up and passing on what is held behind it (0 = the default, 40ms)")
	reorderDepth := flag.Int("reorder-depth", 0, "how many datagrams ahead of a missing one the receiver holds before giving it up without waiting longer (0 = the default, 256; made a power of two)")
	transport := flag.String("transport", "udp", "wire transport: udp | faketcp | auto. faketcp carries the wire under TCP headers, for paths that discard UDP (Linux as root, or Windows as administrator with WinDivert.dll and WinDivert64.sys beside the executable). auto, on a client, is UDP, and faketcp where it is counted to deliver more (a UDP that loses is tried against it now and then, and one that answers nothing is left at once); on a server it listens on both, which such a client needs.")
	keepalive := flag.Duration("keepalive", 15*time.Second, "client: keepalive interval (0 disables); under -look quic 27s, unless this is under 15s")
	hop := flag.String("hop", "", "client: after about this long (give or take a third) a session that has carried something is left, at its next rest, for a new one, from fresh source ports and with a handshake of its own; the new one serves before the old is let go, and streams go on across it. A session is then a flow of minutes to one port, not of days. 0: never. Unless given, 15m with -look, and never without")
	metricsAddr := flag.String("metrics", "", "client: serve metrics at this address (JSON at /, Prometheus at /metrics)")
	idle := flag.Duration("idle", 2*time.Minute, "server: how long a client may say nothing before its session is dropped, or, if it has used streams, as yamabiko does, before it is taken to be asleep: then it is sent nothing, and waited for a day, as far as there is memory for that")
	tailRepair := flag.Bool("tail-repair", true, "server, with -streams: send repair packets behind what streams send, ahead of its loss, so that what is lost is rebuilt on arrival; without it repairs go once a loss is found, a round trip later")
	maxRate := flag.String("max-rate", "", "server: the most the streams sent to clients take on the wire, in bits a second with IP and UDP headers counted, as 100M (k, M, G): the machine's port speed, which the stream rate control then never goes above. Shared by the clients: what one does not use, the others may. What goes as packets is not held to it")
	connWindow := flag.String("conn-window", "", "server, with -streams: how far a client's streams may run ahead of what is read here, all together, as 32M (K, M, G): what each client's streams may make this server hold; 64M unless set, or a quarter of the memory the server keeps within where that is less. One stream has half of it at the most; over a long, fast path more of it lets one go faster")
	streams := flag.Bool("streams", false, "server: take TCP connections from clients as reliable streams and open them here, resolving names here too (yamabiko's SOCKS mode uses them when this is on); off, TCP is carried inside the tunnel")
	gateway := flag.Bool("gateway", false, "server: act as an internet gateway (enable ip_forward + NAT the tunnel subnet; auto-reverted on exit)")
	firewall := flag.Bool("firewall", true, "server, on Linux: have rules of this server's own in the host's firewall while it runs, beside the host's (docs/how-it-works.md, A server and its host's firewall); the log says which. false: leave the firewall alone")
	multi := flag.Bool("multi", false, "server: serve many clients over one TUN, demuxed by inner address (each client needs a distinct tun-addr)")
	peersPath := flag.String("peers", "", "server: file giving each client a password of its own and the inner addresses it may use (one [name] section each: password, ips); implies -multi. Without it every client shares the one password, and any of them can take over another's inner address. With it, the shared password may be left out, and then only the listed clients are served")
	controlAddr := flag.String("control", "", "server: serve the local control interface here, a loopback address (127.0.0.1:PORT) or unix:PATH: POST /v1/reload reads the -peers file again (as SIGHUP does), GET /v1/users counts each client, GET /v1/flows lists the connections the server has open for them, GET /v1/map is what a node knows of its network (docs/how-it-works.md)")
	meshDir := flag.String("mesh", "", "server: be one of a network of one's own machines, which is kept in this directory ('tsubasa-tun mesh' says how a machine comes into one). The machines make sessions with one another and all hold one map of the network (implies -multi)")
	out := flag.String("out", "", "server, with -mesh: where what the clients send to the internet goes out: nothing, by this server's own line; NAME, at another machine of the network, one that is an exit; BY>NAME, at that one by way of BY and no other way, which can read none of it. Another machine that goes out here does so by this one's line whatever this says")
	clientToClient := flag.Bool("client-to-client", false, "server: clients reach each other through the server: a packet from one for another's inner address is handed to that client here, on any system and without -gateway. Off, such a packet is dropped and a stream to another client's address refused (implies -multi)")
	carryListen := flag.String("carry-listen", "", "server: also take clients that come through a chain of relays which carries their sessions (a client's -via). The chain's last hop comes here as to a tsubasa-server, under -carry-password, and a client that came through it is a client like the others, under its own password (implies -multi). HOST:FIRST-LAST listens on a range of ports")
	carryPassword := flag.String("carry-password", "", "server: the password of the chain's last hop (prefer TSUBASA_CARRY_PASSWORD). The chain's, and none of the server's own: a relay that held one of those could answer the server's clients in its place")
	via := flag.String("via", "", "client: reach the server through a chain of relays that carries the session: the address(es) of the chain's first relay, comma-separated for failover, in place of -server. The session is with the server at the chain's end (its -carry-listen), under -password, and no relay reads it or passes for the client. What is set for the wire (-fec, -obfs, -look, -transport, -paths, -window, -cc) is then for the hop to the first relay, under -via-password")
	viaPassword := flag.String("via-password", "", "client: the password of the chain's first relay (prefer TSUBASA_VIA_PASSWORD)")
	routes := flag.String("routes", "", "client: route these CIDRs through the tunnel, comma-separated (auto-reverted; '0.0.0.0/0' = full tunnel, pins the server IPs via the old gateway first; IPv6 ones too, '::/0' for all of it)")
	linkFor := flag.String("link", "", "server: print what the clients of a server with these settings paste into yamabiko, and exit: a tsubasa:// link with its address, password and disguise and the client's address in the tunnel, or one for each client of -peers. The value is where clients reach the server, HOST, or HOST:PORT where that is another port than -listen has")
	password := flag.String("password", "", "PSK password (prefer TSUBASA_PASSWORD env)")
	verbose := flag.Bool("v", false, "verbose logging")
	for _, f := range retiredFlags {
		_ = flag.String(f, "", "")
	}
	showVersion := flag.Bool("version", false, "print the version and the wire protocol it speaks, and exit")
	newest := flag.Bool("update", false, "put the newest release in the place of this program, and exit; what runs goes on until it begins again (a server on SIGHUP, without its clients noticing)")
	check := flag.Bool("check", false, "say whether it would start with these settings, as far as they say, and exit: with a status other than 0 if it would not")
	flag.Usage = usageByMode(flag.CommandLine)
	flag.Parse()
	if *showVersion {
		version.Print("tsubasa-tun")
		return
	}
	if *newest {
		anew.Updated("tsubasa-tun")
		return
	}
	log.SetOutput(io.MultiWriter(theLog, os.Stderr))

	set := &settings{flags: flag.CommandLine, given: map[string]bool{}}
	flag.Visit(func(f *flag.Flag) { set.given[f.Name] = true })
	var held relay.Held // what clients had open through the run before this one, and the sockets
	var was adapter     // and what that had for an adapter, which is still there
	var socks []net.Conn
	var files []*os.File
	goesOn := false
	if *check {
		derivePSKs = tellsApart
	} else if *linkFor == "" {
		set.Run = anew.Begin("tsubasa-tun", *cfgPath)
		set.Check = []string{"-check"}
		socks, files, goesOn = set.Left(func(d *gob.Decoder) error { return errors.Join(d.Decode(&derived.left), d.Decode(&was), held.Read(d)) })
	}
	if *cfgPath != "" {
		d, err := conf.ParseFile(*cfgPath)
		if err != nil {
			anew.Fatalf("tsubasa-tun: %v", err)
		}
		if err := conf.ApplyToFlags(flag.CommandLine, d, func(f string, a ...any) { log.Printf("tsubasa-tun: config: "+f, a...) }); err != nil {
			anew.Fatalf("tsubasa-tun: %v", err)
		}
	}

	if err := validateTransportFlags(*mode, *transport); err != nil {
		anew.Fatalf("tsubasa-tun: %v", err)
	}
	for _, w := range wrongModeFlags(flag.CommandLine, *mode) {
		log.Printf("tsubasa-tun: %s", w)
	}
	if *tunAddr == "" {
		anew.Fatalf("tsubasa-tun: -tun-addr is required (e.g. 10.9.0.1/24)")
	}
	if *linkFor != "" {
		if *mode != "server" {
			anew.Fatalf("tsubasa-tun: -link is for -mode server")
		}
		s := served{listen: *listen, transport: *transport, look: *look, lookSite: *lookSite,
			tunAddr: *tunAddr, multi: *multi || *clientToClient}
		s.password, _ = relay.Password(*password) // without one, links says so
		if *peersPath != "" {
			d, err := conf.ParseFile(*peersPath)
			if err != nil {
				anew.Fatalf("tsubasa-tun: %v", err)
			}
			s.peers = d
		}
		links, err := s.links(*linkFor)
		if err != nil {
			anew.Fatalf("tsubasa-tun: -link: %v", err)
		}
		fmt.Println(strings.Join(links, "\n"))
		return
	}
	var peers []relay.Peer
	if *peersPath != "" {
		if *mode != "server" {
			anew.Fatalf("tsubasa-tun: -peers is for -mode server")
		}
		loaded, perr := loadPeers(*peersPath)
		if perr != nil {
			anew.Fatalf("tsubasa-tun: %v", perr)
		}
		peers, *multi = loaded, true
	}
	if *out != "" && *meshDir == "" {
		anew.Fatalf("tsubasa-tun: -out names another machine of the network, and without -mesh there is none")
	}
	if *clientToClient || *meshDir != "" {
		*multi = true // clients that reach each other are several, and so are nodes
	}
	pw, err := relay.Password(*password)
	if err != nil && len(peers) == 0 { // a server with peers may do without the shared password
		anew.Fatalf("tsubasa-tun: %v", err)
	}
	win, err := relay.ParseWindowIPTotal(*window)
	if err != nil {
		anew.Fatalf("tsubasa-tun: %v", err)
	}
	pol, err := relay.ParsePolicy(*policy)
	if err != nil {
		anew.Fatalf("tsubasa-tun: %v", err)
	}

	var psk []byte
	if pw != "" {
		psk = keyOf(pw)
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
		if cfg.Hop, err = relay.ParseHop(*hop); err != nil {
			anew.Fatalf("tsubasa-tun: -hop: %v", err)
		}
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
			anew.Fatalf("tsubasa-tun: -max-rate: %v", err)
		}
		if cfg.ConnWindow, err = relay.ParseConnWindow(*connWindow); err != nil {
			anew.Fatalf("tsubasa-tun: -conn-window: %v", err)
		}
	}
	if *verbose {
		cfg.Logger = log.New(os.Stderr, "tsubasa-tun ", log.LstdFlags|log.Lmsgprefix)
		cfg.Calib.Logger = cfg.Logger
	}
	if err := cfg.Validate(); err != nil {
		anew.Fatalf("tsubasa-tun: %v", err)
	}
	// A chain that carries sessions: its last hop, at a server; its first, at
	// a client.
	var relays []*net.UDPAddr
	var chainKey []byte
	switch {
	case *carryListen != "":
		if chainKey = chainPSK(*carryPassword, "TSUBASA_CARRY_PASSWORD"); chainKey == nil {
			anew.Fatalf("tsubasa-tun: -carry-listen needs the password of the chain's last hop: -carry-password or TSUBASA_CARRY_PASSWORD")
		}
		for _, own := range append([]relay.Peer{{PSK: psk}}, peers...) {
			if bytes.Equal(own.PSK, chainKey) {
				anew.Fatalf("tsubasa-tun: -carry-password is one of the server's own passwords: a relay that holds it could answer the server's clients in its place. Give the chain another")
			}
		}
		*multi = true
	case *via != "":
		if *server != "" {
			anew.Fatalf("tsubasa-tun: -via and -server: the session goes through the chain to the server at its end, or straight to -server")
		}
		if chainKey = chainPSK(*viaPassword, "TSUBASA_VIA_PASSWORD"); chainKey == nil {
			anew.Fatalf("tsubasa-tun: -via needs the password of the chain's first relay: -via-password or TSUBASA_VIA_PASSWORD")
		}
		for _, a := range strings.Split(*via, ",") {
			if a = strings.TrimSpace(a); a == "" {
				continue
			}
			addr, err := net.ResolveUDPAddr("udp", a)
			if err != nil {
				anew.Fatalf("tsubasa-tun: resolve the relay %q: %v", a, err)
			}
			if w := relay.ObfsWarning(*obfsOn || *look != "", a); w != "" {
				log.Printf("tsubasa-tun: %s", w)
			}
			if w := relay.PrefixWarning(*transport, *obfsOn, *obfsPrefix, *look, a); w != "" {
				log.Printf("tsubasa-tun: %s", w)
			}
			relays = append(relays, addr)
		}
		if len(relays) == 0 {
			anew.Fatalf("tsubasa-tun: -via names no relay")
		}
		// Unless set, the TUN's MTU is what a carried session takes, less than over one hop.
		mtuSet := false
		flag.Visit(func(f *flag.Flag) { mtuSet = mtuSet || f.Name == "tun-mtu" })
		if !mtuSet {
			_, *tunMTU = relay.CarriedSizes(*mtu)
		}
	}

	// What is wrong with any of these is said before the server that is to be replaced is gone.
	tunSubnet, err := netcfg.TunSubnets(*tunAddr)
	if err != nil {
		anew.Fatalf("tsubasa-tun: -tun-addr %q: %v", *tunAddr, err)
	}
	if (*controlAddr != "" || *meshDir != "") && *mode != "server" {
		anew.Fatalf("tsubasa-tun: -control and -mesh are for -mode server")
	}
	var network *mesh.Map
	if *mode == "server" {
		if err := relay.CanListen(*listen); err != nil {
			anew.Fatalf("tsubasa-tun: -listen: %v", err)
		}
		if *carryListen != "" {
			if err := relay.CanListen(*carryListen); err != nil {
				anew.Fatalf("tsubasa-tun: -carry-listen: %v", err)
			}
		}
		if *controlAddr != "" {
			if err := controlAt(*controlAddr); err != nil {
				anew.Fatalf("tsubasa-tun: %v", err)
			}
		}
		if *lookSite != "" {
			if _, err := net.ResolveUDPAddr("udp", *lookSite); err != nil {
				anew.Fatalf("tsubasa-tun: -look-site: %v", err)
			}
		}
		if *meshDir != "" {
			if network, err = mesh.Dir(*meshDir).Open(time.Now()); err != nil {
				anew.Fatalf("tsubasa-tun: -mesh: %v", err)
			}
		}
	}

	if *check {
		return
	}
	is := adapter{Addr: *tunAddr, MTU: *tunMTU}
	dev, err := was.open(files, *ifname, is)
	if err != nil {
		anew.Fatalf("tsubasa-tun: open TUN (needs root on Linux and FreeBSD, Administrator on Windows): %v", err)
	}
	defer dev.Close()
	if err := netcfg.SetupTun(dev.Name(), *tunAddr, *tunMTU); err != nil {
		anew.Fatalf("tsubasa-tun: configure %s: %v", dev.Name(), err)
	}
	log.Printf("tsubasa-tun: %s up, addr %s mtu %d", dev.Name(), *tunAddr, *tunMTU)

	relay.GoFirst()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	set.Stops(ctx, stop)

	if *mode == "server" {
		heedMemory()
		if goesOn {
			socks = held.Listened(socks)
		}
		if w := relay.PrefixWarning(*transport, true, *obfsPrefix, *look, "the clients"); w != "" {
			log.Printf("tsubasa-tun: %s", w)
		}
		if cfg.ConnWindow == 0 {
			cfg.ConnWindow = uint64(min(64<<20, debug.SetMemoryLimit(-1)/4))
		}
		cfg.Users, cfg.Inner = relay.NewUsers(), adapterAddrs(*tunAddr)
		ctl := control{users: cfg.Users, set: set, peers: func() ([]relay.Peer, error) {
			if *peersPath == "" {
				return nil, errors.New("the server was started without -peers: it has no clients of their own to read")
			}
			return loadPeers(*peersPath)
		}}
		nets := func([]netip.Prefix, bool) error { return nil }
		var inside atomic.Pointer[[]netip.Prefix] // the networks that the adapter has routes for
		var stays []netip.Prefix                  // and those left to the next run with it
		if m := network; m != nil {
			cfg.Mesh = relay.NewMesh(m, mesh.Dir(*meshDir).Keep, cfg)
			cfg.Mesh.Out, cfg.Mesh.Runs = *out, "tsubasa-tun "+version.Version
			v4, _, _ := netcfg.TunAddrs(*tunAddr) // which the adapter has by now
			nets = netcfg.InsideNets(dev.Name(), v4.Addr(), was.Inside)
			cfg.Mesh.Adapter = relay.Adapter{Addr: v4.Addr(), MTU: *tunMTU, Write: func(p []byte) error { _, err := dev.Write(p); return err }}
			cfg.Mesh.Nets = func(others []netip.Prefix, exit bool) {
				inside.Store(&others)
				if err := nets(others, exit); err != nil {
					log.Printf("tsubasa-tun: -mesh: %v", err)
				}
			}
			ctl.mesh, set.mesh = cfg.Mesh, cfg.Mesh
			cfg.Mesh.Keeper = ctl.handler()
			if ln, err := controlListen("unix:" + meshSocket(*meshDir)); err != nil {
				log.Printf("tsubasa-tun: 'tsubasa-tun mesh' will not reach this server while it runs: %v", err)
			} else {
				defer ln.Close()
				go ctl.serve(ctx, ln)
			}
			log.Printf("tsubasa-tun server: node %v of a network of %d", m.Self(), len(m.Nodes()))
		}
		closeControl := func() {}
		if *controlAddr != "" {
			ln, err := controlListen(*controlAddr)
			if err != nil {
				anew.Fatalf("tsubasa-tun: %v", err)
			}
			closeControl = func() { _ = ln.Close() }
			defer closeControl()
			go ctl.serve(ctx, ln)
			log.Printf("tsubasa-tun server: the control interface is on %s", ln.Addr())
		}
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP) // never comes on Windows
		go func() {
			if set.Changed() != "" { // since this run began, and one that said so was not heard
				ctl.logReload()
			}
			for range hup {
				ctl.logReload()
			}
		}()
		if *carryListen != "" {
			last, err := relay.ListenPorts(*carryListen, false)
			if err != nil {
				anew.Fatalf("tsubasa-tun: -carry-listen: %v", err)
			}
			defer last.Close()
			if *firewall {
				defer relay.SetupHost(last, nil)()
			}
			cfg.Carried = &relay.Carried{Conn: last, PSK: chainKey}
			log.Printf("tsubasa-tun server: the last hop of chains that carry sessions comes to %s", last.LocalAddr())
		}
		if !*streams {
			relay.WarnPackets("tsubasa-tun", "this server was started without -streams", "add -streams (streams = true in a config file), and use yamabiko at the other end")
		}
		if cfg.Mesh != nil && *transport == "faketcp" {
			*transport = "auto" // the other nodes come over UDP
		}
		err := runTunServer(ctx, dev, cfg, tunServerOptions{
			listen: *listen, transport: *transport, idle: *idle, gateway: *gateway, firewall: *firewall,
			tunSubnet: tunSubnet, multi: *multi,
			begins: func(srv *relay.Server) {
				if goesOn {
					log.Printf("tsubasa-tun server: goes on with %d connection(s) that clients have open, and %d socket(s) of theirs", len(held.Conns), len(socks))
					srv.GoOn(&held, socks, set.Has)
				}
				if anew.Goes {
					set.Stops(ctx, func() {
						signal.Ignore(syscall.SIGHUP) // it would end the next run, before that can hear it
						h, socks := srv.Hold()
						if in := inside.Load(); in != nil {
							is.Inside = *in
						}
						var files []*os.File
						if f, err := dev.File(); err == nil {
							files = append(files, f)
						}
						if err := set.Leave(socks, files, func(e *gob.Encoder) error { return errors.Join(e.Encode(allKeys()), e.Encode(is), h.Write(e)) }); err != nil {
							log.Printf("tsubasa-tun server: what is open is cut: %v", err)
						} else {
							stays = is.Inside
						}
						stop()
					})
				}
			},
		})
		_ = nets(stays, false)
		closeControl()
		_ = dev.Close()
		set.Over()
		if err != nil && !errors.Is(err, context.Canceled) {
			anew.Fatalf("tsubasa-tun: %v", err)
		}
		return
	}

	// client
	if *server == "" && relays == nil {
		anew.Fatalf("tsubasa-tun: -server is required in client mode (or -via, through a chain of relays)")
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
			anew.Fatalf("tsubasa-tun: resolve server %q: %v", s, err)
		}
		if w := relay.ObfsWarning(*obfsOn || *look != "", s); w != "" {
			log.Printf("tsubasa-tun: %s", w)
		}
		if w := relay.PrefixWarning(*transport, *obfsOn, *obfsPrefix, *look, s); w != "" {
			log.Printf("tsubasa-tun: %s", w)
		}
		servers = append(servers, a)
	}
	// The adapter's addresses, which a server of several clients is told when
	// the session is made: it sends this client what is for them from then.
	cfg.Inner = adapterAddrs(*tunAddr)
	at := map[netip.Addr]bool{}
	for _, s := range append(servers, relays...) {
		at[s.AddrPort().Addr().Unmap()] = true
	}
	cfg.Servers = func(a netip.Addr) bool { return at[a] }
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
		anew.Fatalf("tsubasa-tun: %v", err)
	}
	if *metricsAddr != "" {
		stop, err := metrics.Serve(*metricsAddr, conn.Stats, conn.Hops)
		if err != nil {
			anew.Fatalf("tsubasa-tun: metrics: %v", err)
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
		routes, err := netcfg.NewRoutes(dev.Name())
		if err == nil {
			err = routes.Into(cidrs, servers)
		}
		if err != nil {
			anew.Fatalf("tsubasa-tun: route setup: %v", err)
		}
		defer routes.Close()
		log.Printf("tsubasa-tun: routing %v through %s", cidrs, dev.Name())
	}
	<-ctx.Done()
}

// adapter is what one run leaves the next to know of its adapter, beside a handle of it.
type adapter struct {
	Addr   string
	MTU    int
	Inside []netip.Prefix // the networks it has routes for (-mesh)
}

// open is the adapter that files has a handle of, if it is the one that is asked for, set up
// as is; or another.
func (was *adapter) open(files []*os.File, name string, is adapter) (*tun.Device, error) {
	for _, f := range files {
		if dev, err := tun.Of(f); err == nil && (name == "" || dev.Name() == name) {
			if was.Addr != is.Addr {
				netcfg.ClearTun(dev.Name())
			}
			return dev, nil
		}
		_ = f.Close()
	}
	was.Inside = nil
	return tun.Open(name)
}

type tunServerOptions struct {
	listen, transport, tunSubnet string
	idle                         time.Duration
	gateway, multi, firewall     bool
	begins                       func(*relay.Server) // told of it before it runs
}

func runTunServer(ctx context.Context, dev *tun.Device, cfg relay.Config, opts tunServerOptions) error {
	cfg.Idle = opts.idle
	if opts.gateway {
		revert, err := netcfg.SetupGateway(opts.tunSubnet, dev)
		if err != nil {
			return fmt.Errorf("gateway setup: %w", err)
		}
		defer revert() // runs before main reports any later listener/runtime error
		if opts.firewall {
			defer netcfg.OpenNAT(opts.tunSubnet)()
			defer netcfg.ShortWay(dev.Name())()
		}
	}
	if !cfg.ClientToClient && (opts.multi || opts.transport == "auto") {
		log.Print("tsubasa-tun: clients of this server are kept apart; -client-to-client lets them reach each other")
	}
	conn, err := relay.ListenWire(opts.listen, opts.transport, false)
	if err != nil {
		return fmt.Errorf("listen (%s): %w", opts.transport, err)
	}
	defer conn.Close()
	if opts.firewall {
		defer relay.SetupHost(conn, &cfg)()
	}
	newServer := relay.NewTunServer
	if opts.multi || opts.transport == "auto" { // auto has always taken several
		newServer = relay.NewMultiTunServer
	}
	srv := newServer(conn, dev, cfg)
	log.Printf("tsubasa-tun server [%s]: %s <- wire | %s -> kernel | gateway=%v multi=%v", opts.transport, conn.LocalAddr(), dev.Name(), opts.gateway, opts.multi)
	if opts.begins != nil {
		opts.begins(srv)
	}
	return srv.Run(ctx)
}

func validateTransportFlags(mode, transport string) error {
	if mode != "client" && mode != "server" {
		return fmt.Errorf("-mode must be client or server")
	}
	switch transport {
	case "udp", "faketcp", "auto":
	default:
		return fmt.Errorf("invalid -transport %q (want udp, faketcp, or auto)", transport)
	}
	return nil
}

// adapterAddrs is the adapter's addresses, each by itself.
func adapterAddrs(tunAddr string) (own []netip.Prefix) {
	v4, v6, _ := netcfg.TunAddrs(tunAddr) // checked when the adapter was set up
	for _, p := range []netip.Prefix{v4, v6} {
		if p.IsValid() {
			own = append(own, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
		}
	}
	return own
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
	return keyOf(pw)
}
