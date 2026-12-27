# tsubasa — threat model

What tsubasa defends against, what it does *not*, and where the sharp edges are.
This is a working document; "✗ not defended" items are honest gaps, not denials
that they matter.

## Adversary

1. **An on-path network or middlebox:** sees every packet between client and
   server; can drop, delay, throttle (UDP above all), inject, and replay.
   Classifies traffic passively (by entropy, sizes, protocol fingerprints) and
   probes endpoints actively (connecting to a port and seeing what answers).
2. **Passive global observer:** records traffic for later correlation.
3. **NOT in scope:** an attacker who already has the PSK, the server operator
   themselves, or a compromised client/exit host. Endpoint security is assumed.
   One exception is defended: among several clients of one `tsubasa-tun`
   server, a client holding only *its own* key (`-peers`) cannot receive
   another client's traffic. Clients sharing one password still can — a packet
   sent from another's inner address takes over its replies.

## Assets

- **Confidentiality + integrity** of the user's tunnelled traffic.
- **Availability** — the tunnel keeps working on a path that classifies
  traffic, probes endpoints, or throttles or drops UDP.
- **Unfingerprintability** of the server — a prober cannot confirm "this is a
  tsubasa server" by poking the port.

## What is defended (and how)

| Threat | Mechanism | Status |
|---|---|---|
| Read/modify traffic | X25519 ephemeral DH → HKDF → AES-256-GCM AEAD per datagram | ✓ implemented |
| Offline password guessing from a recorded handshake | the key is Argon2id(password), 64 MiB and three passes a guess | ✓ + test (a weak password still falls, only slower) |
| A recorded session, read later by someone who can break X25519 | the session keys mix in the pre-shared key, so the password is needed as well; and every session then moves to keys that also need ML-KEM-768 broken, so that learning the password later (or sharing it) is not enough either | ✓ + test (authentication is still the password's: this is secrecy of what was recorded, not protection against an active attacker with a quantum computer and the password) |
| Replay (data) | per-session monotonic counter, replay window checked **after** AEAD verifies | ✓ + test |
| Replay/stale handshake | responder tracks seen ephemeral keys + a ±120 s timestamp window (`ErrReplay`/`ErrStale`) | ✓ + test |
| Active probing | server returns **zero bytes** to any garbage / bad-auth / replayed / stale packet (`relay_probe_test.go`) | ✓ + test |
| Passive classification (entropy, fixed bytes) | obfs layer: what the encryption leaves in the clear, a packet's header, goes under a keystream, and a handshake's datagrams whole, so no two datagrams share fixed bytes; over UDP a datagram is uniformly random, and under TCP headers it begins like a TLS application-data record (`\x17\x03\x03` + length), since a TCP flow that begins with random bytes is blocked in places | ✓ implemented |
| Being recognised as a tunnel by protocol, or by what the server answers a prober | the QUIC look (`-look quic`, the client's): a session opens with a captured browser ClientHello in QUIC Initial packets that carries the handshake, data packets have the form of QUIC short-header packets, and a flight that is not a handshake under one of the server's passwords is carried to a real HTTP/3 site, whose certificate the prober is shown. Over fake-TCP the flow opens as a browser's TLS handshake; the server's own system answers everyone who connects, a client is known by the sealed part of its hello, and any other connection is given to the site's TCP port as it is, from its first byte | ✓ + tests; fetched through with an HTTP/3 client on a real path; the site over TCP between network namespaces, told from the site itself by nothing that was asked of both |
| Length/timing "drop window" | self-calibrated pad-up/split keeps wire datagrams out of a path's known drop range | ✓ implemented |
| Another program put in the place of this one by its own `-update` | it takes what the author has signed (Ed25519, over the sums of a release's archives) and what is newer than itself; who hosts it, carries it or asks for it makes no difference | ✓ + test (whoever has the key can sign anything: it is on no server, nor with the account that publishes) |
| Untrusted-input parsing | the parsers of the obfuscation, the handshake, the QUIC and TLS forms, frames, streams, a network's map, IP, DNS and subscriptions are fuzzed (no panic/OOB) | ✓ `Fuzz*` in the packages' tests |
| UDP blocked/throttled | fake-TCP: the same packets under TCP headers; with `-transport auto` as one more path of the session, which the traffic goes over to within two seconds when UDP answers nothing | implemented + live-tested on a real international path (see below) |

## What is NOT defended (gaps)

- **Traffic-analysis correlation** (packet timing/volume, flow start/stop). The
  AEAD hides content, not the shape. A global observer correlating client and
  exit flows is out of scope. No cover traffic / constant-rate padding.
- **Under TCP headers the obfuscation gives a record's header and no more.** Each
  datagram has the *header* of a TLS record; there is no TLS handshake behind it. Told to
  (`-obfs-prefix tls`), it does the same over UDP, where nothing else begins so.
- **fake-TCP is a header-rewrite transport, not kernel TCP.** It is meant to get
  legitimate tsubasa datagrams through passive UDP scrubbing. It has none of TCP's
  retransmission and flow control, so a middlebox that follows a connection's
  state can still tell it apart, also under a look, which gives the flow the
  opening of a browser's TLS handshake and the form of its records and no more.
  The raw wire is live-validated on a real international path (both ends
  Linux/root, the client behind a cloud NAT): the fake handshake, the BPF filter and
  the keeping of the system's resets all work. Still validate it on *your* path before
  depending on it — NAT and middlebox behaviour varies per carrier.
- **Custom handshake.** The X25519+HKDF+AEAD handshake is hand-rolled, not a
  reviewed construction (Noise). It has PFS (ephemeral keys) and the replay/
  timestamp defenses above, but **it has not had a cryptographic review** —
  recommended before trusting it widely. (`crypto`.)
- **AES-256-GCM of the project's own, on some processors.** With wide AES
  and carry-less multiply instructions (VAES and VPCLMULQDQ: Intel from Ice
  Lake, 2019, and AMD from Zen 3, 2020), packets are sealed and opened by
  assembly written here (`internal/vaes`), not by the Go standard library,
  which has no code for them. It is tested against the standard library's, byte for byte, and has
  had no outside review. Build with `-tags purego` to have the standard
  library's everywhere; the two speak to each other.
- **DNS leaks (mode-dependent).** yamabiko's TUN mode hands the TUN adapter
  the resolvers given in `dns`, reached through the tunnel. That is not
  airtight: on Linux it needs systemd-resolved (otherwise the system's
  resolvers stay, and yamabiko logs it), and Windows may still ask another
  adapter's resolver when the tunnel's do not answer. A resolver the
  application picks itself (a LAN address, or one in the ranges
  `route.domestic` keeps outside the tunnel) is reached directly. `tsubasa-tun` configures no DNS.
  The `smart` app bucket steers its apps' DNS to `apps.smart-dns` through the
  tunnel. The proxy resolves domains through the tunnel too, with Go's own
  resolver over a connection inside it (`apps.smart-dns`): the system's
  resolver is not asked, though its hosts file is read.
- **IPv6 is refused unless it is asked for.** yamabiko routes the host's
  global IPv6 into the TUN and refuses it there (TCP reset, ICMPv6
  unreachable), so it neither leaks nor works while the tunnel is up; where
  it cannot do that, and the host has an IPv6 way out, it does not start.
  `route.ipv6 = "tunnel"` carries it, and `"direct"` lets it bypass the
  tunnel. On-link IPv6 is untouched. `tsubasa-tun` installs only the routes
  it is given: given IPv4 routes alone, IPv6 bypasses it.
- **Probe resistance requires obfs ON.** The plaintext handshake init begins
  with four zero bytes and every data packet with its session id and counter —
  fingerprintable on the wire if obfs is off. **Give the clients of a public
  server obfs or a look**; a client that runs without either warns at start.
  The server takes each client in what it wears, and a client without either
  gives the server away to whoever watches that client.
- **The QUIC look is a look.** It imitates how a browser's connection opens,
  to the end of the handshake and the first exchange after it, and the form
  of its packets; the server's answer is laid out as the site's own is, but
  for the first in the name of a site it has not asked yet. What follows has
  the tunnel's sizes and timing, not a page load's. yamabiko lets a connection
  with nothing open go, as a browser does; other clients, and sessions with an
  older server, keep theirs up. What goes behind the hello of a flow that comes
  back is under the session's keys, a day old at the most, and a recorded one is
  refused as a replay.
  The ClientHello is a capture of one browser version and must be renewed as
  browsers change. The server name in it is readable on the path, as a
  browser's is: if that name is blocked there, so is the session.
- **The look's relay is bounded, not harmless.** A server forwards
  strangers' QUIC flights to the site it was given, or else to the one a
  client's look asks for, from its own address: whoever holds a password can
  choose which site on the internet that is (never an address of the server's
  own network), as whoever may open connections through the server can already. Until a sender has shown that it receives at its address (by
  sending to a connection ID the site chose) it is sent at most three times
  what it sent, which is the limit a QUIC server keeps and bounds reflection
  to that factor; it does not prevent it. The check rests on the site's
  connection IDs being unpredictable. The relay holds at most 1024 flows, each
  for 30 s of silence, and refuses new senders beyond that. Over TCP it carries
  512 connections at once, whose senders have shown where they are by the
  handshake. The site sees the
  server's address as the client of whatever a stranger sends through it.
- **Holders of the password can read a little of a handshake under the
  look.** The server's sealed reply and the header protection of the packet
  that carries it are keyed from the password and the public keys alone, so
  someone with the password who watched a handshake learns its session id and
  version. The session's keys need an ephemeral X25519 private key and the
  ML-KEM secret, and are not exposed by this.
- **A session's start has a shape.** Without a look, after the two handshake
  datagrams come the post-quantum exchange's: 28 or a few more from the client
  and 26 or a few more from the server, the count drawn. Each of these
  datagrams is of a length drawn from 128 to 280 bytes, so no one length marks
  them, but obfuscation hides what they are, not that some fifty short
  datagrams cross within a round trip of the first. A session with several
  paths adds sockets from one client to one server port, which is also visible.
- **The handshake and the exchange after it have not been reviewed outside the
  project.** They are specified in `PROTOCOL.md` so that they can be.
- **Metadata at the exit.** The exit sees the real destinations (it's the NAT).
  Chained relays reduce this; a single exit does not.
- **The nodes of a network trust those that may bring machines in, and all see its
  map.** Whoever gets into a machine that may (`admit`: by default those you sit at)
  can bring in others, and put out all that came after it, until one that came
  before it, or the network's key, puts it out; what it did ends with it then.
  Whoever has the network's key has the network. The line of an invitation brings
  in whoever uses it first, for a day: it is to be sent as a password is. Every
  node knows of every other its name, its addresses inside and
  outside, and how far each is from each. A node that hands on the others'
  sessions (`relay`) cannot read them; it sees which two talk, when, and how
  much. A node that is taken out is refused by each of the others once that one
  has heard of it, and not before. One that may see to the others (`manage`, the same
  ones by default) changes their settings, reads their logs and sends their traffic out
  elsewhere; what it has them run is their own program, and a release that the author has
  signed.

## Operational guidance

- Clients of public servers: enable obfs (`obfs.enabled = true`), and leave its
  prefix to the wire (no `obfs.prefix`, no `-obfs-prefix`). Or have the
  server listen on UDP port 443 and give the clients the QUIC look with a real
  HTTP/3 site's name (`-look quic -look-name NAME`), where that is what a path
  expects to see; choose a site whose name a client could plausibly ask the
  server's address for. `-look-site NAME:443` at the server besides makes it
  that site from its start on, before a client has come.
- A server on Linux that may change the host's nftables adds a table of its own,
  by which what strangers send is let in at 1000 packets a second from each
  address and 10 000 from all: a flood takes no time from the clients. What fills
  the host's line before it gets there no program on the host can help.
- Behind `-gateway`, and yamabiko's `[gateway]`, anybody can send by UDP to a port
  that a client has gone out by in the last two hours, as behind a router that is
  open for games. What no program there waits for, its system drops.
  `-firewall=false` at the server has it let in answers alone.
- fake-TCP requires Linux raw sockets, and at a server CAP_NET_ADMIN: without it
  each client's connection ends with a reset of the system's. A client takes its port
  from the system's TCP with a socket that listens and sees nothing. A server's port
  has to be its alone. A Windows client sends it through
  WinDivert, a third-party kernel driver loaded as administrator. It is given
  only the inbound segments of the one flow, but a driver has the kernel's
  privileges: take it from the official release and check its signature.
- Treat subscription URLs as trusted input (they carry per-node credentials).
- Keep the PSK out of share-links you post publicly.

## Test coverage of the security-relevant code

- `crypto` — handshake replay/stale/auth rejection, `FuzzAccept`.
- `relay` — `TestServerSilentToProbes` (active-probe resistance).
- `internal/mimic` — QUIC Initial protection against the vectors of RFC 9001
  Appendix A; a real browser's flight read back; the relay's limit and when it
  ends; fuzz harnesses over every parser a stranger's datagram reaches.
- `internal/obfs`, `frame`, `stream`, `mesh`, `approute`, `names`, `subscribe` —
  fuzz harnesses over the untrusted-input parsers.
