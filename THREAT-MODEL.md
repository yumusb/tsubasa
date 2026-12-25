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
| Passive classification (entropy, fixed bytes) | obfs layer: constant-overhead XOR keystream, so no two datagrams share fixed bytes; `ModePlain` is uniformly random, `ModeTLS` begins each datagram like a TLS application-data record (`\x17\x03\x03` + length) for paths that treat traffic without a recognisable header differently | ✓ implemented |
| Being recognised as a tunnel by protocol, or by what the server answers a prober | the QUIC look (`-look quic`): a session opens with a captured browser ClientHello in QUIC Initial packets that carries the handshake, data packets have the form of QUIC short-header packets, and a flight that is not a handshake under one of the server's passwords is carried to a real HTTP/3 site, whose certificate the prober is shown. Over fake-TCP the flow opens as a browser's TLS handshake, the server answers only SYNs whose sequence number is a token under one of its passwords, and a stranger's connection is answered by a userspace TCP stack, with a Linux server's marks on its packets, and carried to the site's TCP port | ✓ + tests; fetched through with an HTTP/3 client on a real path; the fake-TCP site between network namespaces |
| Length/timing "drop window" | self-calibrated pad-up/split keeps wire datagrams out of a path's known drop range | ✓ implemented |
| Untrusted-input parsing | the de-obfs, handshake, frame, IP, NAT, stream-framing and subscription parsers are fuzzed (no panic/OOB) | ✓ `*_fuzz_test.go` |
| UDP blocked/throttled | fake-TCP: the same packets under TCP headers, for UDP-scrubbing paths | implemented + live-tested on a real international path (see below) |

## What is NOT defended (gaps)

- **Traffic-analysis correlation** (packet timing/volume, flow start/stop). The
  AEAD hides content, not the shape. A global observer correlating client and
  exit flows is out of scope. No cover traffic / constant-rate padding.
- **`ModeTLS` is a record header and no more.** It gives each datagram the
  *header* of a TLS record; there is no TLS handshake behind it.
- **fake-TCP is a header-rewrite transport, not kernel TCP.** It is meant to get
  legitimate tsubasa datagrams through passive UDP scrubbing. It does not provide
  TCP reliability and does not borrow a real website handshake, so a middlebox
  doing stateful TCP analysis can still tell it apart. The raw wire itself is now
  live-validated on a real international path (both ends Linux/root, the client
  behind a cloud NAT): the fake handshake, BPF filter and scoped RST suppression
  all work, and `transport=auto` detected scrubbed UDP and converged onto
  fake-TCP in about 12 s with traffic fully restored. Still validate it on *your*
  path before depending on it — NAT and middlebox behaviour varies per carrier.
- **`transport=auto` only switches while the application keeps sending.** The
  scrubbing signature is "actively sending yet hearing nothing" (deliberately, so
  an idle path is never rotated). An application that stalls when the tunnel dies
  — TCP backing off, or DNS failing before anything is sent — can therefore keep
  the signature from ever firing, leaving the client on the dead UDP wire.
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
  tunnel. The SOCKS originator resolves domains through the tunnel too, but
  via Go's resolver with a custom transport — verify it never falls back to
  the system resolver on your platform.
- **IPv6 is refused unless it is asked for.** yamabiko routes the host's
  global IPv6 into the TUN and refuses it there (TCP reset, ICMPv6
  unreachable), so it neither leaks nor works while the tunnel is up; where
  it cannot do that, and the host has an IPv6 way out, it does not start.
  `route.ipv6 = "tunnel"` carries it, and `"direct"` lets it bypass the
  tunnel. On-link IPv6 is untouched. `tsubasa-tun` installs only the routes
  it is given: given IPv4 routes alone, IPv6 bypasses it.
- **Probe resistance requires obfs ON.** The plaintext handshake init begins
  with four zero bytes and every data packet with its session id and counter —
  fingerprintable on the wire if obfs is off. **Run a public server with obfs
  enabled**; an end that runs without it warns at start.
- **The QUIC look is a look.** It imitates how a browser's connection opens,
  to the end of the handshake, and the form of its packets. The client ends
  the handshake with the packets a browser sends. A server that is given a
  site (`-look-site`) asks it for its first flight, when it starts and every
  six hours, and answers in as many datagrams, of the same sizes and kinds of
  packets; without one it answers in two, which is fewer than a site sends,
  and an observer can count them. What follows has the
  tunnel's sizes and timing, not a page load's, and one connection that stays
  up for hours carrying megabytes is not what a browser does either. The
  ClientHello is a capture of one browser version and must be renewed as
  browsers change. The server name in it is readable on the path, as a
  browser's is: if that name is blocked there, so is the session.
- **The look's relay is bounded, not harmless.** A server with the look
  forwards strangers' QUIC flights to the site it was given, from its own
  address. Until a sender has shown that it receives at its address (by
  sending to a connection ID the site chose) it is sent at most three times
  what it sent, which is the limit a QUIC server keeps and bounds reflection
  to that factor; it does not prevent it. The check rests on the site's
  connection IDs being unpredictable. The relay holds at most 1024 flows, each
  for 30 s of silence, and refuses new senders beyond that. The site sees the
  server's address as the client of whatever a stranger sends through it.
- **Holders of the password can read a little of a handshake under the
  look.** The server's sealed reply and the header protection of the packet
  that carries it are keyed from the password and the public keys alone, so
  someone with the password who watched a handshake learns its session id and
  version. The session's keys need an ephemeral X25519 private key and the
  ML-KEM secret, and are not exposed by this.
- **A session's start has a shape.** After the two handshake datagrams come
  the post-quantum exchange's: 28 or a few more from the client and 26 or a few
  more from the server, the count drawn. Each of these datagrams is of a length
  drawn from 128 to 280 bytes, so no one length marks them, but obfuscation
  hides what they are, not that some fifty short datagrams cross within a round
  trip of the first. A session with several paths adds sockets from one client
  to one server port, which is also visible.
- **The handshake and the exchange after it have not been reviewed outside the
  project.** They are specified in `PROTOCOL.md` so that they can be.
- **Metadata at the exit.** The exit sees the real destinations (it's the NAT).
  Chained relays reduce this; a single exit does not.

## Operational guidance

- Public servers: enable obfs (`obfs.enabled = true`); prefer `ModeTLS` on
  paths that treat high-entropy traffic differently. Or give the server the
  QUIC look and a real HTTP/3 site (`-look quic -look-site HOST:443`) on UDP
  port 443, where that is what a path expects to see; choose a site whose
  name a client could plausibly ask the server's address for.
- fake-TCP requires Linux raw sockets and a temporary tagged iptables OUTPUT
  RST-drop rule; run it only where you control the host firewall. A Windows
  client sends it through WinDivert, a third-party kernel driver loaded as
  administrator. It is given only the inbound segments of the one flow, but a
  driver has the kernel's privileges: take it from the official release and
  check its signature.
- Treat subscription URLs as trusted input (they carry per-node credentials).
- Keep the PSK out of share-links you post publicly.

## Test coverage of the security-relevant code

- `crypto` — handshake replay/stale/auth rejection, `FuzzAccept`.
- `relay` — `TestServerSilentToProbes` (active-probe resistance).
- `internal/mimic` — QUIC Initial protection against the vectors of RFC 9001
  Appendix A; a real browser's flight read back; the relay's limit and when it
  ends; fuzz harnesses over every parser a stranger's datagram reaches.
- `internal/obfs`, `frame`, `approute`, `nat`, `streamconn`, `subscribe` — fuzz
  harnesses over the untrusted-input parsers.
