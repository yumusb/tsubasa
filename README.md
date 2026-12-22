<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <img src="docs/logo.png" alt="tsubasa" height="130">
  </picture>
</p>

**English** | [日本語](README.ja.md)

# tsubasa

**A UDP tunnel for bad network paths.** tsubasa carries traffic between two
machines you run, across links that lose packets, reorder them, drop packets
of certain sizes, or block UDP altogether, and keeps it moving where an
ordinary tunnel stalls. It carries one application's UDP (a WireGuard peer, a
game, a QUIC service) or, as a VPN, all of a machine's IP traffic.

Looking for a VPN client for your computer rather than these building blocks?
**[yamabiko](https://github.com/AFK-in-RL/yamabiko)** is built on tsubasa and adds a network
adapter, split routing and a desktop panel.

Source-available under the [PolyForm Noncommercial License](LICENSE): free for
any noncommercial use. It is a release candidate, and its handshake has had no
review from outside (see *Limits*).

## Why

On a long international path, losing 5 to 20 % of packets is common, and it
hurts more than the number suggests. TCP takes every loss as a sign of
congestion and slows down, so at a few percent loss a download crawls however
fast the line is. A UDP tunnel does not slow down, but what it loses stays
lost, and asking for it again costs a round trip that a call or a game does
not have.

tsubasa does not wait for retransmissions. It sends a little extra so that
the far end can rebuild what was lost, spreads a session over several routes
and keeps to those that lose least, and puts packets back in order before
handing them on. Measured on a real international path that was losing a
fifth of its packets:

| | without | with |
|---|---|---|
| packets lost, echo test at 200 packets a second | 21.3 % | 0.033 % |
| TCP download inside the tunnel | ≈ 11 Mbit/s | ≈ 105 Mbit/s |

The first row compares one route without error correction against eight
routes with it; the second compares the tunnel without and with error
correction. The single route in that test was a poor one, and routes change:
three quarters of an hour later, to the same server, one route lost 7.2 % and
four lost 3.4 %. How each number was measured is in
[How it works](docs/how-it-works.md).

## Against WireGuard, on a path you can build

`tools/lossbench/lossbench.sh` makes a lossy long path on one Linux machine
(three network namespaces and netem: 100 Mbit/s, 120 ms round trip, random
loss each way) and runs the same downloads and the same UDP stream over it
through WireGuard and through tsubasa. A download cut off after 15 s, in
Mbit/s, and the bytes the sender put on the wire for each byte delivered:

| loss each way | no tunnel | WireGuard, TCP cubic | WireGuard, TCP BBR | `tsubasa-tun`, TCP BBR | tsubasa, TCP as streams |
|---|---|---|---|---|---|
| 0 % | 89.7 ×1.02 | 85.9 ×1.11 | 83.1 ×1.10 | 81.9 ×1.13 | 89.5 ×1.05 |
| 1 % | 1.5 ×1.04 | 1.5 ×1.11 | 63.6 ×1.12 | 67.3 ×1.32 | 88.2 ×1.08 |
| 5 % | 1.1 ×1.07 | 0.5 ×1.15 | 43.4 ×1.18 | 61.6 ×1.53 | 86.5 ×1.15 |
| 10 % | 0.4 ×1.14 | 0.2 ×1.28 | 22.1 ×1.25 | 56.7 ×1.73 | 86.6 ×1.22 |
| 20 % | 0.2 ×1.27 | 0.1 ×1.44 | 0.8 ×1.40 | 53.3 ×2.12 | 84.8 ×1.42 |
| 30 % | 0.1 ×1.42 | 0.0 | 0.4 ×1.60 | 51.2 ×2.37 | 83.0 ×1.65 |
| 40 % | 0.0 | 0.0 | 0.1 ×2.24 | 33.6 ×2.54 | 81.7 ×1.96 |

On a path that loses nothing the tunnels are within a few percent of each
other: error correction there is one repair to a hundred packets of a full
stream, which is what keeps the odd lost packet from the TCP inside, and none
of a thin one. Where the path loses, WireGuard with BBR is the fair comparison
for a bulk transfer (it varies from run to run: at 20 % loss it has read from
0.8 to 15). With cubic inside it, `tsubasa-tun` gave 83.1, 63.6, 16.2, 7.5,
17.0, 4.1 and 1.8: a TCP inside the tunnel still slows at what loss is left
and at packets that come late, which is what streams are for. What is not a bulk
transfer differs more:

- **A 64 kB response** took 127 to 134 ms as a stream at every loss, and from
  480 ms to the 30 s it was given over TCP, with WireGuard or with no tunnel.
- **A UDP stream** of 200 packets a second lost 0.7, 5.2, 9.5, 18.2, 30.1 and
  40.5 % through WireGuard at 1 to 40 % loss, and none through `tsubasa-tun`
  at any of them. On the clean path that costs what WireGuard does, 1.2 bytes
  on the wire for each byte carried. On a path that loses it has a price: 1.7
  at 1 % loss, 2.3 at 5 %, 3.4 at 20 % and 4.9 at 40 %. A thin stream pays
  more for its repairs than a full one, because a group of packets is closed
  early so that its repairs come in time.

These are one run of 1.0.0-rc.3, on a machine of two processors that ran
both ends. 1.0.0-rc.2.5 on the same path, in two runs, did about as well
through `tsubasa-tun` and less well as streams where the loss is heavy: 73.3
and 78.8 at 10 %, 60.3 and 65.0 at 20 %, 32.6 and 43.4 at 30 %, 17.6 and
39.6 at 40 %. Run it on yours:

```sh
sudo tools/lossbench/lossbench.sh ./tsubasa-tun ./yamabiko
```

## What it does

- **Rebuilds lost packets instead of waiting for them.** Packets go out in
  small groups followed by a few repair packets (forward error correction),
  more when the path loses more. What still cannot be rebuilt is asked for
  again and answered with fresh repairs. On a real international path at
  1000 packets a second, asking again took loss from 0.87 % to 0.001 %.
- **Uses several routes at once.** Routers send different ports down
  different links, and those links lose differently. With `-paths N` the
  client opens N sockets in one session; each end measures every route and
  sends on those that lose least.
- **Finds the routes that lose least, each way.** A route is drawn by both
  ports of a flow, and drawn again for the way back. A server that listens
  on a range of ports (`-listen :15300-15307`) lets its clients draw: each
  keeps one more flow than it uses, on trial, and each end moves its traffic
  to a flow that proves clearly better for its own direction. Nothing is set
  on the client. A port that stops answering -- blocked for some minutes
  after a flow to it was judged, or for good -- costs at most one handshake:
  the next session is made on another. Fake-TCP takes a range too.
- **Keeps packets out of a size range the path drops.** Some middleboxes
  silently drop UDP packets whose length falls in a fixed range and pass all
  other sizes. tsubasa finds that range by itself, to the byte, and pads or
  splits packets so none falls inside it. This is where the project started;
  [qbreak](https://github.com/AFK-in-RL/qbreak) measures such ranges.
- **Puts packets back in order**, so that TCP inside the tunnel does not take
  a reordering path for a lossy one.
- **Works where UDP does not.** On Linux it can send the same packets under
  TCP headers, and switch to that by itself when UDP stops getting through;
  the VPN server also accepts a TLS stream over TCP.
- **Is a full VPN.** `tsubasa-tun` carries all IP traffic on Linux, Windows
  and FreeBSD, and as a client on macOS; it can make the server an internet
  gateway, and serves up to 64 clients, each with a password and addresses
  of its own, who reach each other where the server says so
  (`-client-to-client`).
- **Carries TCP as streams instead of packets** (`-streams` on the VPN
  server). TCP inside a tunnel puts one retransmitting layer on top of
  another. With streams, a connection ends at the client, crosses the tunnel
  as a reliable stream paced by the rate the path was measured to carry, and
  is opened again by the server. In a controlled test at 7.5 % loss each way,
  with error correction on in both cases, that took a download through
  yamabiko from about 10 to about 32 Mbit/s. Told the speed the host's port
  is sold at (`-max-rate 100M`), it never sends above it.
- **Relays through other hosts.** `tsubasa-middle` passes a session on to the
  next hop. Each hop repairs its own loss, and the client sees how every hop
  is doing. A VPN client can keep its session with the server through the
  relays (`-via`): they then carry bytes they cannot read, the server knows
  the client by its own password, and streams go end to end.
- **Encrypts everything.** X25519 with the password mixed in through Argon2id,
  AES-256-GCM, and then ML-KEM-768, a key exchange designed to resist quantum
  computers. All of it from the Go standard library and golang.org/x/crypto.
- **Can leave no fixed bytes** in any packet (`-obfs`), or **open as Chrome
  does** (`-look quic`): over UDP as an HTTP/3 connection to a site you name,
  its first flight Chrome 158's QUIC Initial as captured, and under TCP
  headers with Chrome's TLS ClientHello. To a prober, the server is that
  site.
- **Can pace what it carries at the path's measured rate** (`-cc`): experimental, and off by default.

## Quick start

Take the archive for your system from the
[releases](https://github.com/AFK-in-RL/tsubasa/releases), or build with Go
1.27.3 or later:

```sh
go build ./cmd/...
```

**Carry one application's UDP.** On the far machine, in front of the service
(here a WireGuard server on port 51820):

```sh
TSUBASA_PASSWORD='a long random secret' \
  ./tsubasa-server -listen :15300 -upstream 127.0.0.1:51820 -fec
```

On your machine:

```sh
TSUBASA_PASSWORD='a long random secret' \
  ./tsubasa-client -listen 127.0.0.1:15301 -server far.example.net:15300 -fec -paths 4
```

Then point the application at `127.0.0.1:15301`; for WireGuard, that is the
peer's `Endpoint`. The client finds the path's dropped sizes and its packet
size limit by itself; add `-v` to watch.

This pair carries one UDP port, packet by packet, and makes up what the path
loses of them. It needs no adapter and no privilege, and it has no streams:
what runs over it -- WireGuard, another tunnel -- goes on doing its own
retransmitting on top, as TCP inside a VPN does. TCP is carried as streams
only by yamabiko, to a `tsubasa-tun` server started with `-streams` (below).
The nearest the table above has to this pair is TCP carried as packets
(`tsubasa-tun`, TCP BBR): 53.3 Mbit/s where a fifth is lost, against 84.8 as
streams. Another tunnel stacked on the pair was not measured.

**Or carry everything, as a VPN.** The server becomes the internet gateway
(Linux, as root):

```sh
TSUBASA_PASSWORD='…' tsubasa-tun -mode server -tun-addr 10.9.0.1/24 -gateway -fec -streams
TSUBASA_PASSWORD='…' tsubasa-tun -mode client -tun-addr 10.9.0.2/24 \
    -server server.example:15300 -routes 0.0.0.0/0 -fec
```

The routes, NAT and forwarding it sets up are removed when it exits. The
password is read from `TSUBASA_PASSWORD` so that it does not show in `ps`.
`-streams` costs a `tsubasa-tun` client nothing; it is what a yamabiko client
of the same server needs (next).

**Or be the far end of [yamabiko](https://github.com/AFK-in-RL/yamabiko),** the client for a
computer: it decides what goes through the tunnel and what stays, and at the
far end it needs this and nothing else (Linux, as root):

```sh
TSUBASA_PASSWORD='a long random secret' \
  tsubasa-tun -mode server -tun-addr 10.9.0.1/24 -gateway -fec -obfs -streams
```

With `-streams`, yamabiko's TCP crosses as streams, and yamabiko says so in
its log when it starts (`the exit takes streams`). A server started without
it serves yamabiko all the same and carries its TCP as packets: slower where
the path loses, by the last two columns of the table above, and nothing else
says so.

[`deploy/exit.toml.example`](deploy/exit.toml.example) is the same as a
config file (`tsubasa-tun -config FILE`), each line explained, with the
client's `yamabiko.toml` that goes with it; `deploy/systemd/` has a unit to
keep it running.

## The programs

| program | where it runs | what it does |
|---|---|---|
| `tsubasa-client` | your machine | takes an application's UDP and carries it to the server |
| `tsubasa-server` | the far machine | ends sessions and forwards their UDP to a service |
| `tsubasa-tun` | both ends | a VPN: carries all IP traffic through a TUN adapter |
| `tsubasa-middle` | hosts in between | relays a session on to the next hop |
| [`yamabiko`](https://github.com/AFK-in-RL/yamabiko) | your computer | the client most people run: VPN or SOCKS proxy, split routing, a panel |

`deploy/` holds systemd units, example configurations and the script that
builds release archives.

## Documentation

- **[Setups](docs/setups.md)**: which program goes where, what the host at the
  far end has to have, and what to look at when it does not come up.
- **[How it works](docs/how-it-works.md)**: each mechanism, its options, and
  what it measured.
- **[PROTOCOL.md](PROTOCOL.md)**: the wire format, for anyone writing another
  implementation.
- **[THREAT-MODEL.md](THREAT-MODEL.md)**: what is defended against and what is
  not.
- **[CHANGELOG.md](CHANGELOG.md)**: what changed, and what 1.x promises to keep.

## Limits

- **The handshake is this project's own design.** It is built from standard
  primitives, but nobody outside the project has reviewed it. Treat it as
  protection for a private link.
- **Error correction costs bandwidth**: a few percent on a clean link, about a
  quarter more at 8 % loss.
- **A rebuilt packet arrives late**, up to a few hundred milliseconds after
  its neighbours. For real-time traffic, that can be as bad as lost.
- **Putting packets back in order costs time when packets are lost.** A
  packet behind a lost one waits up to 40 ms at each end, in case the lost one
  is only late. At 20 % loss without error correction, in a controlled test,
  that took the median round trip from 80 to 120 ms; with `-fec` it was 83 ms.
  For real-time UDP on one route without `-fec`, turn it off with
  `-reorder=false`.
- **Obfuscation removes fixed bytes; it does not imitate any protocol.** The
  QUIC look imitates how a browser's connection opens and the form of its
  packets, not how a browser behaves afterwards.
- **`tsubasa-tun` routes IPv4**, on Linux, Windows, FreeBSD and macOS. IPv6
  beside it has run on Linux, FreeBSD and Windows; on macOS its address and
  routes have passed their test on a Mac. yamabiko refuses IPv6 while its
  tunnel is up, or carries it where its config says so (run on Linux and
  FreeBSD). Sending under TCP headers needs root on Linux, or on Windows, as
  a client alone, an administrator and WinDivert's driver. Pacing (`-cc`) is
  experimental.
- **The adapter on macOS is new.** Its device and its routes are tested on a
  Mac as root, and yamabiko's adapter mode has run there end to end;
  `tsubasa-tun` itself has not been run on a Mac. A Mac is a client: there
  is no `-gateway` there.
- **Streams are used by yamabiko**, not by `tsubasa-tun` as a client, and
  carry TCP only: UDP stays in packets, where error correction protects it.

The full list is at the end of [How it works](docs/how-it-works.md#limitations).

## Scope

A transport for links **you control or are entitled to use** (your own VPS,
your transit service) that lose, reorder or drop legitimate UDP. It moves
traffic between two endpoints you operate; it does not spoof source addresses
or involve third parties. Don't point it across infrastructure you don't own
or have permission to use.

## Community

- A group, for questions and talk: <https://t.me/tsubasahub>
- A channel, for releases and notices: <https://t.me/tsubasafly>

## License

The [PolyForm Noncommercial License 1.0.0](LICENSE)
(`PolyForm-Noncommercial-1.0.0`): a source-available licence, not an
open-source one. In short, and the licence text is what counts: anyone may
use, change and pass on tsubasa for a noncommercial purpose, such as
personal study, research and experiments, or a hobby project, and so may
charities, schools, public research organisations and government
institutions. Any commercial use, including use inside a company or a paid
service built on it, needs a separate licence from the author: ask through
this repository's issues. Copies passed on carry the licence and the
`Required Notice:` line in [NOTICE](NOTICE).

The libraries it is built from keep their own licences (BSD-style: the Go
standard library and golang.org/x); each release archive lists them, with
their texts, in `THIRD-PARTY-LICENSES.txt`.

If you send a change, you agree that the author may distribute it under these
terms and under any other terms, commercial licences included.
