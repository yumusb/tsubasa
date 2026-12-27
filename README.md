<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/cover-dark.png">
    <img src="docs/cover.png" alt="tsubasa: つばさ、つなぐ！ (Tsubasa, tsunagu!)" width="100%">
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

> [!IMPORTANT]
> **For speed, TCP has to go as streams, and that takes two things at once:
> [yamabiko](https://github.com/AFK-in-RL/yamabiko) at your end, and `tsubasa-tun` started
> with `-streams` at the server.** With one of the two missing everything
> still works, but TCP goes packet by packet: the log then says
> `PACKET MODE, NOT STREAMS`, in red (not in releases up to 310.29). Of
> 100 Mbit/s, with 5 % of the packets lost, a download gets 10 to 64 that way,
> by the kind of TCP the far side sends with, and 88 as streams.
> [When it is slow](docs/setups.md#when-it-is-slow) says how to tell which you
> have.

Source-available under the [PolyForm Noncommercial License](LICENSE): free for
any noncommercial use. Its handshake has had no review from outside (see
*Limits*).

## Why

On a long international path, losing 5 to 20 % of packets is common, and it
hurts more than the number suggests. TCP takes every loss as a sign of
congestion and slows down, so at a few percent loss a download crawls however
fast the line is. A UDP tunnel does not slow down, but what it loses stays
lost, and asking for it again costs a round trip that a call or a game does
not have.

tsubasa does not wait for retransmissions. It sends a little extra so that
the far end can rebuild what was lost, spreads a session over several routes
and sends by those that serve it best, and puts packets back in order before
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
| 0 % | 89.7 ×1.02 | 85.9 ×1.11 | 83.0 ×1.10 | 81.9 ×1.13 | 89.8 ×1.05 |
| 1 % | 1.6 ×1.04 | 1.0 ×1.11 | 62.8 ×1.12 | 71.4 ×1.27 | 88.3 ×1.08 |
| 5 % | 0.5 ×1.10 | 0.5 ×1.15 | 43.7 ×1.17 | 64.4 ×1.48 | 87.8 ×1.15 |
| 10 % | 0.3 ×1.18 | 0.2 ×1.23 | 27.2 ×1.25 | 60.5 ×1.67 | 86.8 ×1.23 |
| 20 % | 0.1 ×1.33 | 0.1 ×1.40 | 7.8 ×1.40 | 55.5 ×2.04 | 84.7 ×1.42 |
| 30 % | 0.1 ×1.51 | 0.0 | 0.4 ×1.60 | 53.0 ×2.31 | 82.4 ×1.63 |
| 40 % | 0.0 | 0.0 | 0.1 ×1.96 | 32.6 ×2.49 | 80.0 ×1.91 |

On a path that loses nothing the tunnels are within a few percent of each
other: error correction there is one repair to a hundred packets of a full
stream, which is what keeps the odd lost packet from the TCP inside, and none
of a thin one. Where the path loses, WireGuard with BBR is the fair comparison
for a bulk transfer (it varies from run to run: 34.9 and 19.5 at 10 % loss).
With cubic inside it, `tsubasa-tun` gave 83.8, 48.2, 9.8, 8.2, 14.4, 28.0 and
6.5: a TCP inside the tunnel still slows at what loss is left and at packets
that come late, which is what streams are for. What is not a bulk transfer
differs more:

- **A 64 kB response** took 126 to 129 ms as a stream at every loss, and from
  480 ms to the 30 s it was given over TCP, with WireGuard or with no tunnel.
- **A UDP stream** of 200 packets a second lost 1.0, 4.9, 10, 21, 30 and 39 %
  through WireGuard at 1 to 40 % loss. Through `tsubasa-tun` it lost none, but
  for one run of the fourteen, 7 % at 30 % loss, which 24 more at that loss did
  not show again. On the clean path that costs what WireGuard does, 1.2 bytes
  on the wire for each byte carried. On a path that loses it has a price: 1.7
  at 1 % loss, 2.1 at 5 %, 3.5 at 20 % and 5 at 40 %. A thin stream pays
  more for its repairs than a full one, because a group of packets is closed
  early so that its repairs come in time.

These are the means of two runs of 310.29 on a machine of two processors that
ran both ends (at 40 % of one: another job ran during the first). 1.0.0-rc.3
beside them did as well as streams and 2 to 9 % less through `tsubasa-tun` up
to 30 % loss.

On a real path of 230 ms that was losing 7 to 17 % of its pings, a download
through yamabiko ran at 122 Mbit/s (15 runs) and through WireGuard at 42 with
BBR (10 runs, in turn with the others) and 0.3 with cubic; a 64 kB response
took 0.31 s and 1.42 s. The WireGuard there was wireguard-go at both ends, its
TCP given 32 MB of buffer.

Run it on yours:

```sh
sudo tools/lossbench/lossbench.sh ./tsubasa-tun ./yamabiko
```

## What it does

- **Rebuilds lost packets instead of waiting for them.** Repair packets go
  among the others (forward error correction), more when the path loses more,
  and each stands in for any one packet lost of late. What still cannot be
  rebuilt is asked for and answered with fresh repairs. On a real international path at
  1000 packets a second, asking again took loss from 0.87 % to 0.001 %.
- **Uses several routes at once.** Routers send different ports down
  different links, and those links lose differently. With `-paths N` the
  client opens N sockets in one session, and each end measures every route.
  TCP as streams goes by all that add something, each packet by the one that
  has it there soonest; the rest goes by those that lose least.
- **Finds the routes that lose least, each way.** A route is drawn by both
  ports of a flow, and drawn again for the way back. A server that listens
  on a range of ports (`-listen :15300-15307`) lets its clients draw: each
  keeps one more flow than it uses, on trial, and each end moves its traffic
  to a flow that proves clearly better for its own direction. Nothing is set
  on the client. A port that stops answering -- blocked for some minutes
  after a flow to it was judged, or for good -- costs at most one handshake:
  the next session is made on another. Fake-TCP takes a range too. On Linux a
  server that listens on one port has those that its host does not use as well.
- **Keeps packets out of a size range the path drops.** Some middleboxes
  silently drop UDP packets whose length falls in a fixed range and pass all
  other sizes. tsubasa finds that range by itself, to the byte, and pads or
  splits packets so none falls inside it. This is where the project started;
  [qbreak](https://github.com/AFK-in-RL/qbreak) measures such ranges.
- **Puts packets back in order**, so that TCP inside the tunnel does not take
  a reordering path for a lossy one.
- **Works where UDP does not.** On Linux, and from a Windows client with
  WinDivert, it can send the same packets under TCP headers. With
  `-transport auto` a client does so by itself where that delivers more, and
  at once where UDP is not answered.
- **Is a full VPN.** `tsubasa-tun` carries all IP traffic on Linux, Windows
  and FreeBSD, and as a client on macOS; it can make the server an internet
  gateway, and serves up to 64 clients, each with a password and addresses
  of its own, who reach each other where the server says so
  (`-client-to-client`).
- **Makes one network of your own machines.** From any of them, servers
  (`-mesh`) and computers with yamabiko, you have what is on another by its
  name: its ports, the network behind it, the internet by its line, its settings.
  Straight, also between two homes where the routers allow it, or by way of one of
  them where that is quicker. No machine is its centre, none has to be a server, and one
  line, pasted once, brings another in, or gives a friend one thing of one machine.
- **Carries TCP as streams instead of packets** (`-streams` on the VPN server).
  TCP inside a tunnel puts one retransmitting layer on top of another. With
  streams, a connection ends at the client, crosses the tunnel as a reliable
  stream paced by the rate the path was measured to carry, and is opened again
  by the server. In a controlled test over 40 Mbit/s that lost 7.5 % each way,
  with error correction on in both cases, that took a download through yamabiko
  from about 10 to about 32 Mbit/s. Told the speed the host's port is sold at
  (`-max-rate 100M`), it never sends above it. A server on Linux is upgraded under
  what is open: `tsubasa-tun -update`, a reload, and it goes on in the new program
  after a fraction of a second.
- **Relays through other hosts.** `tsubasa-middle` passes a session on to the
  next hop. Each hop repairs its own loss, and the client sees how every hop
  is doing. A VPN client can keep its session with the server through the
  relays (`-via`): they then carry bytes they cannot read, the server knows
  the client by its own password, and streams go end to end.
- **Encrypts everything.** X25519 with the password mixed in through Argon2id,
  AES-256-GCM, and then ML-KEM-768, a key exchange designed to resist quantum
  computers. All of it from the Go standard library and golang.org/x/crypto,
  but for AES-256-GCM on processors with wide AES instructions, where it is
  this project's own, checked byte for byte against the standard library's.
- **Can leave no fixed bytes** in any packet (`-obfs`), or **open as Chrome
  does** (`-look quic`): over UDP as an HTTP/3 connection to a site you name,
  its first flight Chrome 158's QUIC Initial as captured, and under TCP
  headers with Chrome's TLS ClientHello. To a prober, the server is that
  site, by UDP and by TCP. All of it is set at the client: the server answers
  each in what it wears.
- **Can pace what it carries at the path's measured rate** (`-cc`): experimental, and off by default.

## Quick start

Take the archive for your system from the
[releases](https://github.com/AFK-in-RL/tsubasa/releases), or build with Go
1.27.5 or later:

```sh
go build ./cmd/...
```

**For a computer: yamabiko, with this at the far end** (Linux, as root):

```sh
TSUBASA_PASSWORD='a long random secret' \
  tsubasa-tun -mode server -tun-addr 10.9.0.1/24 -gateway -fec -streams -multi
```

[yamabiko's own page](https://github.com/AFK-in-RL/yamabiko) has the other
end. It decides what goes through the tunnel and what stays, and its TCP goes
as streams, which is where most of the speed on a bad path comes from. Do not
leave out `-streams`: without it yamabiko runs all the same, slower. With it,
yamabiko's log says `the exit takes streams` when it starts: look for that.
`-multi` takes more than one device, each at an address of its own in the tunnel,
which yamabiko picks when a link is pasted into it. The same command with `-link server.example`, the address it is reached at,
prints the link that is pasted into yamabiko's panel, and ends.

[`deploy/exit.toml.example`](deploy/exit.toml.example) is the same as a
config file (`tsubasa-tun -config FILE`), each line explained, with the
client's `yamabiko.toml` that goes with it; `deploy/systemd/` has a unit to
keep it running.

**A VPN for a whole machine, without yamabiko.** TCP goes as packets here,
whatever the server is started with:

```sh
TSUBASA_PASSWORD='…' tsubasa-tun -mode server -tun-addr 10.9.0.1/24 -gateway -fec -streams -multi
TSUBASA_PASSWORD='…' tsubasa-tun -mode client -tun-addr 10.9.0.2/24 \
    -server server.example:15300 -routes 0.0.0.0/0 -fec -obfs
```

The routes, NAT and forwarding it sets up are removed when it exits. The
password is read from `TSUBASA_PASSWORD` so that it does not show in `ps`.
`-streams` costs such a client nothing, and a yamabiko that comes to the same
server later needs it. (yamabiko also runs on a machine without a desktop.)

**One application's UDP, and nothing else.** No streams here either: this is
for a WireGuard peer or a game, not a way to make downloads faster. On the far
machine, in front of the service (here a WireGuard server on port 51820):

```sh
TSUBASA_PASSWORD='a long random secret' \
  ./tsubasa-server -listen :15300 -upstream 127.0.0.1:51820 -fec
```

On your machine:

```sh
TSUBASA_PASSWORD='a long random secret' \
  ./tsubasa-client -listen 127.0.0.1:15301 -server far.example.net:15300 -fec -obfs -paths 4
```

Then point the application at `127.0.0.1:15301`; for WireGuard, that is the
peer's `Endpoint`. The client finds the path's dropped sizes and its packet
size limit by itself; add `-v` to watch.

This pair makes up what the path loses of one UDP port's packets, and needs no
adapter and no privilege. What runs over it -- WireGuard, another tunnel or
proxy -- goes on doing its own retransmitting on top, as TCP inside a VPN
does. Another tunnel stacked on the pair was not measured.

**What it looks like on the wire** is set at the client. `-obfs` needs nothing
chosen. To open as a browser's HTTP/3 connection to a site instead, give
`-look quic -look-name NAME` in its place, and have the server listen on port
443 (`-listen :443`), where such connections go.
[The explanation](docs/how-it-works.md#the-quic-look) says which sites will do.

## Which server to take

tsubasa runs on any processor, and well on an old one too. Where you can
choose, take a server whose processor has AVX-512, GFNI and VAES: Intel from
Ice Lake (Xeon Scalable of the third generation, 2021), AMD from Zen 4 (EPYC
9004, Ryzen 7000, 2022). Encryption and error correction go by them. The
processor time a server needs to send 1 GB as one stream, in seconds:

| | nothing lost | 5 % lost | 20 % lost |
|---|---|---|---|
| Xeon 8457C (2023) | 2.3 | 5.7 | 10.9 |
| Xeon Gold 6330 (2021) | 2.4 | 5.5 | 10.4 |
| Ryzen 9 9950X (2024) | 3.5 | 9.1 | 16.1 |
| EPYC, third generation (2021): VAES, no AVX-512 | 3.3 | 8.7 | 17.4 |
| Xeon E5-2690 v4 (2016): AVX2 | 6.2 | 13.9 | 34.1 |
| Xeon Platinum (2017), a provider's cheapest kind: AVX-512 without GFNI and VAES | 13.2 | 21.9 | 35.2 |

These are rented virtual machines, so part of a difference is the host's. On
one and the same processor, the first three of the table, a download went 25
to 43 % faster with these instructions than with them set aside, most where
20 % was lost.

`tsubasa-tun -version` ends in `fec gfni512` where all of them are in use. A
virtual machine has only what its host passes on: `lscpu` lists `avx512bw`,
`gfni` and `vaes` where it does.

## The programs

| program | where it runs | what it does | TCP as streams |
|---|---|---|---|
| [`yamabiko`](https://github.com/AFK-in-RL/yamabiko) | your computer | the client most people run: VPN or SOCKS proxy, split routing, a panel | **yes**, to a `tsubasa-tun` with `-streams` |
| `tsubasa-tun` | both ends | a VPN: carries all IP traffic through a TUN adapter | as the server, with `-streams`; as a client, no |
| `tsubasa-client` | your machine | takes an application's UDP and carries it to the server | no |
| `tsubasa-server` | the far machine | ends sessions and forwards their UDP to a service | no |
| `tsubasa-middle` | hosts in between | relays a session on to the next hop | passes them on, for a client that names it with `via=` |

`deploy/` holds systemd units, example configurations and the script that
builds release archives.

## Documentation

- **[Setups](docs/setups.md)**: which program goes where, what the host at the
  far end has to have, and what to look at when it is slow or does not come up.
- **[How it works](docs/how-it-works.md)**: each mechanism, its options, and
  what it measured.
- **[PROTOCOL.md](PROTOCOL.md)**: the wire format, for anyone writing another
  implementation.
- **[THREAT-MODEL.md](THREAT-MODEL.md)**: what is defended against and what is
  not.
- **[CHANGELOG.md](CHANGELOG.md)**: what changed, and which releases work
  together.

## Limits

- **The handshake is this project's own design.** It is built from standard
  primitives, but nobody outside the project has reviewed it. Treat it as
  protection for a private link.
- **Repairing loss costs bandwidth.** For TCP that yamabiko carries as streams,
  nothing on a clean link and about 12 % more at 8 % loss, 9 of them for what
  was lost itself (simulated). For packets with `-fec`, next to nothing on a
  clean link, and at 8 % loss a quarter more where the link is full and a third
  where it has room (simulated).
- **A rebuilt packet arrives late**: by a few milliseconds mostly, by a round
  trip or more if it had to be asked for. For real-time traffic, that can be as
  bad as lost.
- **Putting packets back in order costs time when packets are lost.** A
  packet behind a lost one waits up to 40 ms at each end, in case the lost one
  is only late. At 20 % loss without error correction, in a controlled test,
  that took the median round trip from 80 to 120 ms; with `-fec` it was 83 ms.
  For real-time UDP on one route without `-fec`, turn it off with
  `-reorder=false`.
- **Obfuscation removes fixed bytes; it does not imitate any protocol.** The
  look (`-look quic`) does, while a connection opens: Chrome's handshake with a
  real site, the site's own answer, and the first exchange after it. From then
  on the packets keep the form of such a connection's, but their sizes and
  timing are the tunnel's, not those of pages being loaded. yamabiko lets a
  connection with nothing open go, as a browser does; the other clients keep
  theirs up.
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
  carry TCP: UDP stays in packets, where error correction protects it, unless
  yamabiko is told otherwise.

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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/AFK-in-RL/tsubasa/stats/stars-dark.svg">
  <img src="https://raw.githubusercontent.com/AFK-in-RL/tsubasa/stats/stars.svg" alt="tsubasa: stars and forks over time" width="100%">
</picture>

## Support

If tsubasa is useful to you, you can send USDT or USDC on Solana to
`AQ4poB1f5ur8Q2AaRPVoMwq5ZkTLGYBMy7HPe3DW3YwQ`.
It is a thank-you: it buys no support and no commercial licence.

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

The author has published it under no other licence. A copy or a port of this
code that says it is under the MIT licence, the GPL or the AGPL, even in the
author's name, does not give those rights. A commercial licence comes from the
author only.

The libraries it is built from keep their own licences (BSD-style for the Go
standard library and golang.org/x); each release archive lists them, with their
texts, in `THIRD-PARTY-LICENSES.txt`.

If you send a change, you agree that the author may distribute it under these
terms and under any other terms, commercial licences included.
