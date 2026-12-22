# Setups: what to run where

Which program goes at each end, and what the host at the far end has to have.
For a computer the answer is nearly always the first line of the table.

| what you want | at your end | at the far end |
|---|---|---|
| a computer's traffic through your server | **[yamabiko](https://github.com/AFK-in-RL/yamabiko)** | `tsubasa-tun` with `-streams` |
| some of it by one server, some by another | yamabiko, with a lane for each | `tsubasa-tun` on each |
| the TV and the console at home as well | yamabiko on a Linux machine, with `[gateway]` | `tsubasa-tun` with `-streams` |
| all traffic of a server or a small box, nothing sorted | `tsubasa-tun -mode client` | `tsubasa-tun` |
| machines that reach each other | yamabiko or `tsubasa-tun -mode client` | `tsubasa-tun` with `-client-to-client` |
| one application's UDP: a WireGuard peer, a game | `tsubasa-client` | `tsubasa-server` |

- [Why yamabiko](#why-yamabiko)
- [The server for it](#the-server-for-it)
- [Hosts that are not an ordinary server](#hosts-that-are-not-an-ordinary-server)
- [More than one way to the server](#more-than-one-way-to-the-server)
- [Machines that reach each other](#machines-that-reach-each-other)
- [When it does not come up](#when-it-does-not-come-up)

## Why yamabiko

It is the only client that carries TCP as streams, which is where most of the
speed on a bad path comes from: with a fifth of the packets lost, 84.8 Mbit/s
of 100 where the same TCP carried as packets gave 53.3 (the README's table). It
also decides by itself what goes through the tunnel and what stays
([the rules](https://github.com/AFK-in-RL/yamabiko/blob/main/docs/routing.md)),
uses several servers at once, and has a panel.

Another tunnel or proxy laid over `tsubasa-client` and `tsubasa-server` works,
since the pair carries any UDP, but it has none of this: what runs on top
retransmits for itself.

## The server for it

On Linux, as root, with its UDP port open in the firewall:

```sh
TSUBASA_PASSWORD='a long random secret' \
  tsubasa-tun -mode server -tun-addr 10.9.0.1/24 -gateway -fec -obfs -streams
```

`-gateway` sends on what comes as packets (UDP, DNS) and `-streams` opens the
TCP connections; an exit wants both. For more than one client add `-multi`,
and give each client a `tun-addr` of its own, or list them with a password
each in a `-peers` file.

yamabiko says `the exit takes streams` when it starts. If that line is
missing, the server was started without `-streams`.

## Hosts that are not an ordinary server

**A container, or a VPS that is one.** `tsubasa-tun` needs `/dev/net/tun`, the
right to configure the network (`CAP_NET_ADMIN`), and `nft` or `iptables` for
`-gateway`. Without the first two it does not start (`open TUN`), also when all
its clients use streams alone. Hosting panels often have a switch for it,
called TUN/TAP. `tsubasa-server` needs none of the three, but it is not a
server for yamabiko.

**A host behind NAT, with a few ports forwarded to it.** Listen on a port that
is forwarded for UDP. A range of ports (below) only where the numbers are the
same outside and inside: the server tells its clients the numbers it listens
on.

**A host with IPv6 alone.** It takes clients that have IPv6, who write its
address in brackets (`exits = ["home=[2001:db8::1]:15300"]`), and it can join
machines to each other. It is not much of an exit: it reaches nothing that has
IPv4 alone, and that includes the resolvers yamabiko asks through the tunnel
(`dns`, which takes IPv4 addresses), so names do not resolve. An exit wants an
IPv4 address of its own.

**A host with several addresses.** On Linux a server answers from the address
it was asked at. On other systems, where clients use an address other than the
one the host itself would send from, name it: `-listen ADDRESS:15300`.
Otherwise the answers come from an address the client is not waiting for, and
it never connects.

## More than one way to the server

Routers send flows over different links by their addresses and ports, and the
links lose differently. One yamabiko can use several:

- `paths = 4` in its configuration opens four flows from different ports;
- `-listen :15300-15307` on the server gives them eight ports to go to.

It measures each and sends by those that lose least, each way on its own. One
process does this for one server. Several processes to the same server measure
nothing of each other.

For several servers, put them all into one yamabiko: `nodes`, with a lane for
whatever should go by a particular one.

## Machines that reach each other

Clients of one server can reach each other at their inner addresses, when

- the server runs with `-client-to-client`, and with `-multi` or `-peers`;
- each has an inner address of its own (`tun-addr`, `-tun-addr`).

One may come over IPv4 and another over IPv6: the inner addresses are the
same either way, and the server needs both kinds of address.

What they send each other goes through the server; there is no direct
connection between them. It is all or nothing: there are no rules for who may
reach whom. Clients of different servers do not reach each other. A machine's
own firewall has the last word, and Windows often counts the adapter as a
public network, where it lets nothing in.

Without `-client-to-client` the server keeps its clients apart, and says in its
log what it dropped.

## When it does not come up

| what it says | what it means |
|---|---|
| `no config found` | there is no `yamabiko.toml` in the directory yamabiko was started from: name the file with `-config`. On a Mac a double click starts it from your home directory |
| `array missing closing ]` | the bracket is missing; or, in releases up to 301.01, the array runs over several lines: write it on one |
| `dial tcp …: connection refused` | with `transport = "auto"`, UDP had no answer for eight seconds and TCP was tried, which the server does not take without `-tcp-listen`. Look for why UDP had none: the port in the firewall, the password, `-obfs` at one end and not at the other, or a server with several addresses (above) |
| `open TUN (needs root …)` | no root, or no `/dev/net/tun` |
| `this host has no IPv4 default route` | the server runs, and sends nothing on by IPv4 |
| `-client-to-client lets them through` | one client sent to another, and the server keeps them apart |
