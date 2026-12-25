# How tsubasa works

The long version of the [README](../README.md): each mechanism in turn, the
options that control it, and what it measured. The numbers come from two real
international paths that lose packets the way long public routes often do, a
shorter one (round trips of 50 to 100 ms) and a longer one (above 200 ms),
and from loss emulated with netem in Linux network namespaces; each says
which. Options go on the command line of
the programs named; "both ends" means the two ends must agree.

- [Packet sizes a path drops](#packet-sizes-a-path-drops)
- [Error correction](#error-correction)
- [Reordering](#reordering)
- [Several routes at once](#several-routes-at-once)
- [A session left for a new one](#a-session-left-for-a-new-one)
- [Measuring as it runs](#measuring-as-it-runs)
- [Pacing (experimental)](#pacing-experimental)
- [Relaying through other hosts](#relaying-through-other-hosts)
- [Several servers](#several-servers)
- [Tuning itself](#tuning-itself)
- [Obfuscation](#obfuscation)
- [The QUIC look](#the-quic-look)
- [The VPN](#the-vpn)
- [Streams](#streams)
- [When UDP does not get through](#when-udp-does-not-get-through)
- [Encryption](#encryption)
- [Building and running](#building-and-running)
- [Code layout](#code-layout)
- [Limitations](#limitations)

## Packet sizes a path drops

*Options: `-window auto|LO-HI|none`, `-policy auto|padup|split`, `-calibrate`, `-pmtu`, `-mtu`.*

Some middleboxes silently drop UDP whose IP total length falls in a fixed
range, which this document calls the **drop window** (a badly-scoped
anti-reflection rule). `ping`, `iperf3` and friends use a fixed packet size
and sail right through; real small and mid-size UDP packets don't.
[qbreak](https://github.com/AFK-in-RL/qbreak) finds that window to the byte.
tsubasa carries traffic across the same path with **no datagram ever landing
in the window**, and it can **find the window itself**, at runtime, without
you running qbreak or hard-coding anything.

### Padding up, or splitting down

The filter keys on the on-wire UDP-payload length. So tsubasa guarantees every
datagram it emits is either **below** the window or **above** it, never inside:

- **Pad up** (default). An in-window datagram is lifted just past the upper edge.
  For the canonical window (IP total `[340,560]` = wire `[312,532]`) the top is
  far below the MTU, so there is always room to pad up, and the cost is at most
  ~220 bytes — usually far less. Padding lives **inside** the AEAD, so the
  middlebox sees only uniform-random bytes of a legal length; it cannot tell
  padding from data, nor where the real data ends.
- **Split down**. If the window instead reaches the MTU (no room to pad up), or
  a datagram is simply too big for the MTU, tsubasa fragments it at the
  application layer into legal-sized chunks and reassembles on the far side.
  (It never relies on IP fragmentation, which such filters also tend to drop.)

`auto` picks pad-up vs split from where the window sits relative to the MTU.
For a single sub-MTU window, pad-up alone is sufficient and is what runs.

The window is given in IP-total-length units (what qbreak headlines); tsubasa
subtracts the 28-byte IP+UDP header internally.

### Finding the window by itself

By default the client doesn't need to be told the window. Each end notices it by
its own traffic: it knows the length of every datagram it sent, and the other end's
reports say how many came and how many bytes in all, so what did not come is known
by its length as well. Where nothing of some length has come for longer than chance
explains, and others have, the client looks closer. Over the encrypted session it
asks the server (via a `PROBEREQ` control frame) to send back `PROBE` datagrams at a
spread of wire sizes; sizes whose probes never arrive are inside the drop window. A
coarse sweep locates the window, then a binary search pins each edge **to the
byte**. The client then shapes its own egress and tells the server to shape the
return path too — so one measurement tunes **both directions**. While there is a
window it re-checks periodically, so if the provider moves it, tsubasa follows.

```
client                                   server
  ──PROBEREQ {320,384,448,512,…}──▶
  ◀──PROBE@320 ✓ ─ (PROBE@384 ✗ dropped) ─ PROBE@512 ✗ ─ PROBE@576 ✓──
  …binary-search the edges…  →  window wire [340,540]
  ──keep out of [340,540]───────▶   (server now pads its egress past 540)
```

A probe that never arrives proves a drop only if its request arrived, and the
path also loses datagrams at random. So every request after the first also asks
for a *canary*, the smallest size already seen to pass: the canary back without
the size under test means that size was dropped, and the verdict is asked for a
second time before it is believed; neither back means the request was lost, and
it is asked again. A run that cannot get its answers changes nothing and is
retried within seconds. Against a synthetic path losing 20 % of everything,
300 runs reported the exact window 290 times and nothing the other ten; before
this, 200 of the 240 that reported had an edge wrong.

On nearly every path there is nothing to find, and no probe is ever sent. (Until
310.34 every session began with a sweep, and made another every five minutes: a
dozen lengths, three datagrams of each, within a millisecond of the handshake. Nothing
else on the Internet does that. With a server of such a release the client still
does.) Turn it off with `-calibrate=false` and pin `-window` manually. This is the main
thing tsubasa does that other UDP tunnels don't: adapt to the path instead of assuming a
fixed packet size.

The same machinery also discovers the **path MTU** (`-pmtu`, on by default), when the
longest datagrams do not arrive: it probes for the largest wire size that does. Oversized datagrams
the path would fragment are dropped by the very same length filters (and never
IP-fragment cleanly), so the largest size whose probes survive is the usable MTU;
tsubasa caps its egress there instead of trusting a static `-mtu`. It only ever
lowers below the configured ceiling, never raises above it.

## Error correction

*Options: `-fec` (both ends), `-fec-gen`, `-fec-min`, `-fec-target`, `-harq`.*

On a lossy link, retransmits cost a round trip you may not have. tsubasa can
instead recover lost datagrams **in place**, with no retransmit, using a
generation-based random linear code over GF(256):

- Datagrams are grouped into generations and sent **verbatim** (the code is
  *systematic* — zero decode cost when nothing is lost).
- A few **repair** symbols per generation let the receiver reconstruct losses,
  including **bursts** (random linear coding recovers far better than naively
  resending), without asking the sender for anything.
- The redundancy is **adaptive**: each side measures the loss on its inbound
  path and tells the peer how much redundancy to add — more only when the line
  is actually bad. It is sized for the **tail**, not the average: the fewest
  repairs per generation that leave at most `-fec-target` (default 0.1 %) of
  datagrams unrecovered, for the generation sizes actually in flight, with the
  loss estimate raised to a one-sided 95 % confidence bound while it rests on
  few samples. This follows the streaming-FEC direction in the recent
  literature (e.g. Tambur, NSDI '23; Tetrys, RFC 9407) rather than fixed block FEC.
- On a path that has **lost nothing for long**, repairs are sent only where
  they cost little (`-fec-min 0`, the default). An end that has had 3001
  packets arrive with none missing (3 / `-fec-target`) says so, and its peer
  does by what it sends: a full stream keeps one
  repair and makes the generation as wide as a flush interval fills, up to
  128 packets, about a hundredth of what it sends; a thin one, of which a
  repair would be a large part, sends none. One packet missing ends either
  within a flush, and a guess that cost something makes the next take twice
  as long to earn. With `-fec-min 1` or more a generation is never sent
  fewer repairs than that. On an
  emulated path of 100 Mbit/s and 120 ms a download with cubic inside ran at
  87 Mbit/s with no loss, and at 83 to 87 losing one packet in 33 000 with no
  segment sent again by the TCP inside, where a repair to every generation
  of sixteen ran at 82.6 and none at all at 71 to 86.
- What **sends little** -- a call, a game: up to 64 kB a second of a session --
  has repairs of its own, sent with each datagram: one that is lost is there when
  its repair is, not when the next has gone. One more goes 25 ms behind, for the line
  that loses everything for a moment. Until the peer has said how many repairs it wants there
  are three; and an end that sees more missing of such a flow than what it asked
  for makes good asks for more at once, where it otherwise counts every two seconds.
  Over an emulated path of 60 ms, 50 datagrams a second there and back, the slowest
  in a hundred were 181 ms late with three packets in ten lost each way, and are on time;
  with everything lost for some 20 ms at a time, a twentieth of the time, the slowest in twenty were
  94 ms late, and are 60. A datagram goes as 5.0 packets with one in ten lost, for 2.8, and as
  one on a path that has lost nothing for long.
- What a generation still lacks after its first-shot repairs is **asked for**
  (`-harq`, on by default with `-fec`): the receiver lists the generations it
  cannot decode, including ones lost whole, and the sender answers with fresh
  repairs for just those, from sources it keeps only as long as an answer can still
  arrive in time (twice the receiver's 400 ms deadline). Each request goes out
  twice and is tried up to three times, and answers are capped at half a repair per
  source sent. Both ends must run it; an end that predates it is never asked.

The arithmetic, a symbol times a coefficient added to another, goes by the
processor's vector instructions where it has them (AVX-512 or AVX2 with
GFNI, AVX2, SSSE3, NEON; a table elsewhere and in builds tagged `purego`);
every kernel gives the same bytes, and `-version` names the one in use. From
AVX2 up the sources are read where they lie, once for up to four symbols. What
is lost is rebuilt by solving for it alone, the packets that arrived taken out
of the repairs first.

Repairs are sized to dodge the same drop window and are kept under the MTU, so
they never fragment. Enable it on **both** ends: `-fec` (tune with `-fec-gen`,
`-fec-min`, `-fec-target`, `-harq`). Measured end-to-end: at 15 % loss each way, FEC carried 100 % of a
240-datagram run through, versus a ~72 % un-protected round-trip.

### What it measured

On the shorter real path, which loses 8–20 % of bare UDP at every size (no
drop window — just an ordinary bad international link), with configs interleaved
so each saw the same stretch of a drifting path: **residual loss went from ~7 %
to ~1 %**, and 800/1200-byte datagrams reached 100 %.

Sizing repairs for the tail was measured with netem in network namespaces, the
two builds interleaved, 200-byte datagrams, after an 8 s warm-up (the first
seconds of a session, before the loss estimate settles, lose more). At 1–12 %
independent loss the residual fell from 0.10–4.2 % to 0.015–0.075 %, inside the
0.1 % target at every level, for 6–30 % more wire bytes; at 8 % loss, 3.1 % →
0.023 % for 321 → 401 bytes per datagram. Bursty loss stays out of reach of
block FEC alone: a Gilbert-Elliott channel losing ~21 % in bursts went from
12–13 % to 3.4–3.8 %. On two real international paths (1000 pps, four
interleaved rounds each, 1.7–5.5 % loss on the wire) the tunnel's residual went
from 1.0–1.9 % to 0.2–1.05 % and from 1.3–3.4 % to 0.3–1.05 %, only 2.5–3.5×
less. Real loss comes in runs — up to six times as often as independent loss
would give, and up to 14 datagrams long — and it varies from second to second;
sizing for independent loss covers neither. So the target holds for independent
loss, not yet on real paths.

Retransmitted repairs close most of what remained on real paths. With one build
and three arms interleaved — FEC alone, HARQ, and HARQ with a looser 1 % first-shot
target — the residual in namespaces went from 0.03–0.05 % to 0 at 3–12 %
independent loss (nine runs), and under Gilbert-Elliott bursts from 1.2 %, 2.6 %
and 3.5 % to 0, 0.009 % and 0.25 %, for wire bytes within 2 % of FEC alone. On
real international paths at 1000 pps the tunnel lost 0.87 % of an echo run with FEC
alone and 0.001 % with HARQ (six rounds), and 0.28 % and 0.011 % on a second path
whose 1-vCPU server lost up to 24 % of its CPU to steal (nine rounds). The price is
lateness: a rebuilt datagram arrives when its fresh repair does, up to a few
hundred milliseconds after its neighbours, and is delivered out of order rather
than dropped. A 1 % first-shot target saved 7–10 % of wire bytes without raising
the residual, but leaned on those late deliveries harder — p99 latency rose from 8
to 22 ms at independent loss, from 42 to 121 ms under the heaviest bursts, and to
767 ms on the stalling server — so the default target stays at 0.1 %.

What that lateness costs a TCP stream inside the tunnel is the question, since TCP
reads reordering as loss. Measured with iperf3 over the tun subnet in namespaces,
it gains: over three interleaved rounds a single stream went from 104 to 116 Mbit/s
at 1 % independent loss, with its retransmits falling from 158 to 5; from 73 to
80 Mbit/s at 3 %; and under 2 %/30 % Gilbert–Elliott bursts from 30 to 74 Mbit/s
with a quarter of the retransmits. The reorder buffer re-inserts a rebuilt datagram
into the gap it was already holding, so the stream sees a delayed segment instead of
a hole, and stops paying for holes it cannot fill. That holds when the repair-rate
controller has converged: over 60 s FEC alone settled at 4–6 repairs per generation
and still moved 28 Mbit/s against HARQ's 71. CPU per delivered bit stayed within
5 % of FEC alone; the cost was 3–4 % more wire bytes per delivered byte over 60 s,
up to 11 % in the shorter bursty runs. Through a middle the two segments repair
independently — a far-segment loss is asked for and answered between middle and
server, and the client never has to ask.

## Reordering

*Option: `-reorder` (on by default).*

A reordering path (common on long international paths) is not lossy, but an inner TCP reads
out-of-order arrivals as loss: it fast-retransmits and collapses its window for
nothing. `-reorder` (on by default) resequences the received inner stream before
handing it up, holding an out-of-order gap briefly (40 ms, above the FEC flush)
for the missing sequence to arrive. A datagram that turns up after its gap was
given up on — one the path held back, or one FEC or HARQ rebuilt once its repair
arrived — is still delivered, once, up to a second late: to the transport inside,
late beats never. It is **receiver-local** — no server change and no negotiation
— and in-order traffic is untouched.

The hold is not free when packets are lost: every packet behind a lost one
waits, at each end, until the gap is given up. Measured in network namespaces
with 40 ms of delay and 11 % independent loss each way (about 20 % of round
trips lost), 200 datagrams a second, two rounds each: the median round trip
through the tunnel was 80.1 ms with `-reorder=false` and 120.5 ms with it (p99
80.2 and 186 ms), against 80.0 ms with no tunnel at all; with `-fec`, which
fills most gaps before the hold runs out, it was 83.2 ms (p99 114 ms). On the
same path without loss every arm measured 80.1 ms. So for real-time UDP on one
path without `-fec`, `-reorder=false` is the better choice; with `-paths`
above 1 the receiver resequences regardless.

## Several routes at once

*Option: `-paths N` on the client.*

Between two hosts there is usually more than one route, and which one a
packet takes is decided by a hash of its addresses and ports: routers spread
flows over parallel links that way. So two sockets of one client, talking to
the same server port, can cross different links -- and those links are not
alike. Measured from one host, sixteen source ports at the same moment: on
the longer of the two real paths they lost between 9 % and 17 % of their
datagrams, no port's losses related to another's; on the shorter between
12 % and 33 %, with three ports at twice the loss of the rest, and round
trips from 53 to 102 ms.

`-paths N` on the client opens N sockets to the server. All are one session:
one handshake, one set of keys, and a number in each packet's header saying
which socket it left by. Each end keeps its own account of every path, from
the other end's reports -- how many of the packets sent on it arrived, and
how long they took -- and sends on the path that loses least and on every
other that is nearly as good and not much slower, in turn. The rest carry a
keepalive some ten times a second while there is traffic, each at times of its
own and none sooner than four datagrams after its last, so that a path that
improves is noticed, and one that stops answering is dropped once more of
its questions go unanswered than chance explains: within a second on a clean
path. With no traffic they carry nothing. One keepalive in ten to twenty seconds,
or in 27 under the QUIC look, goes on the path the server's traffic last came by, so
that what it sends next finds the way open, and all of them are measured again from the
first datagram on.
The session begins on the first path and waits for no other: they are opened
behind it one after another, and each end has a round trip of each before there
is anything to send.
Each end chooses for its own direction: on the shorter path above it was the
way back that lost, so it was the server's choice that mattered.

Over that path, an echo test of 200 datagrams a second, each arm measured in
turn for four rounds:

| | lost | median round trip | wire bytes per application byte |
|---|---|---|---|
| one path | 21.3 % | 123 ms | 1.20 |
| eight paths | 1.6 % | 56 ms | 1.34 |
| one path, `-fec` | 0.067 % | 91 ms | 1.47 |
| eight paths, `-fec` | 0.033 % | 56 ms | 1.61 |

The single path there was one of the poor ones, which is the point: with one
socket, which route you get is luck, and it stays until the socket is closed.
Three quarters of an hour later a new single socket drew a quick route, and
the gap was the ordinary one: 7.2 % lost on one path and 3.4 % on four; with
`-fec`, none of 24 000 on one path and 4 on four, for 1.47 and 1.50 wire bytes.
(Between the two runs a fault in how error correction counted loss over
several paths was found and fixed; the last row of the table predates it,
and its 1.61 would be about 1.5 now.)

The round trips in the table are not the routes' alone. Each is timed by the
sender on its own clock, from send to echo, but the one-path arm lost a fifth
of its datagrams, and every datagram behind a loss waited up to 40 ms at each
end to be put back in order (see *Reordering*): in a controlled test at that
loss, the hold alone took the median from 80 to 120 ms. The 123 ms of one
path is therefore mostly that route's round trip plus the hold; the 56 ms of
eight paths, with little loss to wait for, is close to the quickest of the
routes measured that night (53 ms).

On the longer path the same night, where no path stood out, there was less to
gain and it was gained: one path lost 3.7 %, four 2.2 %, eight 2.0 %, for
1.20, 1.23 and 1.25 wire bytes per application byte. The extra bytes are the
reports and keepalives, a few kilobytes a second for eight paths whatever the
traffic (this run had them four times a second per path; the run on the
shorter path above still had ten); at megabits they vanish.

The server needs no option: it learns a path when a packet arrives on it.
Datagrams that took different paths arrive out of order, so `-paths` turns
resequencing on at the receiver (see above). It goes over UDP, and under TCP
headers with a server newer than 310.34; with `-v` each end logs how its paths
stand.

*Option: `-listen HOST:FIRST-LAST` on the server.*

A server on a range of ports (64 at most) tells its clients so, and each
client keeps, beside the flows that carry its traffic, one more on trial, to a
port drawn from the range; each end moves its traffic to a flow that proves
clearly better for its own direction. The ports matter a second way. A censor
that has judged a flow blocks, for some minutes, everything from the client to
that one port of the server (the client's address, the server's address and
port), and may close a port for good. A session then goes on over the flows
to the other ports, and a new session -- after the server restarted, the
network changed, or the session was left for a new one -- is made on a port
that answers: one whose flow carried the traffic when every flow to the first
had died, or, when a handshake goes unanswered, the server's next port. A port
whose flow died takes no trial while there are ports that have not been seen
to. Fake-TCP takes a range too (`-transport faketcp` or `auto`), and is tried
over it as UDP is.

*Option: `also=` in a node's link, in yamabiko.*

Every flow to one address may wait in the same queue. On a real path each of
twelve flows from a server waited 110 to 570 ms on the way back, and lost
next to nothing, at the point where two networks meet. A server often has a
second way: an IPv6 address, which the networks between carry over links of
their own, or a host near it that forwards a port. A client told of these
holds a flow to each from the start and keeps it measured, and draws its
trials from all of them.

Streams choose among all the flows that have been measured, for each packet (see
*Streams*). What goes as packets keeps to the flows that carry, and another takes
the place of one of them when it loses no more and its slowest packet of the last
second or two is quicker than the other's quickest, by 15 ms. The time is that of
the rate control's cycle, which empties the sender's own queue once: what is left
is others'. Loss and delay are set against each other, a hundredth lost as 15 ms: a
flow that is much quicker may lose a little more, and one that loses less is not
taken if it is longer by more than that is worth. A queue that comes and goes on
both is no reason to move, and neither is what a sender itself loses, or queues,
while it finds a path's rate. In a test where a queue of 150 ms came up on the
first of two addresses, small requests over streams took 61 ms before it, during
it and after it; when streams kept to one path they took 211 for three seconds.

The two ends are in one session throughout, and nothing the traffic belongs to
is interrupted. A way that answers nothing costs a few small packets.

## A session left for a new one

*Option: `-hop DURATION` on a client (`tsubasa-client`, `tsubasa-tun`; `hop`
in yamabiko's config); with a look, on by itself.*

A session is replaced for more reasons than a server that restarted. When the
system says that an address or a route of the machine has changed, a client
asks which local address it would send to the server from, and makes a new
session at once when that is no longer the one its session was made on: with
two links between the ends of an emulated path and the first taken down, the
response under way took 1.6 s, where waiting out five seconds of silence made
it 11.2 s. And with `-hop 10m` a client leaves a session that has carried
something for a new one, at intervals drawn within a third of the one given:
new source ports, a handshake of its own under whatever look is set, new keys
and identifiers. What an observer sees is then a flow of minutes to one port,
not of days. Under a look the interval is 15 minutes unless another is given,
as a browser's connections do not last for days either; without one it is off,
and `-hop 0` turns it off under a look.

A session that is due goes at its next rest, two seconds in which nothing
crosses it, or after as long again if there is none: a flow that stops in the
middle of a download as another goes on with it is a thing to see. The next
large download has to find its speed again. Simulated, it was behind by 0.05 s
over a line of 100 Mbit/s, 0.2 s over four of them, and 0.45 s over 500 Mbit/s
with a round trip of 180 ms.

Under the QUIC look, with a server as new, none of this costs anything as a rule.
Both on another network and at such a rest the session stays, and goes on by new
flows that carry data from their first packet on (*A browser's hours*, below). A
session of its own is made once its keys are a day old, or where no rest came.

Either way the new session serves before the old is let go, and takes the
old one's place at the server on the client's word: the client says on the
new session which one it leaves, with a packet of the old session inside as
proof that it holds the keys of both. The server gives the new session what
was the client's and not the session's -- its inner addresses on a server
of several clients, the upstream socket on a relay (the service behind sees
the source port it knew), the error correction asked for each way -- and
goes on reading what arrives on the old one. Streams go on across it.

Through `tsubasa-tun` on an emulated path of 100 Mbit/s and 120 ms, hopping
every 5 s where one would every few minutes, a download ran at 85 Mbit/s,
as with no hop, and none of 4800 UDP datagrams was lost; with that path
losing 20 % each way, 2 of 19 200 datagrams were lost one way and 1 of
12 800 the other, which is what it loses with no hop.

## Measuring as it runs

*Option: `-report <interval>` on the client.*

The scorecard reads what the session decides by: each path's account (below)
and what each way lost, once a second. The client prints one each interval;
this is of a minute on a line of 230 ms:

```
═══ tsubasa scorecard · ran 1m6s ═══
  path 0*    own 232ms · this end's queue 0s · varies ±1ms · way out at least 0.6 Mbit/s (never full)
             came 0.7 Mbit/s at most in a second (0.5 on average) · went 0.5 (0.3)
             lost before repair: 1.29% of what was sent, 15.22% of what came
  datagrams  2971 received · 506 rebuilt by repair · 0.00% lost after it (17.03% before)
  available  all of 1m6s
  window     none detected
  SCORE      67 / 100
```

Each end's account measures its own sending, so a path's line says what this
end's way out carries -- with the path full, or only "at least" what it was
seen to carry when the sender held back -- and, beside it, what came and went
on the path. Each way's loss is its own: what this end sent, by the peer's
reports, and what came, by this end's count. What repair left lost is counted
against the datagrams the peer sent, which it numbers; streams resend what
they lose. "Available" is the seconds in which something got through: not
those in which the session's every way was asked and did not answer.

The score is of the line, out of a hundred, by the rulers the session chooses
its paths with. A point goes for every 15 ms an answer takes, counted as a
sender counts it, the round trip and four times its variation (RFC 6298); and
a point for every hundredth of what is sent there and back that the line
loses, before repair. Those are the least differences a session goes from one
path to another for. A second in which nothing got through is worth nothing.

| the line | its score |
|---|---|
| 30 ms | 98 |
| 50 ms | 97 |
| 50 ms, but of an evening 120, 20 more or less, and 15 % lost | 72 |
| 150 ms | 90 |
| 180 ms, 8 % lost | 80 |
| 230 ms | 85 |
| 230 ms, 24 % lost | 61 |

How long the way is counts, and lightly, whether the server is far or the way
to it a roundabout one: a tunnel sees the time and not the reason. What the
line carries at most is not in the score: it is known only while the line is
full, and is shown beside it.

The client keeps the score of the last two minutes whether or not it prints
cards, and yamabiko's panel shows it on each server's timetable.

### One account of each path

Each end keeps one account of each path it sends on, and everything it sends
there is entered in it. The peer's reports say what became of it: the
highest packet that arrived on the path, when by the peer's own clock, how
long the peer then waited before reporting, and how many packets and bytes
have arrived in all. From them the account has the round trip, the wait
taken out; the queue on the way out, from arrival time less departure time,
which leaves out the way back; the rate the peer took the bytes at, by the
peer's clock, so that a report slow to come back does not make it lower;
and how many of the packets arrived.

How fast to send is decided once, on that account, by one rate control
(after BBR): the stream layer sends its packets by it, and `-cc` paces
application datagrams by it. A queue on the way back — the other
direction's traffic — lengthens the round trip and slows neither. A
datagram that was not sent because there was something to send, such as a
keepalive, a report with nothing to ride or a stream acknowledgement alone,
takes no room on the path in the account, and how fast such datagrams
arrive is not taken for how fast the path is.

## Pacing (experimental)

*Option: `-cc` (both ends).*

**Off by default.** Without it, what the adapter carries goes on the wire as
it comes, and the congestion control of the applications inside — their
TCP — is what keeps the path from overfilling, by the losses and delays a
full queue makes. With it, application datagrams go at the rate of the
path's account (above), the rate streams go by, and one that would wait
more than 50 ms for its turn is not sent, as a full queue would not take it.

The rate control has to know whether the sender sends all the path takes:
what a sender with less to send measures is how fast it sent, not how fast
the path is. Streams know what waits behind them. Application datagrams
come one at a time with nothing to say what is behind them, so two things
stand for it: the rate has just held one of them back, or they wait in a
queue on the way out. Before the first round trip nothing is assumed
either way.

Measured in network namespaces of one Linux host (60 ms round trip,
100 Mbit/s each way, a queue of 40000 packets, error correction and
obfuscation on), a download through yamabiko the adapter's way read 78.1 to
78.7 Mbit/s without `-cc` and 78.0 to 79.0 with it; small requests made
during it took 0.41 s at the median without `-cc` and 0.17 to 0.20 s with
it, against 0.12 s on the idle path. Through a 60 KB/s loopback bottleneck
that queues up to half a second, offered three to five times its rate, the
round trip held at 110 to 123 ms with `-cc` and 536 ms without. Not yet
measured on a real long path under load, which is why it stays
experimental.

## Relaying through other hosts

*Program: `tsubasa-middle`, with `-next` and `-up-password`; toward the
client side `-listen` and `-transport`, as on `tsubasa-server`; toward the next
hop `-up-transport`, `-paths`, `-keepalive` and `-hop`, as on
`tsubasa-client`.*

A real deployment is often a chain — e.g. a host near the client, one at the
near end of a leased line, and an exit at the far end. `tsubasa-middle` is a
relay that terminates a downstream tsubasa session and, per session, originates an upstream session to the next hop,
splicing the application payloads between them:

```
app ─▶ tsubasa-client ─▶ tsubasa-middle ─▶ tsubasa-middle ─▶ tsubasa-server ─▶ upstream
        (your machine)    (first relay)     (second relay)     (exit)
```

Each segment keeps **its own** window calibration, FEC and congestion control, so
every hop dodges its own drop window and recovers its own loss. Because every
segment is *unreliable* (pace + FEC, never retransmit), nesting them cannot
meltdown the way nested reliable tunnels do — the chain just inherits the slowest
segment's pacing.

A relay is a server to the hop before it and a client of the hop after it: the
server and the client the other programs run, joined by the packets they carry.
So each hop is set for the path it crosses. Toward the client side a relay
listens as `tsubasa-server` does, on one port or a range, over UDP or under TCP
headers (`-transport`). Toward `-next` it does what `tsubasa-client` does:

- it takes several addresses, and goes to the next when the one in use falls
  silent while it is sending and the next answers (`-next a,b`);
- to a next hop that listens on several ports it finds the flows that lose
  least, each way, and it may open several paths (`-paths`);
- it says it is there when it has nothing to send (`-keepalive`, every 15 s),
  so that a chain that sits idle keeps its sessions;
- it goes over to the wire under TCP headers when UDP stops getting through
  (`-up-transport auto`), and leaves a session for a fresh one after a while
  (`-hop`).

What a client sends before the relay's next hop has answered waits for the
answer, some hundreds of datagrams at most.

Crucially the chain is **link-aware**: each node measures its upstream segment,
and says how it and the segments beyond it are doing when the node below asks.
The origin asks while its scorecard or its panel is being looked at, and each
relay asks the next when it is asked itself, so a chain nobody is looking at
sends nothing about itself. The origin assembles a per-hop picture and folds it
into the scorecard:

```
  chain      3 hops (client outward)
    hop1     minRTT 12ms · loss 0.01% · bw 95.0 Mbit/s · IP-total [340,560]
    hop2     minRTT 41ms · loss 0.80% · bw 92.4 Mbit/s · IP-total [360,520]
    hop3     minRTT 88ms · loss 3.10% · bw 88.0 Mbit/s · IP-total [340,560]
```

So from the origin you can see which hop is the weak link — including the window
each hop discovered. Segments may use different PSKs (`-up-password` /
`TSUBASA_UP_PASSWORD` on a middle) so each link is independently keyed.

### A session of the two ends' own, carried by the chain

*Options: `-via` and `-via-password` on a `tsubasa-tun` client, or `via=` in a
node's link in yamabiko; `-carry-listen` and `-carry-password` on a
`tsubasa-tun` server.*

A chain as above seals each hop with that hop's keys. A relay therefore opens
what it carries, the server at the end is given the last relay's password and
not each client's, and streams, which belong to a client and its server, stop
at the first relay.

With `-via` the client and the server keep a session of their own, and the
chain carries that session's datagrams as it carries any application's:

```
tsubasa-tun client ══ its session with the server, under its own password ══ tsubasa-tun server
        │                                                                        ▲
        └─▶ first relay ─▶ … ─▶ last relay ─▶ the server's -carry-listen ────────┘
             each hop under the chain's password, with its own error correction, sizes and look
```

- **The relays carry bytes they cannot read**, and none of them holds a key
  the server takes: the server knows such a client by its own password, and
  what it allows a password (`-peers`, the inner addresses) holds through the
  chain. The chain has a password of its own (`-via-password`,
  `-carry-password`), which the server refuses to share with its clients'.
- **Streams go end to end.** The server opens the connections, and the
  stream layer measures the whole path, as without a chain.
- **What the path needs is each hop's.** The session inside sets no error
  correction, no sizes to keep clear of, no look and no pacing of its own:
  what is given for those on the client is for its hop to the first relay.
- **A channel is two bytes.** Each datagram of a carried session goes behind
  the number of its channel: the client takes a new one for each handshake,
  as it would a new source port, and nothing opens or closes one, so nothing
  of it can be lost. With the session's own 35 bytes that is 37 bytes less
  for each packet than over a single hop, and the TUN of a `-via` client is
  set for it unless `-tun-mtu` says otherwise: 1343 at the default `-mtu`,
  less with a smaller one. Each end sizes what it sends by its own hop's
  `-mtu`; a hop further on with a smaller one splits what does not fit.
- **Stream packets go bare.** The stream layer repairs and orders its own
  packets, so a session sends them outside the link's error correction, and
  a carried session asks the same of every hop: such a packet is passed on
  as it came, where every other is repaired and put in order by each hop. A
  hop that repaired them would spend on them twice, and one that put them in
  order would hold back what came after each lost one. A relay of a build
  before this takes them as datagrams.

In an emulated chain of two hops, each of 50 Mbit/s and 40 ms round trip, a
download of 24 MB as a stream of a carried session, against the same session
straight over one path with the two hops' delay and loss (Mbit/s; one or two
runs each, on one machine that ran every end;
`CARRIED_GRID=1 go test ./relay -run TestCarriedGrid -v` runs it):

| loss on each hop | straight | carried, stream packets as any payload | carried, stream packets bare |
|---|---|---|---|
| 0 % | 41 | 35 | 41 to 43 |
| 5 % | 37 | 30 | 37 |
| 10 % | 33 | 23 to 26 | 33 |
| 20 % | 25 | 21 to 22 | 19 to 25 |

Over real paths, with yamabiko in adapter mode in a network namespace on one
host, a relay 160 ms round trip from it and the server back on the first
host (each request about 320 ms round trip), one run each: a
download carried this way ran at 45.2 Mbit/s and a 64 kB response took
328 ms, about one round trip; through the same relay with the session cut
there, as a chain was before, 27.1 Mbit/s and 1464 ms.

## Several servers

*Option: `-server a,b,…` on the client.*

A client may be given several server addresses (comma-separated `-server`, e.g.
one that reaches the exit over a leased line and one over the public internet).
It uses one at a time, and finds out that it no longer answers by asking: a
report of what arrived that is a round trip late, past the interval the client
asked for reports at, is followed by keepalives that ask for an answer at
once, and once more go unanswered in a row than
chance would leave so less than once in a million -- by what the path has lost
each way -- every way to the server is taken for gone. The client then asks
that server for a new session and, if it was sending, the next server too. It
goes to the next only when the next answers and its own has not made a session
in as long as that took the last time and a round trip more, and stays where
it was when the silent session answers again
meanwhile: a line that carried nothing for a moment answers all of them once
it carries again, and the client keeps its server, its exit, and the
connections that leave by it. A single end-to-end flow can't split its bytes
across two egress IPs, so this buys **resilience** (survive a dead path), not
aggregate bandwidth.
Spreading one session over several routes to the same server is what `-paths`
does (above).

## Tuning itself

*Option: `-autotune <interval>` on the client.*

Which of the obfuscation's two prefixes a path treats better is hard to guess
ahead of time, and costs nothing to try: both are the same length and the peer
reads either. `-autotune <interval>` has the client send with each for a few
seconds, count what of it arrived, and keep the one it is set to unless the
other clearly loses less, by the rule a session chooses among its paths by.

It then holds the choice until the interval elapses — or until what it sends
is lost clearly more than when it chose, which it looks at every half minute.

Nothing else is tried this way. The repairs asked of the peer follow the loss
that is counted, all the time. (The tuner once tried a floor of three repairs
to a generation beside the usual one: with it a download was a few per cent
slower and no response quicker.)

## Obfuscation

*Options: `-obfs` (the client), `-obfs-prefix none|tls`. The server answers each client in what that client wears.*

By default the tsubasa wire is recognisable: the AEAD leaves a session id and a
monotonically-increasing counter in cleartext at the front of every datagram — a
fixed-position, incrementing fingerprint. `-obfs` hides them, so no two packets
share static bytes, and only a peer holding the password can un-obfuscate (an active
prober that injects or replays traffic gets nothing recognisable back). A packet is
encrypted already behind its header, and looks as random there as it can: so the
header alone is XORed with a keystream of the password's, whose nonce is the first
encrypted bytes themselves. Nothing is added for it, and nothing encrypted twice.
The datagrams of a handshake go under a keystream whole, behind a nonce of their own,
17 bytes longer, and so does every datagram of a session with an end older than
312.25.

A bare keystream XOR is uniformly random from the first byte, and some paths treat
traffic with no recognisable header differently from the rest. `-obfs-prefix tls`
makes each datagram begin like a TLS application-data record (`\x17\x03\x03` +
length) instead.

The prefix is **adaptive**. The receiver reads a datagram with it or without,
whatever its own is, so the sender can switch at any time and says nothing of it; the
five bytes it takes are counted in the sizes the path lets through. Under `-autotune`
the client treats the prefix as a tuning dimension and lets the path decide: where one
shaping loses more, the tuner switches to the other.

**Only the password has to match across ends.** Whether to obfuscate, or to
wear a look instead (below), is the client's to say. The server finds out from
what arrives: under the right password and wrapping, the first four bytes
inside a datagram name one of its sessions, or are the zeros a handshake
begins with. It answers in the same, and serves clients in different ones at
once on one port. While all its sessions wear one thing it reads every datagram
as that and tries nothing. (A server older than 312.25 has to be given `-obfs`
or `-look quic` as its clients have it, and serves no others.) Each end's
`-obfs-prefix` shapes its own egress: leave it to `-autotune`, or pin it. A
client that runs the wire without any of it, to anywhere but its own machine,
says so in a warning when it starts.

What obfuscation hides is the bytes; what it cannot hide is lengths and timing,
so tsubasa avoids making those regular where it can. The two handshake
datagrams and the post-quantum exchange's are each of a length drawn from 128
to 280 bytes, the exchange sends a drawn number of spare pieces, and keepalives come
at intervals drawn within 30 % of the configured one, on one flow. What only a tunnel
does, and does each time, tells more than what does not look quite like a browser's:
the sizes of the path are found out by the traffic itself, flows at rest do not speak
together, and a repair of a stream's packets is as long as they are. What is left is
the shape of a session's first round trips --
about fifty short datagrams within a round trip of the first -- and the volume
and timing of what the tunnel carries.

## The QUIC look

*Options: `-look quic`, `-look-name NAME` (the client). A server needs none; `-look-site HOST:PORT` gives it a site of its own. In yamabiko: `look`, `look-name`; in a share link, `look=quic&sni=NAME`.*

Obfuscation makes the wire look like nothing. The QUIC look makes it look like
the commonest thing on UDP port 443: a browser opening an HTTP/3 connection to
a site. It stands in the obfuscation's place (a tunnel has one or the other),
and it is for the UDP transport.

**The handshake.** The client's first flight is a browser's, byte for byte in
its shape: a TLS ClientHello taken from a capture of Chrome, in QUIC Initial
packets, two datagrams of 1250 bytes, asking for the site named by
`-look-name`. Two of its fields are large and random-looking in a browser too,
and those carry tsubasa's handshake: the post-quantum key share holds the
client's X25519 and ML-KEM-768 keys, and the placeholder a browser sends for
Encrypted Client Hello holds the part sealed under the password. The server
answers with a ServerHello carrying its keys and one more packet carrying its
sealed part, among packets of the number, the kinds and the sizes that the
site itself was seen to answer with, and the client ends the handshake as a
browser does.

Because the ML-KEM key crosses in the first flight, the session has its
post-quantum keys **after one round trip**. Without the look they take a
second (the handshake, then the exchange of some fifty datagrams). On a path
of 213 ms that was 214 ms against 428 ms before the first data packet.

**Over loss.** The flight is four datagrams where the plain handshake is two,
and all four must arrive. It is carried the way QUIC carries a handshake over
loss, which is also what it looks like: a client that is not answered in
300 ms sends its flight again, then waits twice as long each time; a server
that sees a flight again sends its answer again; each end takes the datagrams
in any order. In tests at 20 % loss a handshake took 1.9 flights on average
and at most 6; at 40 %, 3.5 and at most 11. On a real path of 220 ms that was
losing 1 to 14 % of datagrams, 200 of 200 handshakes completed, the median in
227 ms (the plain handshake's was 223 ms) and the slowest in 1.1 s.

**What follows it.** A browser then says how it is set, in 73 bytes, the site
answers with tickets for the next time, some hundreds of bytes and as many to
everyone, and the browser confirms them. What the two ends of a session have to tell
each other -- how repairs are wanted, how often reports, which ports there are -- goes
in these three datagrams. After that an end speaks when there is traffic, or after 27
seconds without any to keep the way open, as a browser does that waits for an answer: not
some time after each exchange, and not to a client that has left. Each further route of a
session (`-paths`) opens the same way.

**A browser's hours.** A browser keeps a connection for as long as it waits for something
there, and no longer. Of 158 connections of Chrome's to HTTP/3 sites 135 ended 29 seconds
after their last packet, without a word; the rest had a request open, and said something
every 27 seconds. When it came to a site again it opened another, offered the ticket the
site had given it, and sent its request behind the hello, before any answer.

With both ends new, yamabiko's sessions do the same (`streams.tcp`, as it is unless
set). The session itself stays at both ends, with its keys and all that was measured of
its paths; its flows end with nothing open in it for 29 seconds, and what is asked for
next opens another, from a new port, with the request behind the hello. That costs no round
trip: 20 kB asked for after 35 seconds of silence, over 80 ms there and back with 1 %
lost, took 83 to 92 ms, as where the flow was kept up. A page after a rest of more than two minutes
is there sooner than it was, as a page after a short one: the stream connection that ends
with a long rest hands what it found out of the paths to the next. A server gives a
session up after a day, or sooner when memory is short; the client learns that with
the answer to its hello, makes another, and sends again what was on its way.

Other clients (`tsubasa-client`, `tsubasa-tun`, `tsubasa-middle`) carry for programs they know nothing
of, so they cannot tell when nothing is open, and speak every 27 seconds. So do all clients
of a server with `-client-to-client`: another may have something for them at any time.

**Data.** Every packet after the handshake has the form of a QUIC
short-header packet: one byte, a connection ID in the client's direction, and
then bytes that look random. The connection ID is constant along one route of
a session, as a connection's is, and differs between the routes of one
session, so two routes cannot be tied together by it. This costs 9 bytes a
packet from the client and 1 from the server, where the obfuscation's TLS prefix
costs five each way, and calibration, error correction, several routes and roaming
work under it as before.

**To anyone else, the server is the site.** Which site, the server reads in its
clients' handshakes: a stranger is carried to the site it asks for, at port
443, if a client that is there asks for it too, and otherwise to the one the
longest-standing client asks for. So setting the site at the client is all
there is to do, and clients may each have their own. Until a client has asked
for one, after a start, a stranger gets no answer, as from a server without a
look. A name with no address on the internet is not followed: a client could
otherwise show strangers what is on the server's own network.
`-look-site` fixes the site instead, whatever clients ask for. A first flight that is not a
handshake under one of the server's passwords -- a browser's, a scanner's, a
recorded flight played again -- is carried to that site and the site's answers
are carried back, so whoever sent it completes a handshake with the site and
is shown the site's certificate. Fetching a 94 kB page that way with an
HTTP/3 client, over the real path, completed 20 times of 20, in 1.3 s on
average. Like a QUIC server, the tsubasa server sends an address it has not
validated at most three times what that address sent, so it is no better an
amplifier than the site itself.

Choose a site that the server reaches quickly, that serves HTTP/3, and that a
client on your network might plausibly ask this server's address for; best one
that takes a request behind the hello of a browser that has been there. Of 25
names tried 14 do, www.google.com, www.youtube.com, www.facebook.com, discord.com,
www.fastly.com and developer.mozilla.org among them. The others take a browser's
ticket and have it wait for their answer, www.cloudflare.com, medium.com and
www.bing.com among them: in their names what goes behind the hello is unlike a
browser. The
server asks the site what its answers look like, has its own follow them, and
says in its log (`-v`) when a site will not do. The name is visible to anyone
on the path, exactly as a browser's is.

What the look does not do is listed under [Limitations](#limitations).

## The VPN

*Program: `tsubasa-tun`, with `-mode`, `-tun-addr`, `-gateway`, `-routes`, `-multi`, `-peers`, `-client-to-client`.*

The relays above carry UDP between two ports. `tsubasa-tun` instead attaches a
TUN device at each end and carries **whole IP packets** — TCP, UDP, ICMP — over
the same tsubasa wire, turning it into a point-to-point VPN. Linux uses
`/dev/net/tun`, FreeBSD tun(4), Windows Wintun (Administrator privileges
and `wintun.dll` are required), and macOS utun, as a client only: its device
and its routes are tested on a Mac, and `tsubasa-tun` itself has not been
run on one. Other platforms build an unsupported stub.

Tunnelling TCP over a UDP transport is usually a trap (the "TCP-over-TCP
meltdown": two reliable layers fighting over retransmits). tsubasa avoids it
precisely *because it is unreliable* — it never retransmits, so the inner TCP
owns reliability end-to-end exactly as it would on bare IP. And FEC turns the
usual weakness of a lossy path into a strength: by masking loss it keeps the
inner TCP's congestion window open (the Mathis bound is brutal — throughput falls
with the square root of loss), so a tunnelled TCP flow on a lossy international
path can run several times faster than the same flow run natively. Measured on
the shorter real path, FEC lifted a tunnelled TCP transfer roughly 9× (≈11 → 105
Mbit/s).

`-gateway` on a Linux or FreeBSD server makes it a full internet gateway: it
enables IP forwarding and NATs the tunnel subnet out the box's WAN interface
(with nft or iptables on Linux, a pf anchor on FreeBSD; the FreeBSD side was
tried in a virtual machine, not on a server on the internet). `-routes
a.b.c.d/n,…` on the client routes those CIDRs through the tunnel (`0.0.0.0/0`
for everything, pinning each server IP via the old default route first so the
wire packets don't loop). Both the server's NAT/forwarding and the client's
routes are recorded and **auto-reverted on exit** — the box's networking changes
only for the process lifetime. The built-in gateway setup is not available on
Windows; use a Linux landing or configure Windows forwarding/NAT separately.

```sh
# landing (becomes the internet egress; -streams is for yamabiko clients, whose TCP then goes as streams)
TSUBASA_PASSWORD=… tsubasa-tun -mode server -tun-addr 10.9.0.1/24 -gateway -streams -multi
# origin (routes its traffic out the landing)
TSUBASA_PASSWORD=… tsubasa-tun -mode client -tun-addr 10.9.0.2/24 \
    -server landing.example:15300 -routes 0.0.0.0/0 -obfs
```

**Several clients.** `-multi` serves many clients over the one TUN, routing each
reply by its inner destination address. With one shared password that is only
safe among clients that trust each other: the server cannot tell them apart, so
a client that sends a single packet from another's inner address receives that
client's replies from then on. `-peers FILE` closes this: the file gives each
client a password of its own and the inner addresses it may send from
(`deploy/peers.toml.example`), the server learns from the handshake which client
it is talking to, and it takes packets from a client only from its own
addresses and from nobody else from them. Clients change nothing but their
password. The shared password may then be left out, and only the listed clients
are served; given as well, it keeps working for addresses nobody is bound to.
Checked with real TUN devices in network namespaces: under a shared password
the second client connected from the first one's address and the first one's
connections timed out from then on; under `-peers` the attempt failed, the
first client was undisturbed, and the server logged who had tried which
address. Up to 64 clients. A datagram from an address the server has no
session with has to be tried under every key -- about 0.7 us a key on a
desktop core, 46 us for 64 keys; with `-obfs`, about 0.1 us a key -- and anyone
can send those, so the time such trials may take is capped at a tenth of each
second: past that, datagrams that would need one are dropped untried until the
budget refills, and a client that returns from an address the server knows it
by -- from any port of it, as each new session comes from a socket of its own --
is tried under its own key first and served regardless. Under such a flood a client connecting from a new address may
need several tries; sessions that are up are not touched.

A client that only opens connections through the server, and sends nothing
as packets of the tunnel -- yamabiko's proxy, an application of its own -- has
no inner address. The file says so for it, `ips = "none"`, rather than leaving
it out: its packets are then refused, from any address, and it is served
streams alone, which the server must take (`-streams`).

**Changing clients while the server runs.** `-control 127.0.0.1:PORT` (or
`unix:PATH`, whose file mode says who may use it; no other address is taken)
serves a small HTTP interface beside the tunnel, for a program that manages
the clients:

- `POST /v1/reload` reads the `-peers` file again, as SIGHUP does. A client
  that stayed as it was keeps its sessions; one removed, given `refuse`, or
  given another password or other addresses has its sessions closed, with
  what the server had opened for them, at once, and its handshakes go
  unanswered as a wrong password's do. The answer names the clients added,
  changed and removed, the sessions closed, and the counts of those removed.
  A file that does not parse changes nothing, and the answer says where.
  Only a password the file did not have before costs a derivation (below).
- `GET /v1/users`: each client's sessions and connections open now, and the
  bytes of the tunnel its sessions received from it and sent to it since it
  was added -- what crossed the network, but for a few bytes of wrapping a
  datagram. They only grow; a client whose password changed goes on with its
  counts.
- `GET /v1/flows`: each connection the server opened for a client, with the
  client's name, `tcp` or `udp`, where the client asked to go, and its bytes.

The file stays the record: the server keeps no copy, and after a restart
reads it as it stands. To change it, write it anew to a temporary file and
rename that over it, then ask. A key given up keeps its place, empty, until
the server is started again, so that nothing in the middle of a handshake is
taken for another's. Within `/v1` fields are only added, never removed or
given another meaning.

Clients of one server are kept apart unless the server says otherwise: a
packet from one for an address another holds is dropped, and a stream to such
an address refused. With `-client-to-client` the server hands the packet to
that client itself, without the system's forwarding, so it works on every
system and without `-gateway`, and for clients that came by any transport or
through a chain of relays; what a password may send from still holds. Only
packets addressed to one client go this way: nothing is sent to all of them.

The tunnel carries IPv6 beside IPv4: a second address after a comma
(`-tun-addr 10.9.0.2/24,fd09::2/64`, a network of the same kind at both ends)
gives the TUN an IPv6 address, and `-routes` takes IPv6 networks, `::/0` among
them. That has run on Linux, FreeBSD and Windows; on macOS the address and
the routes have passed their test on a Mac. `-gateway` (Linux, FreeBSD) forwards and masquerades the
IPv6 network too. A Linux
host that forwards IPv6 stops taking router advertisements, which may be
where the server's own IPv6 route comes from; the gateway keeps them coming
on the interface of that route, and on exit puts that and forwarding back as
it found them. A server with no IPv6 route out says so, and the tunnel's
IPv6 then ends at it.

All the transport features compose: the VPN still dodges the window, calibrates,
recovers loss with FEC, paces with `-cc`, and (with `-obfs`) obfuscates.

## Streams

*Options: `-streams`, `-tail-repair`, `-max-rate` and `-conn-window` on a
`tsubasa-tun` server; `[streams]`, `max-rate` and `conn-window` in
yamabiko's config.*

Everything above carries packets and leaves reliability to what is inside
them. For a TCP connection that makes two layers doing parts of one job: the
tunnel rebuilds what it can, and the TCP inside still finds its own losses
over the whole round trip, with a congestion controller that takes every loss
it sees for congestion.

With `-streams` on the server, a client that has a TCP/IP stack of its own
ends each TCP connection where it begins, carries its bytes across the tunnel
as a reliable stream, and the server opens the connection to the destination,
resolving the name itself. yamabiko is such a client, in both of its modes;
`tsubasa-tun` as a client is not, and goes on carrying packets. One layer
makes the bytes arrive whole, and it is the one that measures the path:

- **Nothing is sent a second time.** The packets of a connection go out in
  stripes, each as many packets as a round trip holds (64 at least, 256 at
  most), and a stripe is whole at the far end once it holds any of its pieces
  to the count of its packets: the packets themselves, or repair symbols,
  random linear combinations of them, each as good as any other. A lost
  packet is not asked for by name; the stripe is short, and the sender tops
  it up. A packet sent again is lost as often as it was the first time, and
  a stream is read in order, so the far end waits behind the unluckiest of
  them: 1.0.0-rc.2.5, which sent lost packets again, read 33 and 43 Mbit/s
  of 100 at three packets lost in ten on the README's emulated path, and
  1.0.0-rc.3 reads 83.
- **A repair is as long as the packets it is of**, and one makes up for one. The
  packets leave room for its header, some 17 bytes, where a path loses more than
  one in two hundred and is known to let packets of that length through. Elsewhere
  each packet is coded as two halves, and it takes two repairs of half the length:
  they need no room, and get through where what they repair does not.
- **Repairs go ahead of loss** (`-tail-repair`, on by default): behind each
  stripe, as many as the measured loss will take of it. When the sender
  falls silent, or has less to send than the path carries, it sends enough
  to make the stripe sure, since they go in place of nothing and a loss
  there would cost the far end a round trip of waiting. Off, repairs go only
  for what has been found lost. The loss they are sized by is the share of
  about the last 512 packets, started again from the last 64 when the share
  makes their count less likely than one in two thousand: a path that
  begins or stops losing is followed within 64 packets, and one that loses
  at random keeps its share.
- **Whoever has sent least lately goes first.** Of the streams with something
  to send, the next packet is the one's that has sent the fewest bytes, a
  count halved for each round trip gone by. A page asked for beside downloads
  waits behind none of them; the downloads, which have all sent as much, go
  evenly; and nobody has to say which is which. (Counted without the halving, a
  connection that had brought 60 MB of pages waited 82 seconds for sixteen new
  downloads to come level with it.)
- **What goes ahead of a download has stripes of its own.** In one with the
  download's packets, a page that lost one waited for the last of 256, and for as
  many repairs as all of them had lost: of 100 kB, over a path that loses a sixth in
  spells, half the pages took 264 ms for 179, and one in ten 433 for 259. A page's
  stripe closes when there is no more of it, or after an eighth of a round trip, and
  is made certain of at once. That costs about as much again, so it is for what
  somebody waits for: no more than a round trip's worth since the far end last said
  something on the stream, or less than a sixteenth of the path all the time. A
  stream that a site feeds slowly and without end goes with the download, and what
  it shares a stripe with is made sure of. (Between ends that both know stripes of
  datagrams, below, whose kind these are: the far end takes two open at a time on a
  path, one of each kind.)
- **The receiver says how its account stands, not what arrived.** A report
  gives how far the packet numbers that reached it go and what it holds of
  each stripe it does not know to be whole. It is no list of packets, it is
  not itself acknowledged, and one that is lost took nothing with it that
  the next does not say. The rate, the round trip, the loss and what is
  still on its way are the path's account's (above), which counts every
  datagram on the path; the tunnel's report of it goes with the stream
  layer's own. How long a packet out of order is waited for before it counts as lost
  is the receiver's to measure, from how late such packets have lately
  been: packets that took ways of different delay arrive out of order by
  the difference, whatever the rate.
- **It paces by the rate the path was measured to deliver, does not take
  loss alone for congestion, and is slowed by a queue on the way out only.**
  An upload made while a download comes the other way goes at the path's
  rate. Cruising, it keeps on the way out as much queue as its own pacing
  leaves between its packets, a couple of milliseconds, so that the path
  never waits for it. A longer one, which a probe leaves or somebody else's burst,
  drains: what is sent is held 1.2 % under what the path was measured to deliver. And a
  round trip no longer than the shortest by more
  than that keeps the shortest valid, so the path is emptied to measure it
  again only when such round trips stop coming. On a path that loses a share of its
  packets at random it sends that much more than its estimate, so that the
  estimate arrives. Loss that rises with the rate is a limiter's, and is
  not made up for: a stream compares what becomes of what it sends below
  its rate, at it and above it, and where the extra does not arrive it
  comes down to what the path delivered, and tries above again less often
  each time that fails. A start that ended below a path losing much at
  random -- nothing made up for yet, what arrived grew too slowly to say the
  path was not full -- learns while draining what the path loses below its
  rate, and starts again with that made up for, unless the start lost
  markedly more: then it was past a limiter.
- **What follows a rest goes as fast as the last like it came through.** A page
  or an answer is over before the path could be measured by it as by a download.
  But it shows how it fared: the first goes within a quarter of a round trip,
  each after it three times as fast, until one arrives slower than it went, for
  its packets queued or were dropped. The next go at the speed it came through
  at, and every so often, rarer each time that fails, a quarter faster. Loss
  alone does not say that it was too fast: a path that loses in spells takes its
  share of any burst. What is too fast is lost every time, and more of it than of
  a slower one. The repairs behind the end of such a burst are for the worst that
  any of the last sixteen met with.
- **A round trip that gets longer is asked about at once.** A sender lets
  there be as much under way as the path holds by its shortest round trip,
  and as much again for a queue. A round trip longer than that allows for is
  either the sender's own queue, or the path has become longer: by its route,
  or by what others have waiting on it. The sender lets what it has under way
  run down for one round trip, and what the round trip is then is the path's.
  What others have waiting is gone along with, once; the sender's own queue
  may be as long as the path was with nothing of its own on it. A start that
  leaves a queue as long asks too, when it has emptied its own: those that
  share a line ask together, and see it empty. (Asked every
  ten seconds, a download of 90 Mbit/s whose round trip went from 60 to
  210 ms was at one some seconds later: the window, half of what the path
  then held, let less through, and was set by what came through.)
- **Senders that share a line each come down by what they are all over it.**
  A queue that grows by a tenth over the packets of one round, and all
  through it, says that a tenth more comes in than the line passes: each
  takes a tenth off its rate. One that shrinks all through a round leaves
  room, and is probed into at once. A probe above the rate that brought all
  it sent more is followed by one that goes twice as far above; after one
  that did not the sender goes as far below its rate, for as long as it takes
  to be rid of what the probe left in the queue.
- A path it has used before is taken up again at the rate it had, also by a
  client that comes back from another address of the same network.
- **A stream's window follows its reader.** How far ahead of its reader a
  stream lets the far end send is four times what the reader takes in a
  round trip, a first flight at least and half the connection's window at
  most (it begins with a quarter); a reader kept waiting by a hole in what
  arrived counts as keeping up; the connection's, for all its streams
  together, is 64 MB at a server and 32 MB at yamabiko (`-conn-window`,
  `conn-window`), or a quarter of the memory it is to keep within where that
  is less, as on a phone. A reader that takes all that arrives is sent to as
  fast as the path carries; one that stops is owed no more than it was
  taking. What a stream was let send cannot be taken back, so a sender uses
  it a piece at a time: each time the far end speaks of a stream, which it
  does as its reader reads, the stream may be sent a quarter of what the
  other streams leave of the connection's window, and no more until it
  speaks again. Streams nobody reads, opened so or paused, take a quarter of
  what is left each, and however many there are the rest are still sent to;
  four used to take all of it. An end set to other windows tells its peer,
  which sends by them.
- Given the speed a host's port is sold at (`-max-rate 100M` on the server,
  shared by its clients; yamabiko's `max-rate` for uploads), it never
  sends above it, counted on the wire with IP and UDP headers. Below it the
  rate is found as before; above it a port's limit drops what it cannot
  pass, and looking there costs repairs.

A stream's request travels with its opening, so a small request takes one
round trip where a TCP connection inside the tunnel takes two.

On the emulated path of the README's table (100 Mbit/s, 120 ms, random loss
each way), a download as a stream read 89.5 Mbit/s with no loss and 88.2,
86.5, 86.6, 84.8, 83.0 and 81.7 at 1, 5, 10, 20, 30 and 40 % lost, for 1.05
to 1.96 bytes on the wire for each one read, and a 64 kB response took 127
to 134 ms at every one of them: one run of 1.0.0-rc.3, which
`tools/lossbench/lossbench.sh` repeats.

Against the same server without `-streams`, measured in network namespaces
through yamabiko's adapter with error correction on in both arms (on
1.0.0-rc.2, which still sent lost packets again):

| emulated path, each way | TCP carried as | download | small request | 64 kB response |
|---|---|---|---|---|
| 115 ms, 7.5 % loss, 40 Mbit/s | packets | 9.9–10.9 Mbit/s | 470 ms | 955 ms |
| | streams | 30.6–33.1 Mbit/s | 231 ms | 246 ms |
| 35 ms, 3 % loss, 100 Mbit/s | packets | 15.2 Mbit/s | 143 ms | 294 ms |
| | streams | 89.1 Mbit/s | 71 ms | 77 ms |

On a real path of the longer kind, one night, the median of three 10 MB
downloads was 31.8 Mbit/s as streams and 16.5 Mbit/s as packets, measured a
minute apart (1.0.0-rc.2 again). On two real paths with 1.0.0-rc.3, one flow
each: 85 to 88 Mbit/s over a path of some 95 that lost nothing of its own,
and 8.6 to 9.2 Mbit/s into hosts whose limiters pass some 9.

**Browsers use TCP for what they would use HTTP/3 for.** HTTP/3 is UDP, and goes
through the tunnel as packets: the site's rate control then works against the
whole way and what is lost on it, which is what streams are there to end. So
where TCP goes as streams, yamabiko's adapter answers the first datagram of a
QUIC connection to port 443 as a site without a version that its client speaks
does (Version Negotiation, RFC 9000). The client has to give up at once, and a
browser takes TCP, without the 300 ms it would wait for an answer that does not
come. Chrome over a real path of 100 to 200 ms, to two sites, six rounds by
turns, medians:

| | HTTP/3 as packets | as datagrams on streams | TCP as streams |
|---|---|---|---|
| 100 KB, less the round trip | 56 and 132 ms | 43 and 122 ms | 18 and 80 ms |
| a download of 25 MB | 65 Mbit/s | 43 Mbit/s | 112 Mbit/s |

A request of 1 KB takes as long by each. Eight sites' pages, opened again by a
browser that remembers them, were there a fifth sooner with HTTP/3 turned down
(first content 22 %, all loaded 21 %; seven rounds, every one of them so,
p = 0.016). `streams.http3 = true` lets it through, for a program that has
nothing else to fall back on.

**UDP stays in packets unless you say otherwise.** yamabiko can send UDP
flows as datagrams on the stream connection (`streams.udp = true`). Where both
ends are of a build after 310.34, datagrams go in stripes of their own there:

- A stripe of datagrams is open for 8 ms at most, and closes at once when the
  next is not to be expected in that time. A game's datagram, one every
  16 ms, has its repairs right behind it.
- The repairs are sized by how likely a path is to lose the next packet once
  it has lost one. Real paths lose in spells: on one that lost 2 % in all,
  of the packets a millisecond after a lost one 32 to 44 % were lost too.
  Sized by the 2 %, the repairs were lost with what they were for.
- What the repairs fall short by is asked for again, for a second; after that
  it is given up.
- Datagrams go before a download and are not held to the window it has
  filled. The repairs of small ones travel in the download's packets.

Sixty datagrams of 100 bytes a second each way, as packets with error
correction and as datagrams on a stream, at once over the same real path;
only the way back lost anything:

| path | lost by the path | carried as | never arrived | late by 50 ms or more | slowest 1 %, later than the path by |
|---|---|---|---|---|---|
| 55 ms | 20.9 % | packets | 0.63 % | 2.0 % | 108 ms |
| | | datagrams on a stream | none | 1.9 % | 72 ms |
| 220 ms | 13.8 % | packets | 0.03 % | 0.13 % | 22 ms |
| | | datagrams on a stream | none | 0.15 % | 3 ms |
| 245 ms | 17.7 % | packets | 0.03 % | 0.67 % | 24 ms |
| | | datagrams on a stream | none | 0.12 % | 3 ms |

(32,130 datagrams each way on the first two and 10,710 on the third.) It costs
1.2 to 2.3 times the bytes that error correction in packets does for such a
flow, and up to 60 % more where a fast UDP flow meets spells of loss. A
download beside it keeps its rate, within 3 %. With an end of an older build a
datagram that is lost has only the repairs of the stripe it was in and is not
asked for again: 2 to 9 % of a game's datagrams were lost for good where the
loss came in runs, so leave it off there. It is off by default.

**With several paths, streams go by all that add something.** Each path has an
account of its own: its round trip, the queue on it, the rate it carries, what
is on its way there. What there is to send waits in one line, what somebody
waits for first and downloads last, and belongs to no path until the moment it
can go. Then the question is on which path it would be there soonest.

- **What is there at once** -- a request, an answer, the repairs of what was
  lost -- goes on the one that brings all of it soonest. So a small request
  passes a download that fills one path on another that is empty. (On one path
  it passes the repairs of the download, as it does the download: where one
  packet in six was lost, it waited behind hundreds.) A path that is silent for
  a quarter of a round trip longer than it should be is taken to be so for as
  long again: one that has died is left within a round trip or two, before the
  tunnel has found that it has.
- **What somebody waits for goes twice**, by the two paths that have it there
  soonest, where they lose packets: a request or an answer of a few packets, by
  itself or beside a download, and the last few packets of a page. Lost, it would
  be made good a round trip on, with all that was lost about it. It does so where
  that saves more time than it takes, by what the paths have been seen to lose:
  not on paths that lose nothing. And after a second in which nothing was heard of
  the paths any of them may be the quickest: the first packets after a rest go by
  as many as `paths` says, and by two at least.
- **What is made certain is so for more than the average loss.** Paths lose in
  spells: of one losing a sixth a page may meet with twice that. How much the loss
  of one run of 64 packets differs from the next's, beyond what chance makes of
  it, is measured, and the repairs of a request, and those that follow the end of
  all there is to send, are for the loss and twice that. What a download lacks
  before its end is asked for while the rest of it comes.
- **A download has a main path**, the one that would be through with all of it
  soonest. Others help it from the far end of the line, with what they surely
  bring before the main path would have come to it, and each makes good first
  what it has lost itself.
- **Which of them help is heard from their queues.** Paths often share the line
  that is full -- the one into the house, a server's port -- and a second flow
  there takes from the first, and makes the queue longer for everything else on
  it. Paths that wait in one line see its queue grow and shrink together,
  whoever makes it: the download itself, which fills it as it starts, or
  others. How long the way out is by each is noted four times in a round trip,
  from the keepalives where nothing else goes, and the last thirty round trips
  are set side by side. A path whose queue did not follow the main one's is on a
  line of its own, and helps from then on: mostly within the first second of
  the first download.
- **Where no queue says so, it is tried.** A limiter that drops what is too much
  makes none. When the main path has looked for more by itself and found none,
  another is sent a quarter of its rate: at first in place of as much of the
  main path's, so that a line they share is none the fuller, then in every other
  round trip on top of it. If more arrives in those, by half of what the path
  brought at least, it helps. As many pairs of round trips are set side by side
  as it takes to be sure of that: two where nothing else goes on on the line,
  eight at most. If it does not, the main path waits out what the trial left in
  the queue, and the other is not tried again for ten seconds, then twice as
  long each time, up to ten minutes.
- **One that comes to share the line later gives way.** When as long a queue
  stands on it as on the main path, and the two have changed together, they wait
  in one line. The path that helps slows down until the queue is gone, so that
  what the main path can carry itself it comes to, and is let go if it has
  nothing left to add.

This needs both ends to be of a build after 310.34 (the end that receives tells
how far each path has got); with an older one a stream keeps to one path, the
active one that loses least.

Measured with the programs between two network namespaces of one host,
`paths = 2`, one path to each of the server's two addresses: a download of 16 s,
from its third second on, and a request of 1 kB four times a second beside it,
median and slowest tenth; three rounds by turns, the middle one:

| the two lines, there and back | one path in use: download | requests | both: download | requests |
|---|---|---|---|---|
| 100 and 100 Mbit/s, 60 ms | 92 Mbit/s | 63 and 70 ms | 185 Mbit/s | 62 and 71 ms |
| 100 and 20 Mbit/s, 60 ms | 92 | 63 and 71 | 111 | 63 and 68 |
| 20 Mbit/s and 40 ms, 100 and 60 | 18 | 45 and 51 | 104 | 44 and 52 |
| 100 and 100 Mbit/s, 60 and 120 ms | 92 | 63 and 71 | 183 | 62 and 71 |
| 100 and 100 Mbit/s, 60 ms, 5 % lost | 90 | 65 and 81 | 182 | 64 and 76 |
| 100 and 100 Mbit/s, 120 ms, 15 % lost | 91 | 125 and 152 | 175 | 127 and 151 |
| the same, a sixth lost in spells | 79 | 152 and 290 | 158 | 129 and 247 |
| both over one line of 100 Mbit/s, 60 ms | 92 | 63 and 71 | 92 | 63 and 75 |

And over a real path late in the evening, when small requests by themselves
took 66 to 643 ms from one run to the next, ten rounds by turns: a download of
15 s was 170 Mbit/s when streams kept to one path and is 303 with four
(p = 0.017), and of requests beside it the median took 390 ms and takes 276, the
slowest tenth 715 and 373 (p = 0.011 and 0.001).

## When UDP does not get through

*Option: `-transport udp|faketcp|auto`.*

Datagram relays (`tsubasa-client`, `tsubasa-server`, `tsubasa-tun`) also accept
`-transport udp|faketcp|auto`. `faketcp` carries the UDP-style wire as a fake
TCP flow, for paths that treat UDP worse than TCP; `auto` on a server listens
on both UDP and fake-TCP, and on a client is UDP, and fake-TCP where that
delivers more (below). The raw
fake-TCP wire serves on Linux, and dials from Linux and from Windows, over IPv4 and
over IPv6. On Linux it needs root (CAP_NET_RAW). The system's own TCP would answer such segments with
resets, so a socket listens on the port that a filter shows no packet: the port is
taken, and nothing to it is answered. Only where another program listens there
already is there a firewall rule in its place that drops the resets
(CAP_NET_ADMIN; comment-tagged, scoped to the port, and removed on exit). Real TCP
has no more on the way than the other end offered to take in; here there may be more, and
a firewall that keeps account of connections calls that invalid. This system's own is told
to let it pass, for these connections alone (CAP_NET_ADMIN). On
Windows it needs an administrator and WinDivert's driver beside the executable
(see `deploy/yamabiko-windows.md`): the driver takes the server's segments for
the one flow off the inbound path before the system's TCP sees them, so the
system answers them with nothing and no rule is needed, and puts ours on the
outbound path whole.

It costs a server's processor somewhat more than UDP, whose runs of datagrams the
kernel cuts up far down, where segments made here go down one by one, if many to
a system call: 2.9 µs of one core of an EPYC each, where a datagram took 1.2. On
the way in a card joins segments that come together, as it does with any TCP's, and
hands them up as one. Between two ends as new as this they are sent so that it can, where
each says itself where it ends: under a look, or with `-obfs-prefix tls`. Over a real
line, the receiving end a virtual machine with two weak cores, downloads went at 881 and
923 Mbit/s with the look, 557 and 844 without, and over UDP at 836 and 840.

To such an end a server on Linux sends runs of these records in one piece, 64 KB at most,
for the card to cut into segments as it cuts what the system's own TCP sends. A virtual
machine gains the most by it: its host may pass on only so many packets a second, whatever
is in them, and here has one or two in place of 47. A piece goes to the card as a whole frame,
round the system's routes and its firewall, so the last segment of each run goes the system's
way all the same. The firewall's record of the connection then reaches to the run's end, or it would
take what the other end acknowledges for an error; and the system shows how that packet left,
by which interface and under which frame header, and the next run goes like it. Where the
system does not show that, or takes no such piece, the segments go one by one.

It is live-validated on a real international path with the client behind
a cloud NAT: the wire came up in ~1 s and carried 800/1200-byte datagrams at
100 %.

A client with `-transport auto` may have, beside its UDP paths and however
many of those there are, one path of the same session under TCP headers. The
two kinds are not compared by what they lose, as UDP paths are with each
other: a network may hold one of them to a rate and lose little of it, the
senders having slowed to what gets through. What is compared is what the
application got, its bytes through the tunnel in each two seconds, both ways
and after repair, and where those do not tell the wires apart, the round trip.
The client looks when UDP is carrying traffic and loses so much that a path that lost
nothing would be taken in its place; and when a transfer has gone on for eight
seconds, whatever UDP loses, for it takes what UDP gives, and nothing but a trial
says whether that is all there is. (What comes on streams is a transfer when each
round trip brings more of it than is sent on a path of which nothing is known.
Games and calls are datagrams, and are none.) It opens the path under TCP headers,
puts the traffic on it, and keeps it there only if each of four counts is better than
all that UDP did in its last two minutes, or in this transfer: more bytes than
the most of those (or no fewer than the least, and a round trip shorter than
their shortest by more than those differ). The first count that is not sends the
traffic back: a fake-TCP that is no faster has had it for four seconds, and is not
tried again for ten minutes. After four such counts it goes back to UDP all the
same, for two counts: UDP has to deliver less again than the least fake-TCP did, or
what was counted was the traffic growing, as a download does that has not come to its
rate, and the traffic stays on UDP. From fake-TCP, UDP is tried the same way,
by the clock.

UDP that answers nothing at all is another matter. The path under TCP headers
has the traffic as soon as it answers, and UDP has it back as soon as UDP
does, which the client goes on asking. Where UDP answers nothing from the
start, the session is made under TCP headers, after five seconds.

The session is one throughout: no handshake, no other keys, and streams and
datagrams go on where they were. (Until this a client made its session again
on the other wire, and could not have several paths with `auto` at all.) The
path is opened when it is first wanted and then kept. Until then, so where UDP
loses little and no transfer lasts, there is none, and on Windows the driver is
not loaded.

Between network namespaces of one host, a line of 60 ms each way and back
together, four UDP paths, a download as a stream, in Mbit/s:

| the line | what the download did |
|---|---|
| UDP held to 5 Mbit/s, TCP to 40 | 1 to 3 on UDP; on trial from the eighth second; 26 to 32 once the traffic stayed on fake-TCP |
| both to 40, UDP stopped at the tenth second and let through again at the twenty-second | 32; nothing for two seconds; 32 on fake-TCP; back on UDP without a stop, 21 at the least |
| UDP losing 5 %, TCP losing nothing and held to 5 | 20; four seconds of trial; back on UDP, 21 |
| UDP stopped from the start | 32, on fake-TCP |
| UDP held to 200, where it waits and none is lost, TCP to 600; one path, 100 ms | 195; on trial from the twelfth second; 581 once the traffic stayed on fake-TCP |
| both to 400; one path, 100 ms | 390; two seconds at 267 on trial; 390 |

Over the internet, from a virtual machine whose host passes on only so many packets a second:
UDP had 570 to 670 Mbit/s of the wire, and under TCP headers, which the traffic was on for good
from the twenty-eighth second, 860 to 915.

Give fake-TCP a look. A censor is known to block a TCP flow whose first data
looks random, letting through those that begin as TLS or HTTP do, and the
obfuscation alone opens a fake-TCP flow with random-looking bytes: a client
warns of it at start. Under TCP headers the look opens the flow with a TLS
ClientHello captured from Chrome 158 (`look = "tls"` in yamabiko, `-look quic` on the
commands); the TLS prefix of the obfuscation (`-obfs-prefix tls`) at least
begins each segment as a TLS record does. A flow that is not a client's first offers the
ticket of the last, and is answered without a certificate, as with a browser that comes
again. A browser does not end a TCP connection at rest, nor says anything on it: of
Chrome's that were left alone the sites ended Google's after 240 seconds, and others were
open after 350. So these flows are kept, and one speaks after 45 seconds of silence.

A server given a site (`-look-site`), or a look of its own (`-look quic`),
answers only its clients' SYNs. A client makes its
flow's initial sequence number a token, 16 random bits and 16 keyed by its
password and the minute, which look as random as any stack's; the server
answers a SYN with a token under one of its passwords, within two minutes
either way, and not one already seen from another address. Any other SYN is
a stranger's. With `-look-site` the stranger's connection is answered by a
userspace TCP stack (gVisor's) and carried to the site's TCP port of the same
number, so a prober talks to the site; the stack's packets go out with a
Linux server's marks where its own differ ("don't fragment", a SYN-ACK window
of 65160 with timestamps and 64240 without, IP identification 0 on the
SYN-ACK and counting up after it; over IPv6 its windows and a label for each
connection), and its window scale is a default Linux
server's, 7. With `-look quic` and no site the port is closed to a
stranger. A server given neither takes any connection and never speaks to a
stranger's, whichever site its clients ask for over UDP: a client older than
312.25 sends the token only under a look, and one that obfuscates would find
itself a stranger.

A reset ends a fake-TCP flow only as it ends a real one since RFC 5961: at
the very byte expected next. One elsewhere in the window is answered with an
acknowledgement, and one outside it is dropped. Resets with numbers drawn at
random do arrive: on a real path, during a heavy download, a server was sent
them with times to live from 34 to 225. Taken as they came, one ended the
flow at the end that got it, and the client went on sending into it,
hearing nothing, until it gave the path up and made a new flow.

In `yamabiko` the client's `-transport auto` is `transport = "faketcp-auto"`.

## Encryption

Built **only from audited primitives** — X25519 (`crypto/ecdh`), HKDF-SHA256
(`crypto/hkdf`) and AES-256-GCM (`crypto/cipher`) from the Go standard library,
and Argon2id from `golang.org/x/crypto`. One is implemented here as well:
on processors with wide AES and carry-less multiply instructions (VAES and
VPCLMULQDQ, in 512-bit registers with AVX-512 and in 256-bit ones without),
which the standard library does not use, a session's packets are sealed and
opened by `internal/vaes`; the handshake stays with the standard library. It takes no branch and looks nothing up by a secret, and
its tests hold it to the standard library's output at every length. A build
tagged `purego` has none of it.
The shape is deliberately WireGuard-like: an ephemeral X25519 exchange gives
forward secrecy, a pre-shared key (from your password) is mixed into the KDF
for authentication and to resist a weak ephemeral RNG, and the data plane uses
a per-direction key with a monotonic counter nonce and an 8128-packet sliding
replay window.

**The password becomes the key through Argon2id** (RFC 9106's second
recommended parameters: three passes over 64 MiB, four lanes). The key
authenticates the handshake, so anyone who records one handshake can test
password guesses offline; the derivation is what each guess costs: 20 ms and
64 MiB on a desktop core, 195 ms on a one-core VPS, paid once for each
password. A long random password is still the right choice.

**The handshake carries a protocol version.** Each end says which versions it
speaks and the two settle on the highest in common, along with the optional
parts ("capabilities") both implement; an end that meets a field it does not
know skips it. This is version 2 (version 1 was 1.0.0-rc.3 and the builds
numbered 300, and differs in how the two ends tell each other things beside
the traffic). When the two ends share no version, the
server answers -- sealed under the key, so only the right peer can read it --
with the versions it does speak, and both logs say so; nothing is left to look
like a wrong password or a dead server. Builds from before this field existed
speak an older handshake and cannot be told from noise: they and this build
simply do not connect, so upgrade both ends of a link together.

**Then every session moves to keys a quantum computer would also have to
break.** Right after the handshake the two ends run ML-KEM-768 (FIPS 203,
from the Go standard library) inside the session and derive new keys from its
secret and the handshake's. Nothing but that exchange crosses under the first
keys, and no application data before the second keys exist. An ML-KEM key is
1184 bytes and its ciphertext 1088, far more than a handshake datagram (128 to
280 bytes, the length drawn for each) -- which is that small so as to pass a
path that drops by size before anything is known about it -- so each is cut into
pieces that make datagrams of a handshake's size, each of a length drawn in that
range, sent with as many repair pieces or a few more, so that any half of a
flight rebuilds it. It costs one more round trip before
data flows: on the real paths, 224-268 ms more on the longer and 55-103 ms more on
the shorter, in every one of 55 tunnels opened, none needing a resend.

What that buys is narrower than "post-quantum security", and worth stating
exactly. The first keys already mix in the pre-shared key, so a recorded
session cannot be read by breaking X25519 alone: the password is needed too.
The second keys protect a recorded session against someone who can break
X25519 *and* later learns the password -- or held it all along, as everyone
does who shares one password with other clients. Authentication is still the
password's.

**A lost handshake datagram costs a quarter of a second, not five.** The two
handshake datagrams cross a path that may lose one in seven. The client sends
its handshake again after 250 ms, then after 500 more, and so on for five
seconds, each time as a fresh handshake, and takes the answer to any of them.

The wire is specified in [PROTOCOL.md](../PROTOCOL.md).

The only hand-written part is the **handshake choreography** (which key is mixed
into which HKDF call, the framing, the replay logic, the exchange that follows).
It is kept small and commented in `crypto/crypto.go` and
`link/pq.go`. If you need a formally-analysed
handshake, swap it for `flynn/noise`; the data plane stays as-is.

## Building and running

Go 1.27.5+ (the module enforces this patch level). The dependencies are
`golang.org/x/sys` for the Linux and Windows system calls,
`golang.org/x/crypto` for Argon2id, and gVisor's userspace TCP/IP stack, with
which a fake-TCP server answers a stranger as its look's site (`yamabiko`
uses it too, for its proxy mode).

```sh
go build ./cmd/tsubasa-server
go build ./cmd/tsubasa-client
go build ./cmd/tsubasa-middle   # only needed for chained multi-hop
go build ./cmd/tsubasa-tun      # full-IP VPN mode (Linux, FreeBSD, Windows with Wintun; macOS as a client)
go build ./cmd/...              # or everything at once
```

`bash deploy/build-linux.sh` cross-builds the shipping binaries static for
linux amd64+arm64 into `dist/`. `cmd/` also holds diagnostics that are not part
of a deployment: `faketcp-probe` (validate the raw fake-TCP wire end to end),
`lossprobe`, `livetest` and `blobserve` (path measurements).

A release is a set of archives, one per system and processor, each holding the
commands built without cgo, the README, the changelog and the example
configs, and a `SHA256SUMS` file over the archives; `deploy/build-release.sh
VERSION` makes them, and makes the same bytes from the same source each time.

Both ends just share a password (use `TSUBASA_PASSWORD` so it isn't visible in
`ps`). The window is discovered automatically — no need to measure it first.

**Far endpoint** (the side past the filter), forwarding to a real service:

```sh
TSUBASA_PASSWORD='a long random secret' \
  ./tsubasa-server -listen :15300 -upstream 127.0.0.1:51820
```

**Near endpoint:**

```sh
TSUBASA_PASSWORD='a long random secret' \
  ./tsubasa-client -listen 127.0.0.1:15301 -server far.example.net:15300
```

The client probes the path, finds the window, and tells the server to shape its
egress — watch it with `-v`. Then aim your real client at `127.0.0.1:15301`: for
WireGuard set the peer `Endpoint = 127.0.0.1:15301` (tsubasa carries the WG UDP to
`:51820` on the far side); for another UDP application, point its server
address there.

If you already know the window (e.g. from qbreak) and want to skip probing, pin
it: `-calibrate=false -window 340-560` on **both** ends. For a lossy link, add
`-fec` on **both** ends to recover loss without retransmits.

Useful flags (all binaries): `-window auto|LO-HI|none` (LO-HI in IP total length),
`-mtu` (wire UDP payload ceiling, default 1452; 20 bytes less over IPv6, whose
header is as much longer), `-policy auto|padup|split`, `-fec`
(+`-fec-gen`/`-fec-min`/`-fec-target`/`-harq`), `-cc` (pacing at the path's rate, both ends), `-obfs` (outer obfuscation, the client) + `-obfs-prefix
none|tls` (the obfuscation prefix), `-look quic` (the QUIC look in its place,
the client, with `-look-name`; `-look-site` on a server fixes the site strangers find), `-v` (verbose). Client/middle: `-calibrate`
(default on), `-pmtu` (path-MTU discovery, default on). Client: `-server a,b,...`
(multi-route), `-report <dur>` (scorecard), `-autotune <dur>`
(tries the obfuscation's prefixes and keeps the one that loses less; needs `-obfs`), `-keepalive`, `-paths N`
(several flows of one session), `-hop <dur>` (a new session from fresh ports
every so often; 15m under a look unless given). Client and server: `-transport udp|faketcp|auto`; a server
may listen on a range of ports (`-listen :15300-15307`). Middle: `-next a,b,...`,
`-up-password`, `-transport` for its listening and `-up-transport`,
`-paths`, `-keepalive`, `-hop` toward `-next`. Server/middle: `-idle`, `-workers N` (Linux multi-core
receive via SO_REUSEPORT). `tsubasa-tun` (VPN mode): `-mode
client|server`, `-tun`/`-tun-addr`, `-gateway`, `-multi`, `-peers FILE`,
`-client-to-client` (server), `-routes` (client); `-streams`, `-tail-repair`,
`-max-rate` and `-conn-window` on a server; `-via` on a client and
`-carry-listen` on a server for a session carried by a chain of relays;
`-control ADDR` on a server for its control interface, and `-link HOST`, which
prints what its clients paste.

`-reorder` (default on) resequences the received inner stream: a missing packet
is waited for `-reorder-hold` (40 ms) at the most, and until `-reorder-depth`
(256) are held behind it. `-workers N` (Linux) fans the server's receive across
cores via SO_REUSEPORT.

For a three-hop chain, run a `tsubasa-client` at the origin, a `tsubasa-middle`
on each intermediate node (each `-next` pointing at the following hop), and a
plain `tsubasa-server` on the landing:

```sh
# your machine
tsubasa-client  -listen 127.0.0.1:15301 -server relay1.example:15300 -report 1h
# first relay
tsubasa-middle  -listen :15300 -next relay2.example:15300
# second relay
tsubasa-middle  -listen :15300 -next exit.example:15300
# exit
tsubasa-server  -listen :15300 -upstream 127.0.0.1:51820
```

Build static Linux binaries for a server with `CGO_ENABLED=0 GOOS=linux
GOARCH=amd64 go build ./cmd/...` (no libc dependency).

## Code layout

```
app  ──udp──▶  tsubasa-client(:local)  ──tsubasa wire──▶  tsubasa-server(:wan)  ──udp──▶  upstream
     ◀──udp──               ◀──tsubasa wire──                      ◀──udp──
```

Point your real client (a WireGuard peer endpoint, a QUIC application, a game) at
`tsubasa-client`'s local port; point `tsubasa-server` at the real upstream.
tsubasa is protocol-agnostic plaintext-in / plaintext-out — it carries anything
UDP. Internally:

| layer            | job                                                                  |
|------------------|----------------------------------------------------------------------|
| `sizing`| given the window + MTU, decide pad-up vs split and the exact size     |
| `internal/frame` | inner format (`DATA`/`FRAG`/`FEC`/control) with padding hidden in AEAD|
| `crypto`| the handshake (X25519 with the password through Argon2id, HKDF-SHA256, then ML-KEM-768), AES-256-GCM data plane, replay window |
| `internal/vaes`  | AES-256-GCM and counter mode with a processor's wide AES instructions, where it has them |
| `internal/fec`   | generation-based GF(256) random linear code: encode + recover, with a kernel for each processor's vector instructions |
| `internal/near`  | has the processor fetch memory that is about to be used |
| `internal/cc`    | each path's account (round trip, queue on the way out, delivered rate, loss) and the one rate control on it; the pacer `-cc` uses |
| `internal/report`| the test-while-running scorecard, including the per-hop chain view    |
| `link`  | fuses them into Encode (1 app datagram → N wire) / Decode; what the two ends tell each other beside the traffic, and when something of a session is due (`round.go`) |
| `internal/calib` | self-calibration: window sweep + byte-exact edges + path-MTU discovery |
| `internal/obfs`  | optional outer obfuscation: PSK-keyed keystream XOR + an adaptive prefix (random or TLS-record) |
| `internal/mimic` | the looks: Chrome's QUIC first flight, or its TLS ClientHello over TCP, carrying the handshake; data packets in QUIC's form or TLS records; and the relay of everything else to a real site |
| `internal/stream`| reliable streams over the session: stripes and their repairs, the receiver's reports, the rate, flow control |
| `internal/due`   | what is kept for a while is let go when the first of it is due, and nothing is looked at before |
| `internal/deadline`| a read deadline for what is read from a channel: it ends a read under way, as a socket's does |
| `news`  | wakes who waits for something to change when it has, so that nothing is looked at in vain |
| `internal/reorder`| resequences the received inner stream so a reordering path doesn't trip the inner TCP |
| `internal/faketcp`| the raw fake-TCP wire: fake handshake, BPF filter, scoped RST suppression; WinDivert on Windows |
| `internal/sitestack`| the userspace TCP stack that answers a fake-TCP server's strangers and carries them to the look's site |
| `tun`   | the TUN device for full-IP VPN mode (Linux `/dev/net/tun`, Windows Wintun, FreeBSD `tun`, macOS `utun`) |
| `relay` | the Server / Client / Middle relays, control plane, paths and flows, sessions carried by a chain, multi-route failover, and `-autotune` |
| `subscribe`| `tsubasa://` links and subscriptions: read, written |
| `conf`    | the TOML config: parse, validate, reject unknown keys, write back |
| `netcfg`  | routes, NAT and `ip_forward` — installed transactionally, verified, reverted on exit |

## Limitations

- **Size-shaping gets past a length/port *filter*; `-obfs` removes fixed bytes
  and entropy patterns; neither imitates a protocol.** Without `-obfs`, tsubasa
  makes your traffic the right *size* but not a particular *shape* —
  uniform-random ciphertext of a legal length, with a cleartext session/counter
  prefix and a handshake that begins with four zero bytes, is itself a signature
  to a real protocol classifier. `-obfs` removes that cleartext fingerprint and resists active
  probing, and `-obfs-prefix tls` (auto-selected under `-autotune`) gives each
  datagram a TLS record header. What it does **not** do is imitate a real
  protocol end to end (which the literature shows is fragile) or borrow a genuine
  TLS handshake: a middlebox doing deep stateful TLS analysis could still tell the
  difference. Treat `-obfs` as a step up from a stateless length filter, not as
  a protocol imitation.
- **The look imitates how a connection opens and the form of its packets, not
  the pages a browser loads.** The handshake is followed to its end, both
  ways, and what the two ends first tell each other goes in a browser's
  settings and a site's tickets. The sizes and timing of what follows are the
  tunnel's, not a page load's. Only yamabiko's sessions with nothing open let their
  connections go, as a browser does, and only where the server is as new; the
  others keep them up. Several connections to one server at once, as `-paths` makes,
  are not a browser's either.
  The first answer in the name of a site the server has
  not asked yet is shorter than the site's. The flight is a capture of one
  browser version (Chrome 158) and ages with it. It needs a path that carries
  datagrams of 1250 bytes: one whose size-dependent drops cover that length
  cannot open a session under the look, and the obfuscated wire, whose
  handshake is at most 297 bytes, is the one for it. And the reply's fields
  (not the session's keys) can be read by anyone who holds the password and
  watched the handshake.
- **A relay reads what it carries, unless that is a session of the two
  ends' own.** A chain seals each hop with its own keys: a relay opens what
  it carries, the server at the end is given the relay's password and not
  each client's, and streams stop at the first relay (yamabiko through one
  keeps TCP in packets). A client that names the chain (`-via` on
  `tsubasa-tun`, `via=` in a node's link in yamabiko) keeps a session with
  its server that the chain only carries, and none of that holds for it.
- **One contiguous window.** The sizing engine and the calibrator model a single
  `[lo,hi]` window. Multiple disjoint windows or a dynamic/stateful filter are out
  of scope (and against a stateful filter your legitimate traffic should pass
  anyway).
- **Calibration measures one direction and assumes symmetry.** The client probes
  the server→client (return) path — where these filters usually sit — and shapes
  both directions from that one measurement. What it found is told to the
  server behind the session's packets until the server has acknowledged it,
  and again when it changes.
- **Path-MTU discovery is heuristic.** `-pmtu` (default on) finds the largest
  wire size whose probes survive the path and caps egress there; `-mtu` is the
  ceiling it never exceeds. On a path that *reassembles* fragments rather than
  dropping them it can over-estimate, so keep `-mtu` conservative for any outer
  encapsulation. Oversized app datagrams are split, never IP-fragmented.
- **Per-datagram cap 65535 B**, and reassembly is best-effort (UDP): a lost
  fragment drops that datagram, exactly as plain UDP loss would.
- **FEC costs bandwidth and is symmetric-by-measurement.** Redundancy adapts to
  measured loss. On a link that has lost nothing for some thousands of
  packets a full stream still carries about one repair to a hundred packets
  and a thin one none (`-fec-min 0`, the default); the first packet missing
  brings back a repair to every generation, which `-fec-min 1` keeps at all
  times: a few percent. Sizing for `-fec-target` rather than the mean makes a lossy link
  dearer: at 8 % loss a generation carries six repairs rather than two, about
  +25 % wire bytes; loosen it (e.g. `-fec-target 0.01`) to trade residual loss
  back for bandwidth. Repair symbols are as large as the biggest datagram they
  cover, and each goes as a datagram of its own when its generation closes.
  Pair FEC with `-cc` (or a self-pacing transport like WireGuard) rather than
  blasting unpaced.
- **HARQ trades lateness for loss.** A datagram rebuilt from a retransmitted
  repair reaches the application a round trip or more after its neighbours, out of
  order — up to ~350 ms late on the shorter real path — and for a real-time stream that
  can be as good as lost. A sender keeps each generation's sources for twice the
  receiver's deadline (800 ms by default, never more than 8 MiB) and spends at most
  half a repair per source it sends on answers.
- **Streams carry TCP, for yamabiko.** UDP stays in packets unless asked
  otherwise, and `tsubasa-tun` as a client opens none. The rate has not been
  tried on a real path that loses more than half its packets.
- **The handshake crypto is not formally analysed, and nobody outside the
  project has reviewed it.** It reuses vetted primitives but the choreography
  is bespoke (it is written down in `PROTOCOL.md`); treat it as defence for a
  private link, not as a hardened public transport.
- **`tsubasa-tun` routes what it is told to and nothing else.** It installs
  the routes it is given (`-routes`, IPv6 ones where `-tun-addr` has an IPv6
  address too); given IPv4 routes alone, IPv6 goes where it went before.
  (`yamabiko` refuses IPv6 while its tunnel is up, or carries it where its
  configuration says so; its own limits are in
  [its README](https://github.com/AFK-in-RL/yamabiko).) See `THREAT-MODEL.md` for the
  security-side gaps.
