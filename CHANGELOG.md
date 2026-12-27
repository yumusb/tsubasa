# Changelog

A version is two numbers, as 300.01. The first is the generation of the wire
formats: releases of one generation work together, and it moves, by ten, when
both ends have to be upgraded. The second counts the builds of that
generation that went to the release tests; the ones that passed are the
releases, so their numbers rise with gaps. (312 and 313 are of the generation of 310.)
As a Go module the same release is `v1.300.1`. Releases before 300.01 were
numbered as [semantic versions](https://semver.org), the last of them
1.0.0-rc.3.

What two ends of a tunnel settle in the handshake is still the **wire
protocol version** and what each can do; `-version` on any command prints
the release and that version both.

## 313.05 — 2026-12-27

One's own machines become one network, a server is replaced under what its clients have open,
and a program becomes its newest release by itself. It is of the generation of 310 and works
with any 310 or 312 at the other end; for what is new, upgrade both.

### Added

- **Machines of one owner can be a network**: servers (`-mesh DIR`) and those that run
  yamabiko. From any of them one has what is on another, as `NAME.internal`: its ports, what
  stands on a network behind it, its settings and its log, and the internet by its line, straight
  or by way of a third that can read none of it (`-out`, for a server's clients). There is no
  server in the middle; the owner signs who belongs. They go straight, also between two homes
  where the routers allow it, or by another of them where that is quicker. Only connections cross,
  repaired on the way: a download over 1 Gbit/s and 150 ms, one packet in twenty lost each way,
  runs at 511 to 621 Mbit/s, and as packets at 106 to 122.
  ([How](docs/how-it-works.md#a-network-of-ones-own-machines).)
- **One thing can be shared with somebody else**, a port of one machine or the internet by its
  line, by a line that is good for one machine and a day. They are told of nothing else, and what
  they have open is over at once when it is taken back.
- **Two that have both moved find each other** with no server between them, by BitTorrent's
  distributed hash table, where those two alone can read what they leave each other (`[mesh]
  find = false`: never). An iPhone can be one of the machines too, and none has run that yet.
- **What is open stays open while a computer with yamabiko sleeps**, or is without a network, for
  up to a day. It was cut after two minutes, and the first page took 1.3 to 5.6 s; it takes 110 ms,
  over a round trip of 80. Both ends have to be new, and for the page the server alone.
- **A server is upgraded, or set otherwise, under what its clients have open** (Linux): the new
  program in the place of the old, `systemctl reload tsubasa-tun`, and downloads go on after
  0.2 s; with a client of 312.25 or before after some 2. (From this version on.)
- **A program becomes its newest release by itself**: `tsubasa-tun -update`, for a reload to begin
  it, or yamabiko asks it of every machine of one's network. A release that does not begin there, or
  in which the machine is not reached again, gives its place back within a minute. Only what the
  author has signed is taken, and none looks for a release unasked. (From this version on.)
- **Strangers no longer keep a server from its clients** (Linux with nftables). With 150 000 small
  packets a second from somebody without the password a download from a server with one core had
  2 Mbit/s of 2700, and has 1000. The server has a table of its own beside the host's rules while
  it runs; `-firewall=false` leaves the firewall alone.
  ([How](docs/how-it-works.md#a-server-and-its-hosts-firewall).)
- **A port that is blocked costs a second or two**, not all the time that it is: on Linux every UDP
  port that no program of the host has leads to the server. With its port cut off for 40 s a
  connection waited for 49 to 58 s, and waits for 1.5 to 3. Only the server has to be new. (Not under
  a look, with `-transport auto`, or where the provider lets in one port alone.)
- **Games and calls that go from one player to another connect straight** behind `-gateway`: whoever
  sends to a UDP port that a client has gone out by reaches the client. The server has to be new.

### The disguise

- **Change the site of the QUIC look (`-look-name`) if it is www.google.com, www.youtube.com or
  www.facebook.com**, which 312.25's documentation named as good. Some networks stop those names:
  nothing that the client sends arrives for three minutes then.
  [Which will do](docs/how-it-works.md#the-quic-look).
- **What told a client from a browser, there for anyone to read, is gone**: one key in two of the
  hello's shares, an Encrypted Client Hello that named a key that is none, a random spin bit,
  acknowledgements left out (found by kumuweifengchun-sudo, pull request 45); how the first packets
  were laid out; and on Windows, macOS and FreeBSD that packets were not marked as not to be cut in
  two. Checked against some 170 connections recorded from Chrome 158 and 159. For the key both ends
  have to be new: `hello=browser` in a link, as `tsubasa-tun -link` writes it, says that the server is.
- **Who probes a server by TCP finds the site there, and nothing else.** The system's own TCP answers
  everyone, a client is known by its handshake alone, and no firewall rule is needed. **The port
  has to be the server's alone**: where another program has it for TCP, the server says so and is
  there over UDP. (Found in an outside audit.)
- **Under TCP headers a connection opens as one between two Linux systems does**, segment by
  segment, and also over a link that takes shorter packets, where the hello never left. Its packets
  have the repairs that all others have, and one handshake in some 600 no longer goes unanswered.
- **Over UDP no datagram under the obfuscation begins as a TLS record does** (`17 03 03`), as
  those of every link that a server printed did: one rule found them all. Links need no change;
  take `obfs-prefix = "tls"` (yamabiko's `prefix` under `[obfs]`) out of a configuration.
- **While strangers keep a server busy, a client under a look that comes back is let in.**

### Faster

- **A session is there after one round trip instead of two**, post-quantum keys and all, on
  whichever of four ports answers first, and no datagram that is lost is waited for. On three real
  paths, 40 sessions each, it took 382, 121 and 122 ms in the mean and takes 69, 57 and 59, and at
  the longest 4080, 157 and 149, and now 163, 75 and 80. Both ends have to be new.
- **A line with a link on it that takes shorter packets is as fast as another**: a mobile network, a
  tunnel under this one, some clouds. With one of 1450 bytes on a line of over 2000 Mbit/s downloads
  had 4 to 1200, and have over 2000. The end that sends has to be new, and for a client's own link
  the client alone. ([How](docs/how-it-works.md#a-link-that-takes-shorter-packets).)
- **A call or a game no longer holds back the pages and downloads beside it**: over 200 Mbit/s and
  60 ms a first page of 300 kB took 0.9 s and takes 0.28. The server has to be new.
- **What is lost of UDP is back sooner, mostly for fewer bytes.** Repairs go among the packets, not
  behind groups of sixteen. On a line of 200 Mbit/s downloads over QUIC had 62 Mbit/s with one
  packet in ten lost and 22 with one in five, and have 154 and 161; the slowest packet in a thousand
  of a stream of 50 Mbit/s was 40 ms late, and is 3. Both ends have to be new: `-fec-gen`,
  `-fec-min`, `-fec-target` and `-harq` are for older ones alone.
- **UDP on streams is as fast as UDP in packets** (yamabiko's `streams.udp`): a download over QUIC had
  13 Mbit/s there, and has 164. Its longest datagrams, of which next to none came through, all do,
  and a burst has room in the server's socket. Both ends have to be new.
- **Fake-TCP is there sooner.** A handshake that loses a packet is made good by the time that TCP's
  own took: over 40 ms with one in ten lost a session took 0.28 s on average, and takes 0.20. And a
  client is back within a second of a server that was started again, where it took 5.4 to 6 s.
- **UDP costs a server on Linux less**: downloads over QUIC on a line of 1 Gbit/s had 304 to 343
  Mbit/s and have 393 to 436, for 38 % less processor time to a byte. With nftables a gateway passes
  on 6 to 22 % more of what goes as packets, and the host's own rules see the first of a flow alone.
- **Error correction takes less of the processor.** A repair of 16 packets took 1.39 µs on an M1 and
  1.30 on a Neoverse N2, and takes 0.44 and 0.98; one of 256 took 8.4 and 24, and takes 7 and 16.
  With 40 and 80 % lost both ends together take 11 and 19 % less. (By PatchouliTC, pull requests 48
  to 53 and 57, and kumuweifengchun-sudo, 37 and 42. That a Mac's matrix unit was given too few
  packets Aerytgophilis measured, issue 58.)

### Fixed

- **A client that is the machine's way out goes on when the machine changes networks** (`-routes`,
  and yamabiko's adapter). Nothing got through any more, and two or three cores were busy, until it
  was started again. (Tried on Linux; the other systems have the same code.)
- **`-gateway` lets UDP out whatever firewall the server's host has**, firewalld and ufw too. Where
  that ended by turning away all the rest pages opened, while DNS, calls and games had no answer. The
  server's own port is let in as well, and all of it again when the host's firewall is loaded anew.
- **A packet that comes late is not taken for lost** (found by aborkun, issue 29), and the scorecard
  goes by the time that was measured (found by Aerytgophilis, pull request 59).
- **A client cannot have a server keep more for it than a connection's window** (found by
  kumuweifengchun-sudo, pull request 41).
- **Without `CAP_NET_ADMIN` on Linux, as in a container, a client on one core downloads faster**:
  513 Mbit/s for 309, over 166 ms. The log says where a system gives a socket little room, and
  [how to have more](docs/setups.md#when-it-is-slow).
- A client that is given the server's own address in the tunnel is told of in the server's log. After
  the `-peers` file was read again, `-carry-listen` takes its own password and no client's.

## 312.25 — 2026-12-25

Downloads up to twice as fast, pages sooner, and a disguise that keeps to a
browser's ways. It is of the generation of 310 and works with any 310 at the other
end; for the speed, upgrade both.

### Changed

- **Downloads are up to twice as fast.** On real paths, before and now: 273 and 558
  Mbit/s over 190 ms that lose nothing, 123 and 179 over 230 ms that lose 6 to 29 %,
  75 and 128 over one that others keep busy in the evening. A rate no longer
  collapses when the round trip gets longer, nor takes loss in spells for a limit;
  several tunnels on one line share it with a short queue; and a larger
  `-conn-window` helps on a path that loses, where it did harm.
- **Streams go by every path of a session that adds something** (`-paths` above 1),
  each packet by the one that has it there soonest: 170 and 303 Mbit/s with four over
  a real path late in the evening. The paths may go to several addresses of the
  server (`also=` in a yamabiko node's link).
- **What is asked for beside downloads does not wait for them.** On that path the
  slowest tenth of small requests took 715 ms, and take 378 with one path and 373
  with four; pages of 100 kB over a path that loses in spells took 264 ms and take 179
  (simulated). It has repairs of its own, and goes by two paths at once where they
  lose. Sixteen downloads share a path evenly.
- **Pages and answers go as fast as the path passes them**, from the first of a
  session on and after any rest, and what a path loses no longer makes one a round
  trip late. Answers of 64 kB over 200 Mbit/s and 150 ms took 213 ms and take 160; the
  slowest of a hundred of 100 kB over 60 ms with 5 % lost took 128 and takes 80
  (simulated).
- **A fast connection asks less of the processors.** It goes on two, in runs of up to
  46 datagrams, with a third less around each packet and repairs as long as what they
  are of. Between two namespaces of one host, 20 ms: 4.1 and 5.2 Gbit/s, with 5 %
  lost 1.7 and 3.0; on one core without wide AES instructions 926 and 1053 Mbit/s. The
  QUIC look costs no more than wrapping nothing. Error correction waits less for
  memory, and rebuilds what was lost in 2 to 18 % less time (by PatchouliTC, pull
  requests 34 and 35).
- **What the wire is dressed as is set at the client alone.** A server knows by what
  arrives whether a client obfuscates, wears a look or neither, answers in the same,
  and serves clients of each at once; it needs neither `-obfs` nor `-look`. The site
  strangers find is the one the client's look asks for, unless `-look-site` names it;
  over fake-TCP only with that. The server's answers have the sizes of that site's,
  under TCP headers too.
- **Under the QUIC look a session does as a browser does**, with both ends new: it
  opens as Chrome's does, datagram for datagram, ends once nothing has been open for
  half a minute, and comes back with what is asked for next behind its hello. A long
  one goes on by a new connection every 10 to 20 minutes, at a rest (`-hop 0`: never).
  With several paths the first answer took 561 ms and takes 400. Habits that told any
  session apart are gone: sweeps of lengths, flows that spoke in step.
- **Fake-TCP is twice as fast**, goes over IPv6 and by all of `-paths`: 482 to 582
  Mbit/s and 967 to 1189 between two namespaces. A virtual machine whose host passes
  so many packets a second and no more sent 470 to 584 by it, and 415 to 437 by UDP.
  With `-transport auto` it is one more path of the session, which the traffic goes to
  and comes back from without a stop, and a long download finds out whether that is
  the faster, whatever UDP loses: 491 and 552 Mbit/s before and 657 and 683 over one
  real line. The server has to be as new.
- **UDP on streams** (yamabiko's `streams.udp = true`) has repairs of its own: over
  three real paths that lose 14 to 21 % no datagram was lost for good. What goes as
  packets, as a call or a game does, is on time: over 60 ms with 10, 30 and 50 % lost each
  way the slowest of a hundred datagrams took 86, 219 and 380 ms, and take 62.
- **A tunnel with nothing to do is left alone.** A server with one idle session of
  four paths woke 558 times a second and wakes 5 times, and holds 21 kB for a quiet
  connection, for 37.
- **On Windows a packet no longer waits behind other programs' work.** With every
  processor busy one in ten took 13 to 60 ms through a client, and takes 0.3.
- **A server takes 64 MB of each client's uploads ahead of what it has passed on**
  (`-conn-window`), for 32: 436 and 797 Mbit/s over 1 Gbit/s and 240 ms (simulated).
- **`systemctl reload tsubasa-tun`** has a server read its `-peers` file again.
- **The commands in the documents have `-multi`.** Without it two devices on one
  server take turns, and answers to UDP go to the wrong one; so they do where two have
  the same `tun-addr`. The server's log says so now.
- Go 1.27.5 or later is needed to build it.

### Removed

- **The tunnel inside one TCP connection** (`-tcp-listen`, `-tcp-cert`, `-tcp-key`;
  the package `streamconn`). TCP inside TCP stands still at every loss. The flags are
  passed over, and the log says so; where UDP does not get through there is
  `-transport auto`.

### Fixed

- **Connections opened many at once all go through**: of 600 opened together a server
  closed some 70. A client may have 4096 open, for 1024.
- **A download over IPv6 no longer stands still for its first seconds** where the line
  at home goes over PPPoE.
- **A server lets go of a client that leaves**, and keeps within three quarters of the
  memory it may have, or `GOMEMLIMIT`.
- **After a change of session a download could stay slow, and a page was late**, and a
  stream closed early was never given back to the window. Found by aborkun, pull
  requests 30 and 26.
- **A stream connection could stop for good** where its window was full, or on a fast
  path that lost much.
- **A connection that is broken off no longer looks as if it had ended.** Through
  yamabiko it did, to the application and to the site, and half a file, where nothing
  says how long it is, passed for a whole one. Either sees a reset now, as without a
  tunnel, and so does a stranger who comes to a server that stands for a site, over
  fake-TCP. And it comes behind what was sent before: of short answers that a site resets
  the connection behind, three in five never arrived, and of those by which it refuses an
  upload four in five.
- **A request under way when a server is started again fails, and can be made again.** Over
  a path that loses, some waited for an answer that never came. And that a session was
  lost within seconds of being made could go unnoticed for minutes.
- **A server lets go of what a client gives up at once.** Where the path loses it kept 66
  to 156 of 5000 connections given up within a tenth of a second, and those to their
  sites (simulated).
- **A path that loses much is no longer taken for dead while little goes by it.** Of
  four that lost 30 % each way one was left alone for some seconds about once in ten
  minutes (simulated).
- **Stopped as a service, the programs take away all that they have set.** What
  earlier releases have left is found by `iptables -S | grep tsubasa`.
- **The systemd units**: a server may listen below port 1024 (reported by cc6pzupa,
  issue 36), and one on a host with several addresses answers from the one it was
  asked at. Take the new unit files: installing the programs leaves the old ones.
- **A service that restarts behind `tsubasa-server` is heard again**, and a stranger's
  upload to a server that stands for a site gets through over fake-TCP.

## 310.34 — 2026-12-23

A stream takes half the processor time it did, or less, and goes up to twice
as fast where the processor was the limit. Nothing on the wire is different:
either end works with any 310 at the other.

One connection, 20 ms, both ends on one machine, in Mbit/s, 310.30 and 310.34:

| | Xeon 8457C, one core | EPYC, third generation, 8 vCPU | Ryzen 9 9950X, 2 vCPU |
|---|---|---|---|
| download | 1200 → 2600 | 1440 → 2790 | 695 → 1645 |
| 5 % lost | 765 → 1260 | 865 → 1170 | 465 → 675 |
| upload | 710 → 1205 | 590 → 835 | 335 → 510 |

### Added

- **`-link HOST` on a server prints the link its clients paste into yamabiko**,
  or one for each client of `-peers`, and ends.
- **The Windows archive has `wintun.dll`**, which `tsubasa-tun` needs.

### Changed

- **Encryption goes by the wide AES instructions** where the processor has them
  (Intel from Ice Lake, AMD from Zen 3), 512 bits at a time with AVX-512: a
  packet takes a third to a half of the time. On a Ryzen 9 9950X3D one of 1300
  bytes is sealed in 70 ns, from 211, and on a Xeon 8457C in 139, from 365.
  The AES-256-GCM is this project's own; `THREAT-MODEL.md` says what that
  means, and `-tags purego` builds without it.
- **Error correction makes up to four repairs at once** with AVX-512, GFNI or
  AVX2. With AVX-512 on the same Ryzen the packet layer's 3 repairs of 16
  packets take 0.66 µs, from 1.18, and 12 of 32 take 2.5, from 7.5; the
  streams', which had this, take a seventh to a ninth less.
- **Without AVX2 error correction is seven to nine times as fast** (Celeron and
  Pentium in small routers and NAS boxes). Both ends on one core of a Xeon of
  2016, AVX2 set aside, a download losing 8 % went from 34 to 75 Mbit/s.
- **Where you can choose, take a server with AVX-512, GFNI and VAES all the
  same**: the README has what six processors need for a gigabyte. One and the
  same processor is 25 to 43 % faster at a download with them.
- **A packet's memory is used again**, copied less, and fetched before it is
  needed; on Linux a client reads the packets that came together in one system
  call, not one each.
- **A server that waits for its clients holds 14 MB of memory**, not 79.
- **Fake-TCP's checksums take a fifth of the time.**
- **The scorecard's score is of the line, by the rulers paths are chosen with**:
  from 100 a point goes for every 1 % lost and every 15 ms of round trip.
- **`-autotune` goes by what is lost on the way out**, the only way its prefix
  goes, and changes only for a clear difference.
- **A server with `-peers` starts in half the memory, and reads the file again
  at once.** With 64 clients that had held everybody up for seven seconds.
  (With PatchouliTC, pull request 25.)

### Fixed

- **A stream connection does not drop what reaches it while it is busy.** A
  fast download could fall to a quarter of its rate and stay there.
- **A chain of relays says in the log what it drops.**
- **The programs in the archives are marked executable.**

## 310.30 — 2026-12-22

This is 310.29 with a warning and the pages that go with it, and nothing else.
Nothing on the wire is different, and either end works with a 310.29 at the
other.

- **A program that carries TCP as packets warns of it when it starts**, in
  three lines, red on a terminal and in `journalctl`, whatever `-v` is, and
  says what to do: a `tsubasa-tun` server without `-streams`, `tsubasa-tun` as
  a client, `tsubasa-client`, `tsubasa-server` and `tsubasa-middle`. Without
  streams everything works but the speed, and nothing showed it. One of the
  lines is for an AI agent that sets a server up: it is to read what this
  means and tell its user.
- **[docs/setups.md](docs/setups.md#when-it-is-slow) has "When it is slow"**:
  which program at which end gives streams, how to find out which one runs,
  and what else it may be. The quick start of the README begins with yamabiko
  and the server for it, and says of the other ways that they have no streams.

## 310.29 — 2026-12-22

Both ends have to be upgraded together. A build numbered 310 or later and an
earlier one (1.0.0-rc.3, or a build numbered 300 or 301) make no session, and
each says why in its log: the wire protocol is version 2, which `PROTOCOL.md`
describes. This is the first release of the generation: builds 310.01 to
310.03 and 310.28 went to the release tests and were not published.

### Added

- **A tunnel server's clients can be changed while it runs, and counted**
  (`-control`, SIGHUP). `-control` serves an HTTP interface on the loopback
  or a socket file: `POST /v1/reload` reads the `-peers` file again (as
  SIGHUP does), closing at once the sessions of clients removed or changed
  and what the server had opened for them; `GET /v1/users` gives each
  client's sessions, connections and bytes; `GET /v1/flows` each connection
  the server opened, under the client's name. The file stays the record.
  Nothing on the wire changed, and clients need nothing new.
- **A client with no inner address** (`ips = "none"` in the `-peers` file):
  one that only opens connections through the server, as yamabiko's proxy
  does, is served streams alone and has its packets refused. It is written
  out, not left out, and the server must take streams (`-streams`).
- **The reorder buffer can be set**: `-reorder-hold` (how long a missing
  datagram is waited for; 40 ms) on every command, where `tsubasa-tun`
  alone had it, and `-reorder-depth` (how many datagrams ahead of a missing
  one are held; 256, made a power of two). In yamabiko `reorder-hold` and
  `reorder-depth`, and on the panel's Settings page beside "Put packets
  back in order".
- **How far streams may run ahead of their readers can be set**
  (`-conn-window` on a `tsubasa-tun` server, `conn-window` in yamabiko and
  the panel's "Connection window"; 32M unless set). It is what a
  connection's streams may make the receiving end hold, all together; one
  stream has a quarter of it, so more lets one download go faster over a
  long, fast path. yamabiko told to keep within a memory limit takes a
  quarter of the limit instead: 9 MB on a phone, where it was 32.
- **An array in a configuration file (`-config`, `-peers`) may run over
  several lines**, each with a comment of its own. It had to be on one line.

### Changed

- **What the two ends tell each other beside the traffic rides behind the
  traffic, and goes when it changes or when it is asked for.** Before, each
  kind of word had a datagram of its own and a clock of its own: what had
  arrived was reported every 20 ms or 250 ms by the end that received, the
  error correction wanted was said again every two seconds, the sizes to
  keep out of after every handshake, a server's ports by question and
  answer, and a relay told the client of the chain beyond it every two
  seconds whether or not anybody looked. Now:
  - What an end asks of its peer or says of itself (the repairs it wants,
    the sizes to keep out of, its ports, its inner addresses, how often it
    wants reports) is said when it changes. Until the peer has acknowledged
    it, it rides behind every packet that has room for it, so that any one
    packet that arrives delivers it; where nothing is going it is sent by
    itself. A value that stands is not said again.
  - What has arrived is reported to an end that measures its sending, as
    often as that end asked, while its packets arrive, and not otherwise.
    A report rides the next packet going back where there is one.
  - A keepalive asks what has arrived on its path and is answered with a
    report: that the path is there, and how much of what was sent on it
    arrived, are one exchange.
  - A relay says how the chain beyond it is doing when it is asked, and a
    client asks while its scorecard or panel is being looked at.
    `tsubasa-middle -status` is gone.
  - Against 300.04 in network namespaces of one Linux host (60 ms round
    trip, 100 Mbit/s, error correction and obfuscation on; three rounds,
    which build went first turned round each time), a download through
    yamabiko: as streams 90.5 Mbit/s with either build on a clean path, and
    89.2 to 89.3 against 89.4 to 89.6 at 2 % loss; the adapter's way 77.5 to
    78.6 against 78.0 to 78.9 clean, and at 2 % loss, over ten pairs, 57.2
    (55.7 to 58.3) against 57.7 (56.8 to 58.6). CPU time for each byte
    within two per cent at either end. Twenty small requests took 61 ms
    (streams) and 121 ms (the adapter's way) at the median with either.
    Idle, three to six datagrams crossed each way in 40 s with either: the
    keepalives and their answers, which are now 41 bytes longer for the
    report in them.
  - Error correction after a clean path begins to lose 10 %, an echo test
    of 200 datagrams a second: neither build lost one. With retransmission
    requests off (`-harq=false`), so that only the redundancy asked for
    covers the loss, of the 1200 datagrams of the six seconds after the
    step 51 were lost on average, and 56 with 300.04 (three runs each).
- **One account of each path, and one rate control on it, for streams and
  for `-cc` alike.** The stream layer measured its own round trip, delivery
  and loss from its own reports, and `-cc` paced application datagrams by a
  controller of its own (Copa) beside it. Now each end keeps one account of
  each path it sends on, from the tunnel's reports, which count every
  datagram on the path; the stream layer's rate control, moved under it,
  decides how fast that path is sent on; the stream layer sends its packets
  by it, and `-cc` paces application datagrams by it. What follows from it:
  - The account reads the queue on the way out and the rate the far end
    took the bytes at by the far end's clock, so traffic coming the other
    way, which lengthens the round trip on the way back, slows nothing. An
    upload and a download at once over an emulated path of 60 ms and 100
    Mbit/s each way carry 178 Mbit/s between them, where 1.0.0-rc.3 carried
    167 and 300.04 165. (In builds of this generation before the change the
    upload went at half the path's rate: 49.7, below.)
  - What the rate control needs to know is whether the sender sends all
    the path takes. Streams say what waits behind them; application
    datagrams cannot, and the rate holding one back, or a queue on the way
    out, stands for it. Datagrams not sent because there was something to
    send (keepalives, reports with nothing to ride, a stream's
    acknowledgement alone) take no room on the path in the account and are
    not taken for a measure of its rate.
  - The stream layer's report says which packets arrived and what is held
    of each stripe, and nothing of the path: the tunnel's report goes with
    it. The count of the tunnel's that went back beside it is gone: the
    account has it.
  - In network namespaces of one Linux host (60 ms round trip, 100 Mbit/s
    each way, error correction and obfuscation on; which build went first
    turned round each time), against this generation before the change: an
    upload of 60 MB through yamabiko while a download ran read 84.4 and
    87.0 Mbit/s (49.7 before), and the download beside it 88.8 and 88.9
    (90.0); an upload by itself 89.2, and a second after a download 89.3,
    as before. A download as streams read 91.0 to 91.1 Mbit/s on a clean
    path (90.4 to 90.5 before) and 89.6 to 89.9 at 2 % loss (89.1 to 89.3),
    four rounds each, with the two changes below; the bottleneck's queue
    held 45 to 200 kB beyond what its delay holds, where it held 360 to 520.
    With `-cc` the adapter's way read 77.8 to 78.6
    Mbit/s (15.9 to 16.4 before, 78.8 without `-cc`), and small requests
    made during it took 0.18 to 0.24 s at the median (0.52 to 0.54 before,
    0.41 without `-cc`, 0.12 s on the idle path).
- **A stream keeps a few milliseconds of queue at the bottleneck while it
  cruises, and empties it only when its round trips say the path may have
  changed.** Measured by when its packets arrive, the path's rate leaves
  nothing over to wait in a queue, and the path waited for the sender at
  every gap its pacing left -- it sends in bursts a millisecond apart, and
  wakes late now and then: on a clean path it read 0.2 % less than the
  rate it had overestimated before, which kept 30 to 40 ms of queue. Now
  the sender tells the rate how long its pacing holds it back with data to
  send, and cruising the rate keeps that much queue on the way out (1.6 to
  2.1 ms, measured), where the last probe showed the path queues what is
  sent above its rate rather than dropping it. A round trip no longer than
  the shortest by more than that queue says the shortest still holds:
  ProbeRTT, which empties the path every ten seconds and sends at half the
  rate for a fifth of a second, now comes only when they stop coming.
- **The loss a stream's repairs are sized by follows the path, not
  chance.** Whether the last 64 packets showed the path changing was asked
  after every packet, of a count that is far from normal at a few per cent:
  three standard errors is five lost of 64 on a path losing 2 %, which
  chance gives one window in a hundred. It was answered yes several times a
  second at 100 Mbit/s, and the repairs were sized for under 0.4 % a tenth
  of the time and over 6 % another tenth. Now the question is the exact
  chance of the count, at one in two thousand: seven lost there, while a
  path that begins to lose a fifth is still seen at its third loss and one
  that stops after 64 packets. Of 400 000 packets lost at 2 % at random the
  share sized repairs between 1.1 and 3.1 % ninety-eight times in a hundred,
  where it was between 0.9 and 3.7 %. At 2 % loss on the emulated path the
  bytes on the wire for each byte read went back to what they were before
  the account (above): 1.071 to 1.077.
- **A client of a server of several clients says which inner addresses it
  holds, and is reached at them at once** (`tsubasa-tun`, yamabiko; over
  UDP, under TCP headers and over the TCP transport alike). The server
  learned an address from the first packet sent from it, so a node that
  listens and does not speak could not be reached until it spoke, nor one
  whose program had been started again and had sent nothing since. What a
  client says is taken as far as its password may hold it (`-peers`).
  - With real devices in namespaces, a server with `-client-to-client` and
    two clients that send nothing of their own: one client's pings to the
    other were lost 5 of 5 with 300.04, and again 5 of 5 after the other's
    program was started again; with this build none of either five.
- **A client finds out that its server no longer answers by asking, not by a
  clock, and goes to another server only when that one answers and its own
  does not.** It gave its server up after five seconds without anything from
  it while it was sending (`-failover`), and when idle after a keepalive had
  gone fifteen seconds unanswered. Now a report of what arrived that is a
  round trip late, past the interval the client asked for reports at (250
  ms; 20 ms where it measures its sending), is followed by keepalives that
  ask for an answer at once,
  each a round trip and four times its variation after the last. Once more
  go unanswered in a row than chance would leave so less than once in a
  million, every way to the server is taken for gone. Chance is what the
  path has lost each way; for a path not yet counted, what the session's
  other paths have lost; with none to go by, every other packet. On a clean
  path that is two or three questions; on one that loses half its packets on
  the way back, twenty. The client then asks its server for a new session
  and, with several servers and something being sent, the next one as well.
  It takes the next one's only when its own server has not made one in as
  long as making one with it took the last time, and a round trip more, and
  a new session at all only when the silent one has not answered meanwhile,
  nor when asked again once the new one shows that the way carries: a line
  that carried nothing for a while answers them all when it carries again,
  and the client stays with its session, its server, and the connections
  that leave by that server. An idle client asks with its keepalive, and
  finds out as soon as one goes unanswered. With `-transport auto`, UDP that
  answers again as the fake-TCP probe gets through stays.
  - For that, a single-client server (`tsubasa-tun -mode server` without
    `-multi`) takes a session for its client's when the client's streams
    come by it, as when its datagrams do, and the post-quantum exchange
    that begins every session ends with a packet of no frame rather than a
    keepalive. A session that a client made and left unused took the place
    of the one it went on with, and one of a client that sent only streams
    was closed when the client made another.
  - A session takes back an inner address that another session of its
    password holds once the server has asked that one whether it is there
    and had no answer, not after it has been silent for 2.5 s (half the old
    `-failover`); one that answers keeps the address. The session takes it
    by what it sends as well as by its keepalives: a client whose reports
    come in time asks nothing. In a test, the other session stopped, the
    address came back in 1.2 s, where the silence alone took 2.3 s or more.
    Over UDP and over the TCP transport alike.
  - In network namespaces of one Linux host (60 ms round trip, 100 Mbit/s
    each way, error correction and obfuscation on), against the build
    before this change, which went about it as 300.04 does:

    | | before | now |
    |---|---|---|
    | an idle client after its server was started again: a new session after | 22.5 s | 4.7 to 9.4 s, as its next keepalive went |
    | 50 datagrams a second to the first of two servers, which stops answering: echoes back after | 5.5 s | 1.0 s |
    | the same, the line carrying nothing for 1 s | stays | stays |
    | a download through yamabiko, the line carrying nothing for 0.3, 1 and 3 s: lost against the rate before, in the 4 s after | 0.17, 0.09, 0.48 s | 0.10, 0.09, 0.23 to 0.26 s |
    | 60 s of 20 datagrams a second, and 60 s idle, on a path that loses 30 % each way | none given up | none given up |
- **A client of a server that gives each client a password of its own
  (`-peers`) is tried under its own password first when it comes back from
  another port of the same address.** Each session a client makes comes from a
  socket of its own. The server remembered the password by address and port,
  so a client's next session was tried under every password in turn -- about
  0.7 us each without the obfuscation, 0.1 us with it -- and, while datagrams
  from strangers had spent the time allowed for such trials, it waited. The
  password is now remembered by address as well, past the session.
- **Over the TCP transport an end takes the stream for gone when what it
  asked goes unanswered, not after twenty seconds of silence.** Each end
  sent a keepalive that asked nothing every five seconds and dropped the
  stream after twenty with nothing from the other, owed or not. Now each end
  hears of what it sends and asks when a report is late, as over UDP; a
  client that has sent nothing for about five seconds asks whether the
  stream is there, and a server answers it with a question of its own --
  what it learns how late answers come by, sending little -- and asks a
  client it has heard nothing from for longer. A stream loses nothing but
  sends again what the path lost, waiting twice as long each time: a
  question over one is asked again after twice the last wait, up to the five
  seconds, and the other end is taken for gone after as many unanswered as
  chance would explain less than once in a million, by how often its
  answers have come late. A client's next session starts from that count.
  - In network namespaces of one Linux host (60 ms round trip, 100 Mbit/s),
    against the build before, two rounds each, the line made to drop
    everything:

    | | before | now |
    |---|---|---|
    | 10 s into a download through yamabiko: the client drops the stream after | 22.4 s | 5.9 to 7.6 s |
    | the same: the server lets the stream go after | 22.1 s | 2.2 to 2.7 s |
    | after 60 s idle: the client drops the stream after | 14.8 to 17.3 s | 4.4 to 5.6 s |
    | the same: the server lets the stream go after | 14.6 to 17.1 s | 7.8 to 7.9 s |

    With 1 % lost each way, 60 s of download read 2.7 and 2.9 Mbit/s against
    2.5 and 2.9, and neither build dropped a stream that was there.

- **yamabiko does not start when it cannot keep the machine's IPv6 off its
  own interfaces and the machine sends IPv6 out by one of them.** It said so
  in its log and went on, and IPv6 then left beside the tunnel. A machine
  with no IPv6 way out has nothing to keep in and starts as before, saying
  so; `route.ipv6 = "direct"` lets IPv6 bypass the tunnel knowingly. In
  network namespaces, the route taken already so that it could not be made,
  this build stopped and named the interface IPv6 would have left by, where
  the one before went on; with IPv6 switched off, and with the route made,
  both started.
- **A session made in another's place starts its path where the other's
  account had it** (`-hop`, a new session after silence, a server's session
  in another's place), at each end: under the streams that go on across it,
  it found the rate again from the initial window. The jump is Careful
  Resume's (RFC 9959), which a new stream connection already made from a
  server's memory of the client's path: it is checked against the first
  round trips, and one unlike the remembered retreats. A sender of datagrams
  under `-cc`, which cannot say what waits, jumps once the rate has held one
  of them back. In network namespaces (60 ms, 100 Mbit/s), a 100 s download
  through yamabiko hopping every 20 s or so: each session change cost 1.9 to
  2.0 MB of the rate, and costs 0.65 to 0.86 MB; the download read 91.5
  Mbit/s against 90.8.
- **`-transport auto` is on fake-TCP where fake-TCP delivers more, and comes
  back.** A client went to fake-TCP when UDP lost 15 % of its packets or
  more and a TCP connection got through, and stayed for good; UDP that a
  path holds to a rate, which shows a few percent of loss once the senders
  have slowed to it, never moved it, and a path that loses a fifth of
  everything moved it for nothing. A client now counts what the application
  gets of each wire: when UDP has lost packets and is carrying traffic, the
  session is made on fake-TCP, and stays only if each of four two-second
  counts there is clearly above what UDP did, by more than UDP's own counts
  differ among themselves (or equal, with a round trip as clearly shorter);
  the first that is not sends it back. After four that are, the session
  goes back to UDP for two counts, and to fake-TCP for good only if UDP
  delivers less again than fake-TCP's least: a download that has not come
  to its rate grows on whichever wire it is on. From fake-TCP, UDP is tried
  the same way, by the clock. A wire that is no faster has the session four
  seconds in ten minutes. UDP that answers nothing is left as before, as
  soon as a fake-TCP connection gets through. Between network namespaces,
  30 Mbit/s and 30 ms, with UDP held to 5 Mbit/s: a download at 27 Mbit/s
  from its eighth second to its seventeenth and from its twenty-eighth on,
  where it stayed under 3; with 3 % lost on both wires and nothing held,
  23.6 to 23.8 Mbit/s with `auto` and 23.7 with `udp`; with UDP dropped
  mid-download, the session on fake-TCP six seconds later. Over a real path
  of 230 ms that holds both wires to one rate, eight downloads of a minute:
  none ended on fake-TCP (five trials were won by the download's growth,
  and undone when UDP was seen to deliver as much), and they ran as fast as
  with `udp`. In yamabiko this is `transport = "faketcp-auto"`.
- **The scorecard reads each path's own account, each way.** It showed a
  rate estimate whether or not the path had been full, a round trip with
  this end's own queue in it, a loss that was the error correction's
  estimate and so nothing without it, and nothing of the way out or of the
  time nothing got through. Now each path says what this end's way out
  carries with the path full, or at least what it was seen to carry; what
  came and went on it; its round trip split into the path's own, this end's
  queue and the rest; and what each way lost. Repair is counted against the
  datagrams that came, and the time the session's every way went unanswered
  counts as all lost, in the score as on the card. Checked in network
  namespaces against a path of known behaviour (20 Mbit/s down, 5 % lost on
  the way out and 1 % on the way back): 19.2 Mbit/s came at most in a
  second, 4.7 to 5.1 % and 0.9 to 1.1 % lost; an idle window scores 100.
- **Error correction with AVX2 does the last bytes of a packet with the
  rest**, where a packet's length is no multiple of 32: up to 31 bytes went
  through a table one at a time. It takes 64 bytes a turn, not 32. This is
  for processors without GFNI. On one core of a Xeon E5-2690 v4, and of a
  Xeon with AVX-512 and no GFNI:

  | | E5-2690 v4 | the other |
  |---|---|---|
  | 1302 bytes times a coefficient, added to others | 78 → 48 ns | 66 → 46 ns |
  | a repair of a stripe of 64 packets of 1302 | 7.5 → 6.2 µs | 6.4 → 5.4 µs |
  | one packet of the 64 rebuilt | 18.4 → 15.7 µs | 16.2 → 14.4 µs |
  | 8 repairs of 32 packets, in the packet layer | 30 → 24 µs | 28.7 → 25.9 µs |

### Removed

- **Repairs that rode in the padding of data** (the FECDATAR frame, 0x0C).
  Where the peer lost more than three packets in a thousand, a generation's
  repairs were held to ride in the padding of the data that followed; one
  too large for that -- any repair of a full-size packet -- went at the
  next flush, up to a flush interval (25 ms) after the generation it
  repairs. Every repair now goes as a datagram of its own when its
  generation closes. Over an emulated path of 100 Mbit/s and 60 ms (six
  runs each): a download with the inner TCP on BBR 74.7 → 76.7 Mbit/s at
  1 % loss and 66.2 → 69.0 at 5 % (p = 0.004 each), on cubic 74.5 → 76.5 at
  1 % (p = 0.02); fewer bytes on the wire for each delivered (×1.29 → ×1.26
  at 1 %, ×1.51 → ×1.46 at 5 %); the time of a 64 kB response and what a
  UDP stream loses no different. With loss in bursts no difference could be
  told.
- **`-autotune` no longer tries a floor of three repairs.** It tried the
  usual least (one repair to a generation) against three and kept whichever
  the scorecard had higher; the scorecard counts what is lost after repair
  and jitter, and no rate. Measured over emulated paths (one run each,
  inner TCP on BBR): with the floor at three a download is 2 % slower on
  average (from 5 % slower to 1 % faster over six paths) and a 64 kB
  response takes as long. The repairs asked still follow the loss counted,
  and never fall below one to a generation unless the path has earned a
  rest; `-fec-min` still sets a floor by hand. `-autotune` chooses the
  obfuscation's prefix, as before, and does nothing without `-obfs`.
- **`-failover`** (`tsubasa-client`, `tsubasa-middle`): there is no time to
  set. What was put to the server going unanswered gives it up (above).
- **`-cc-compete`** (`tsubasa-client`, `tsubasa-server`, `tsubasa-middle`)
  and yamabiko's `cc.compete`, with the panel's switch for it: the
  competitive mode of the controller `-cc` no longer uses. yamabiko still
  reads the key from a file that has it, and does nothing with it.
  `-autotune` no longer sweeps that controller's aggressiveness.
- What was kept for clients and servers of 1.0.0-rc.2 to rc.2.5 (a session
  without streams, and a line in the log naming the release): they speak
  version 1 only, and are told so in the handshake.
- **`-diag`** (`tsubasa-client`): the record of where loss survived the
  error correction, which the code was chosen by. Nothing else turned it
  on, and the receive path called into it for every packet.

### Fixed

- **A datagram behind one that is lost waits one hold, not up to two**
  (`-reorder`, on by default). The buffer that puts datagrams back in order
  is now made as a processor's reorder buffer is: a ring with a slot for
  each number from the head on, a datagram taking its slot whenever it
  comes, and datagrams leaving from the head alone, in order, the moment
  the head's slot is filled. Only the head is ever waited for, so the buffer
  has one time to keep -- a hold after the first datagram behind the missing
  one arrived -- and the server sets a timer for exactly that, where a clock
  ticked once a hold for the life of every session and gave the missing
  datagram up at whichever tick came next. With a hold of 150 ms, five
  datagrams each behind a lost one waited 272 to 274 ms; they wait 150.1 to
  150.6 ms. A datagram in order passes through in 2.7 ns with no allocation
  (12.3 ns and one before), and one that arrives ahead of its turn in 4.1
  (30.2). The client's receive loop no longer sets a deadline before every
  read for the buffer's sake.
- **The first request of a session is not held up by a first packet that
  was.** The first packet of a flow may wait on its way, for a neighbour's
  address to be found or for a router to make the flow's state, and the
  handshake's round trip has that wait in it. A session's first timers went
  by it: a packet lost at the start was sent again after three such round
  trips. They go by the shorter of the handshake's round trip and that of
  the key exchange which follows it. Between network namespaces, 78 ms and
  100 Mbit/s, the server's address not yet resolved, a 64 kB response asked
  for as soon as the client was up (180 sessions of each): at 5 % loss 197
  → 170 ms on average, 3.7 → 0.3 s at the longest, and at 12 % 259 → 200 ms
  and 3.8 → 0.4 s. Half of the sessions take as long as before.
- **The TCP transport is made again at once when it has dropped** (stream
  transport: `-transport tcp`, the TLS look). The client waited a fifth of a
  second before its first attempt, and before that for the loop that reads
  the application to notice the session gone, which it did when its wait
  for a packet ran out: up to a second in which nothing crossed. A session
  that had carried the tunnel is now dialled again as soon as it ends, and
  the reading loop is told to look up. One that ends as soon as it is made
  still waits, as a failed attempt does.
- **A server with several addresses answers from the one a client sent
  to** (Linux). A server that listens at every address (`-listen :PORT`)
  answered from the address its routes chose. A client that had sent to
  another of the machine's addresses -- a second one on the same interface,
  an IPv6 address the kernel does not prefer as a source -- never heard the
  answer: its handshake timed out, while the server logged the session.
  Beside the socket open to every address the server now has one at each
  address its routes would not answer from of themselves, and answers a flow
  from the socket it came to, as a server with a range of ports already
  answered from the port. A server whose clients all come to the address it
  would answer from anyway looks nothing up for a packet, as before; a
  second server started on the same port is refused, as before. `-workers`
  now applies to a range of ports as well. As it was: an address the machine
  comes by after the server starts, and servers on FreeBSD, macOS and
  Windows, where the address can be named (`-listen ADDRESS:PORT`). Fake-TCP
  always answered from the address a segment came to.
- **A server with no IPv4 route can be a gateway** (`tsubasa-tun -gateway`,
  Linux and FreeBSD). A host with IPv6 only was refused: `gateway setup: no
  default route`, and the server did not start. With no IPv6 route it had
  always started, saying that the tunnel's IPv6 network reaches the server
  and nothing beyond it; a family with no way out is now told so for IPv4
  as well, and the other is forwarded.
- **A client far from a server of one client connects** (`tsubasa-tun`
  without `-multi` or `-peers`). A client whose handshake is not answered
  within a quarter of a second sends another, and takes the answer that
  arrives first. The server closed every session the client had not yet
  sent on as soon as it made a newer one, so where the handshake took
  longer than that, the path and the server's own work together, the
  session the client had taken was gone before its first datagram arrived:
  the post-quantum exchange went unanswered, the client dialed again eight
  seconds later, and the same happened again, without end. The server now
  closes the sessions the client did not take once it is heard on the one
  it did. On emulated paths of 300 and 500 ms a client connected at once,
  where it never did. 300.07 and earlier have this; servers of several
  clients do not.
- **Streams nobody reads no longer stop the rest of their connection**
  (streams). What a stream was let send cannot be taken back, and four
  streams opened and never read, or four downloads paused while they ran
  fast, came to hold all of the connection's window: nothing more went on
  any stream until one of them was read. A sender now uses what it was let
  send a piece at a time: each time the far end speaks of a stream, which
  it does as the stream's reader reads, it may send on it a quarter of what
  the other streams leave of the window, and no more until it speaks
  again; the far end speaks again at the latest once the reader has read
  an eighth of what is free, and renews the connection's window by that
  eighth, not by an eighth of all of it. Nothing on the wire changed.
  Through yamabiko's proxy and a tunnel server on an emulated path of
  100 Mbit/s and 160 ms, four downloads paused one after another: a fifth
  then read 0 and 1.3 MB in 10 s, and now 114 MB, as fast as one alone. In
  the stream layer's tests, with the windows scaled down to 2 MB: after ten
  streams never read, a stream opened next delivered 256 kB within 5 s,
  where it delivered nothing; a download going on beside them kept going,
  where it stopped.
- **A server that stopped while a stream packet was on its way logged that
  the client talked to another, and told it so.** The packet started a stream
  connection under the stopping server's context, which ended at once; the
  client's next report reached a second one, which had sent nothing. A
  stopping server starts no stream connection.
- **A stream's start reaches the path's rate on a path that loses half its
  packets or more at random** (streams). With nothing yet made up for, what
  arrives of a start's doubling grows by a sixth a round where three packets
  in five are lost -- less than the quarter that says the path is not yet
  full -- and a round that lost more than it delivered was taken for one past
  a limiter, as every round is past half lost. The start ended far below the
  path's rate, and climbed from there a quarter every eight round trips. Now
  drain, sending below the rate once the start's queue is gone, is a point of
  the path's curve beneath the start's top: when it loses the share the top
  did, chance aside, the start ended on the path's line, not at a knee, and
  begins again with the loss made up for; when the top lost markedly more,
  or the start ended on a queue, it is over. A round of a start is past the
  knee when it loses more than chance makes of the share lost below the
  rate, once that is measured; and what a start sends counts for nothing of
  the path's own loss, sent above its rate as it is. In simulation (40
  Mbit/s, 160 ms, a 100 ms queue, the first six seconds, twelve runs each),
  against the build before this change:

  | random loss each way | estimate at 6 s, median | runs below 15 Mbit/s | read |
  |---|---|---|---|
  | 50 % | 40.0 / 40.0 | 3 / 0 | 16.0 / 24.8 Mbit/s |
  | 60 % | 11.3 / 40.0 | 7 / 0 | 4.7 / 24.3 |
  | 70 % | 5.8 / 40.0 | 10 / 1 | 2.5 / 20.2 |
  | 75 % | 4.8 / 40.0 | 10 / 1 | 2.1 / 13.0 |

  (The run left below at 70 % and at 75 % is one whose stream never opened.)
  At 100 Mbit/s and 60 or 70 % lost, eight runs of ten seconds each all
  reached the path's rate, where four and five did not. Limiters and queues
  are overdriven no more than before; through yamabiko over an emulated path
  of 100 Mbit/s each way, downloads clean and at 2 % loss, uploads and `-cc`
  as fast as before. (The cause, and the cases: aborkun, pull request 20.)
- **A download on a path that loses most of its packets does not stop at
  the end of its first window** (streams). The end that reads tells the
  sender how far its reader has read, and sized the repairs that go with
  what it tells by the loss of its own way: which it had not counted, having
  sent next to nothing. So those went with no repairs. On a path losing 60 %
  each way the first five were all lost one time in thirteen, and the sender
  stood at 8 MiB until a probe timeout said it again. An end that has
  counted nothing of its own way sizes by the way back, as it has counted
  the peer's packets. Simulated, 200 downloads each over a 160 ms path:

  | path | stopped at the first window | mean rate, Mbit/s | the slowest tenth, from |
  |---|---|---|---|
  | 40 Mbit/s, 60 % lost each way | 10 → 0 | 23.7 → 25.2 | 18.9 → 24.0 |
  | 40 Mbit/s, 70 % | 25 → 0 | 18.2 → 21.1 | 11.2 → 19.0 |
  | 100 Mbit/s, 70 % | 3 → 0 (under half the median: 28 → 11) | 56.7 → 63.6 | 12.3 → 61.5 |

  Of the 11 left at 100 Mbit/s and 70 %, seven never opened. Found in the
  simulation, where an end hears what became of its packets only with the
  connection's own reports; in a tunnel the session's reports come besides,
  so fewer connections went without. Not measured on a real path.
- **A stream on a path that loses seven packets in ten or more is opened,
  and does not stand after its first flight** (streams). What a report says
  for the first time -- what arrived, what was given up -- went once: while
  the sender sends, the next report makes up for one lost, but the report of
  a flight after which the sender waits to hear is followed by nothing.
  Lost, it left the sender to a probe timeout, then one twice as long. Such
  a report now goes as many times as it takes for one to arrive on the path
  as it is counted (once where nothing is lost; the others by themselves, a
  little apart, and only while nothing else arrives), and the tunnel's
  report of the path goes with each: it too had gone once, and a sender that
  heard of its packets from the stream's report alone still counted them on
  their way, and its window stayed shut. Simulated, 200 streams each over a
  160 ms path of 40 Mbit/s:

  | lost each way | never opened in 6 s | read nothing | under half the median rate | mean rate, Mbit/s |
  |---|---|---|---|---|
  | 70 % | 6 → 0 | 8 → 0 | 10 → 1 | 21.2 → 22.7 |
  | 75 % | 37 → 0 | 48 → 0 | 54 → 2 | 13.8 → 19.8 |

  Of the other eighteen simulated paths none reads less by more than chance
  allows, but for one: behind a limiter of 9 Mbit/s with a burst of 1.5 MB
  and no other loss, 0.8 % less is read (p = 0.09) and 3.4 % of the packets
  are dropped by the limiter where 3.1 % were; behind two other limiters
  more is read or less waits. There the end that reads takes the limiter's
  drops for its own way's loss, having counted nothing of its own: in a
  tunnel the session's reports tell it sooner. Not measured on a real path.
- **Such a start is no longer left far below the path's rate by a few dozen
  packets, and a stream behind a limiter no longer sends for the limiter's
  burst** (streams, `-cc`). Whether a start stopped on the path's line or
  past its knee was asked of the few dozen packets drain sends below the
  rate, with the share they lost taken for the path's own, exactly. Where
  they happened to lose a third on a path that loses three fifths, the
  start was taken to be past a knee and not begun again, or begun again
  making up for a third: one start in eight to ten stayed at a few Mbit/s
  of a hundred. And behind a limiter, where the verdict was right, nothing
  was done with it: the burst a limiter saves up while less is sent was
  measured as the path's rate, and sent at until loss had said otherwise
  for seconds. Now the counts are compared as the samples they are -- the
  start's top against drain, and against the start's own earlier rounds,
  which are the same curve at lower rates and many more packets. Past a
  knee, the knee is held at once (where a gain cycle carries enough packets
  to judge it); on a line the start begins again, making up for the share
  of all that was counted. In simulation, 200 runs of each, the build
  before against this one:

  | path | runs that read under half the median | read, mean | limiter dropped |
  |---|---|---|---|
  | 100 Mbit/s, 50 % lost | 25 → 0 | 64.3 → 72.5 Mbit/s | |
  | 100 Mbit/s, 60 % | 19 → 0 | 64.3 → 71.1 | |
  | 40 Mbit/s, 50 % | 23 → 1 | 22.8 → 25.1 | |
  | limiter 9 Mbit/s, 50 % lost | 4 → 0 | 8.59 → 8.86 | 8.2 → 6.7 % |
  | limiter 9 Mbit/s, 5 % | | 9.06 → 9.18 | 9.4 → 2.9 % |
  | limiter 9 Mbit/s, 1 % | | 9.11 → 9.32 | 9.0 → 3.0 % |
  | limiter 9 Mbit/s, none | | 9.27 → 9.38 | 18.4 → 3.1 % |

  Behind the limiter with nothing and with 1 % lost at random, what arrived
  waited 195 ms where it waited 308, and 297 for 332, behind what had not.
  None of twenty cases reads less or waits longer than before. At 70 % lost
  one start in seven is still slow, as before; some of those read 8 MiB and
  stop, which is a stream's window and not its rate. Both are open.
- **A stream with more than 16384 packets on their way keeps being
  measured** (streams). A path's account remembered its last 16384 sends,
  and a report of a packet further back measured nothing and let nothing
  more go: 520 Mbit/s at a round trip of 300 ms, 980 at 160. It remembers
  as many as its window lets be on their way. Found by reading, not on a
  path that fast.
- **What a stream asks of every packet costs an eighth of what it did**
  (streams): whether the last 64 packets lost as many as the path has been
  losing was answered by working out every possible count, 436 ns and an
  allocation for each packet; it is 51 ns and none.
- **An upload after a download begins at the path's rate** (streams). An end
  that only acknowledges a download sees the download's queue in the round
  trips of its own packets, on the way back. The stream layer took that for a
  path it had filled itself, and ended its opening phase at the rate of the
  acknowledgements: an upload after that climbed from there a quarter at a
  time, three seconds to the path's rate, and a short one was over before it
  got there. A round in which an end has nothing to fill the path with now
  says nothing about how full the path is. Over an emulated path of 60 ms and
  100 Mbit/s each way, 60 MB uploaded through yamabiko: 89.4 Mbit/s by
  itself; one and six seconds after a download of twelve seconds, 62 and 52
  to 60 before, 89.3 now. 300.04 and 1.0.0-rc.3 have it.
- **`-cc`: an application that sends one datagram and waits for the answer
  is answered.** The pacing rate was capped at what the path was measured
  to deliver, and a stream that sends little is measured to deliver little:
  a request at a time, a keepalive every few seconds, or the handshake that
  every session begins with. The pacer was held to that, shed whatever
  needed more than 50 ms of tokens at such a rate, and with less delivered
  less was measured. Over a path of 30 ms each way, of 150 exchanges of one
  1200-byte datagram at a time two were answered and then nothing passed,
  keepalives included. What a sender that sends less than the path takes
  delivers is no longer taken for the path's rate (above), and a datagram
  that follows a silence goes at once whatever the rate. The same
  exchanges: 150 of 150, then 14 of 14 sent one a second, then 40 of 40, each within 62 ms.

## 301.01 — 2026-12-21

Nothing on the wire changed: 301.01 and 300.07, 300.05, 300.04 or
1.0.0-rc.3 work together as those do.

### Changed

- **Error correction on a Mac with an Apple processor uses the processor's
  matrix unit (AMX).** The stream layer's repairs and the rebuilding of
  what was lost add every packet into up to three repairs or lost pieces at
  once. Apple does not document the unit and it has no exclusive-or, but
  one of its instructions counts the bits that two vectors share, and a
  product over GF(2) is the parity of those bits. Whether a Mac has the
  unit is found by trying it once at start; where it has none, NEON does
  the work as before. With fewer than 16 packets NEON does it too, as fast
  there. On an M1 (GitHub's virtual machines), a stripe of 256 packets of
  1398 bytes:

  | | 300.07 (NEON) | 301.01 (AMX) |
  |---|---|---|
  | a repair, three made at a time | 19–22 µs | 7–9 µs |
  | a repair made alone | about 20 µs | 14–15 µs |

- **Error correction on arm64 with NEON adds two runs of 16 bytes a turn.**
  A symbol of 1200 bytes times a coefficient added to another in 64.9 ns,
  not 70.7, on a Neoverse-V3; more on a core that does not reorder, as a
  Cortex-A53 or A55.
- **A packet's frames, up to four, take no allocation** in the stream
  layer: a packet of data and its MEMBER no longer cost two as they arrive
  or are rebuilt. (By PatchouliTC, pull request 22.)

## 300.07 — 2026-12-20

Nothing on the wire changed: 300.07 and 300.05, 300.04 or 1.0.0-rc.3 work
together as those do.

### Changed

- **The packet layer's error correction makes its repairs without copying
  each source first.** Each repair copied every source into a zeroed scratch
  symbol before multiplying it in; now the length and the source are
  multiplied in where they are, the repairs of one call share one
  allocation, and an encoder that keeps no generation reuses its buffers.
  A generation of 32 with 12 repairs: 1.3 to 1.4 times as fast with AVX2,
  1.2 times with NEON, and with one encoder reused 64 allocations become 3.
  (By aborkun, pull request 18.)
- **Error correction on arm64 with plain NEON loads what it adds to beside
  its source**: a symbol of 1200 bytes times a coefficient added to another
  in 838 ns, not 1012, on a Cortex-A53. (By aborkun, pull request 17.)

### Fixed

- **A stream whose packets arrived behind one lost before them is let go
  once both ends close it** (streams). Until it has heard how many packets
  a stripe has, the far end says how many of them it holds, not that the
  stripe is whole. A sender told it held them all took no note of what
  those packets carried, so their bytes and the stream's end were never
  acknowledged, and the closed stream was kept for as long as the
  connection lasted. (Found by aborkun in pull request 16.)

## 300.05 — 2026-12-20

Nothing on the wire changed: 300.05 and 300.04 or 1.0.0-rc.3 work together
as those two do.

### Changed

- **Error correction on AVX-512 with GFNI reads each packet once for up to
  four repairs or lost pieces, and where it lies.** The stream layer codes
  each packet as two halves. Making a stripe's repairs read every half once
  a repair, after the sender had copied the stripe out for its first;
  rebuilding read every half that arrived once for each half lost, or
  copied them all first. Now up to four repairs, or four missing halves, are
  made in one reading, and halves of up to four lengths (a stripe's have
  two) are read where they lie; others are copied first. The packet layer's
  rebuilding goes the same way. On a Ryzen 9 9950X3D, one core, stripes of
  packets of 1201 bytes:

  | | 300.04 | 300.05 |
  |---|---|---|
  | a stripe of 64 packets sent, with 28 repairs | 43 µs | 10.7 µs |
  | a stripe of 256 sent, with 28 repairs | 176 µs | 33 µs |
  | 1 lost packet rebuilt, of 64 / of 256 | 4.5 / 16.7 µs | 1.7 / 4.7 µs |
  | 4 rebuilt, of 64 / of 256 | 19.5 / 67–88 µs | 6.0 / 12.7 µs |

  The other kernels do as they did.

## 300.04 — 2026-12-20

### Added

- **Clients of one server reach each other** (`-client-to-client` on a
  `tsubasa-tun` server). A packet from one client for another's inner address
  is handed to that client by the server itself: on any system, with or
  without `-gateway`, and whichever way each client came (UDP, under TCP
  headers, the TCP transport, through a chain of relays). The inner addresses
  a password may use (`-peers`) hold as before.

- **IPv6 inside the tunnel** (`-tun-addr 10.9.0.2/24,fd09::2/64` on
  `tsubasa-tun`). A second address after a comma gives the TUN an IPv6
  address beside its IPv4 one; `-routes` takes IPv6 networks (`::/0` for all
  of it, as two halves, a server it covers kept on its own way); and
  `-gateway` forwards and masquerades the IPv6 network as it does the IPv4
  one, by ip6tables or, without it, a table of nft's. The tunnel itself
  carried IPv6 packets before; what was missing was the addresses, the routes
  and the gateway. Turning IPv6 forwarding on makes Linux stop taking router
  advertisements, by which a server may have its own IPv6 route: the gateway
  keeps them coming on that interface, and puts both back as they were on
  exit. FreeBSD's gateway does the same with pf, the IPv6 network leaving as
  the address of the interface of the IPv6 default route. Run on Linux,
  FreeBSD and Windows; on macOS the address and the routes have passed
  their test on a Mac, as root (CI's runner, after the tag), and
  `tsubasa-tun` itself has not run there. Windows and macOS
  are clients: neither is a gateway. yamabiko carries it too, with
  `route.ipv6 = "tunnel"` (its changelog).
  - Run with real devices in network namespaces of one Linux host, a server
    with two clients and a namespace beyond it: each client reached the
    server's tunnel addresses and what lay beyond the server over both
    families, the second only through the gateway's masquerading (nft's);
    after the server's exit forwarding, router advertisements and nft's
    tables were as before. On a second host the same with iptables and
    ip6tables, whose rules were gone after it.
  - FreeBSD 14.5 in a virtual machine: as a client of a Linux server it had
    the address and the two halves of `::/0` on its TUN and reached the
    server over both families, and the routes went with it; as the server
    and gateway of a Linux client, the client reached what lay beyond it
    over both families through pf's rules alone, and after its exit
    forwarding, pf and its IPv6 default route were as before.
  - With the server itself reached over IPv6 and a route that covers its
    address (`::/0`, or its own network): the address stayed on the default
    gateway it had, the tunnel carried both families and was still there
    half a minute on, and the route went with the client. Linux (namespaces,
    the server beyond a router), FreeBSD (the virtual machine) and Windows 11
    (a real path, the address kept on the Ethernet adapter).
  - Windows 11, as a client of a Linux server across a real path: the
    adapter had both addresses, the IPv6 one usable at once, and the MTU for
    both families; an IPv4 and an IPv6 network were routed to it; the
    server's tunnel address answered over both families, three echoes of
    three each, in 218 ms; routes and adapter were gone after the client
    stopped.

### Changed

- **Version numbers.** This release is 300.04, not 1.0.0: see the top of
  this file. A package that carried 1.0.0-rc.3 is upgraded by it, and
  `go install ...@latest` takes it (`v1.300.4` there).
- **Without `-client-to-client`, a server keeps its clients apart.** A packet
  from one client for an address another holds is dropped, and a stream to
  such an address is refused. Before, the packet went to the system like any
  other, which on a Linux server with `-gateway` forwarded it back into the
  tunnel; and a stream to another client's address was opened by the server.
  A server whose clients are to reach each other now says so. In the same
  namespaces: with the option the two clients reached each other over both
  families; without it nothing passed, with forwarding on and the server's
  log naming the option; and the build before, with `-gateway`, let IPv4
  through.

### Fixed

- **FreeBSD, macOS: a server reached over IPv6 is kept on its gateway.**
  With routes that cover the server's own address (yamabiko's split tunnel,
  `tsubasa-tun -routes ::/0`) the address is given a route by the default
  gateway, which for IPv6 is nearly always a link-local address. The route
  was written without saying which interface that address is of, and the
  system took it for the loopback's: the client stopped with `1 requested
  routes missing after install` and left the wrong route behind. It is
  written in the system's own form now. Found and run on FreeBSD 14.5; on
  macOS such a route, written on a utun and read back, passed its test on a
  Mac (after the tag).
- **Two sessions of one inner address: the one that is still there is
  answered.** A server of several clients sent what was for an inner address
  to the session that had first sent from it last, and never looked again.
  One program with two of its clients on one server has two such sessions;
  when the later one's client was gone the other got nothing back for as
  long as it ran, its own keepalives answered all the while. Now a session's
  keepalive gives it the address where the one that has it has been silent
  for as long as a client waits before it asks whether its path is there
  (half of `-failover`); one that is heard keeps it. A client that sends and
  hears nothing asks with a keepalive already, and every client sends one at
  its `-keepalive`. With real devices, after the second client of an address
  stopped, the first lost 25 pings of 25 and never recovered; now 6 of 25,
  on the session it had. While both sent, the one that had the address lost
  none, before and after.
- **An idle client finds that its session is gone.** A client made a new
  session only when it was sending and heard nothing. One with nothing to
  send kept a session the server no longer had -- the server was started
  again, or had let the session go -- and could not be reached until it sent
  something itself: a machine that waits to be reached is such a client. Its
  keepalive now asks. Where the server answers keepalives (rc.3 and later),
  one that gets nothing back is asked again each second, and when that has
  gone on for as long as keepalives are apart (`-keepalive`, 15 s; no less
  than `-failover`) the client makes a new session, with the same server,
  once for each keepalive. An idle client is in no hurry, and on a line that
  loses much each second is one more chance: idle for half an hour on a link
  losing 20% and 30% each way it took a live session for gone 4 and 10
  times when it asked for five seconds only, and not once as it is now;
  each time it did, its inner addresses went with it to the new session and
  another client still reached it. With real devices, a server started
  again under an idle client: 35 s later the client had no session with it;
  now it has one 15 s after the keepalive that went unanswered. A client
  that has sent nothing since is still not known to others by its address
  until it sends: that waits for a change to how the tunnel's own messages
  are carried.
- **Error correction on AVX2 was held up at every call.** The AVX2 kernel
  loaded one of its constants with an instruction of the older encoding,
  after its tables were in the wide registers. A processor then stops to
  bring the two halves of those registers together, each call, for 60 to
  100 ns: more than the call itself. With that instruction in the newer
  encoding (and two like it folded away in the GFNI kernel), a symbol of
  1200 bytes times a coefficient added to another, and a generation of 32
  with 12 repairs:

  | processor | 1200 bytes | 64 bytes | 32 with 12 repairs |
  |---|---|---|---|
  | AMD EPYC 7K62 (Zen 2) | 147 to 57 ns | 97 to 10 ns | 1.76 times |
  | AMD EPYC Milan (Zen 3) | 138 to 36 ns | 108 to 7 ns | 1.94 times |
  | Intel Xeon E5 v4 (Broadwell) | 151 to 82 ns | 74 to 14 ns | 1.39 times |

  The table kernel, which was not touched, came within a twelfth of itself
  on each. A processor with AVX-512 and GFNI uses another kernel and was not
  held up. (Found, with the measurements that showed it, by aborkun in pull
  request 15.)
- **A delivery report could say it was held for 71 minutes.** A report says
  how long it waited after the packet it names arrived, and read the clock
  before taking the lock that arrival is written down under; a packet
  arriving in between made the wait negative, which went out as the largest
  number there is. The end that read it took that off a round trip and had a
  round trip of a microsecond, which stood as the path's shortest for ten
  seconds, for all that goes by it: the pacing of `-cc`, the autotuner, the
  first estimate a stream connection starts from. The clock is read with
  the lock held. (Found by aborkun in pull request 14.)
- **Streams: a remembered path whose first burst was short could be left
  unjudged.** A connection that starts at a remembered rate sends for one
  round trip unvalidated and is judged when what it sent then is accounted
  for. A burst short enough to be all accounted for in the turn that round
  trip ended in was never judged, since only a later report on those packets
  would have done it: the connection stayed held at half the remembered
  rate. It is judged when the round trip ends. In 36 starts on a simulated
  path it did not happen once without the change; the order of events it
  takes is there to be had, and is what the test drives. (Found by aborkun
  in pull request 13.)
- **Streams: where more than two thirds of what is sent is lost, the start
  no longer stays in drain.** Drain ended when what was in flight came down
  to what the path holds, the one counted as sent and the other as
  delivered. With random loss made up for, a sender past 65 % loss never had
  so little in flight, stayed in drain and watched its estimate fall. The
  mark is now the path's worth as sent. On a simulated path of 40 Mbit/s and
  160 ms started with the path remembered, six seconds went at 9.5 to
  10 Mbit/s at 70 and 75 % loss, still in drain at the end, and now at 21 to
  34; from 0 to 50 % loss nothing changed (eight starts each at 30, 40 and
  50 %: 28.3, 25.9 and 7.5 Mbit/s before, 27.8, 26.1 and 7.1 after, within
  the spread of either). (Found by aborkun in pull request 11.)

## 1.0.0-rc.3 — 2026-12-19

Wire protocol 1, as before, for the handshake and for packets: there an end
of this build and an end of rc.2 to rc.2.5 work together. Streams are not carried
between the two (see *Changed*).

### Added

- **The speed a host is sold at, told to it** (`-max-rate 100M` on a
  `tsubasa-tun` server; `max-rate = "30M"` in yamabiko's config, or *Upload
  at most* in the panel). What streams send then never goes above it on the
  wire, IP and UDP headers counted. A server's is shared by its clients:
  each packet takes its time at that rate, and its client's next waits for
  the end of it, so that clients that send all they can take turns and one
  that sends little leaves the rest to the others. Below it the rate is found
  as before, only no longer looked for above it. Packets are not
  held to it; unset, nothing changes.
  - On a real path to a host on a 100 Mbit/s port, 50 ms away, six 15 s
    downloads each by turns: with `-max-rate 100M` the server lost 0.16 % of
    what it sent where it lost 3.4 % without, sent 81 repairs a second where
    it sent 648, and the downloads ran at 88.8–91.7 Mbit/s against
    87.3–90.4. 1.0.0-rc.2.5 ran at 91.0–91.9: on a path that loses almost
    nothing, the repairs rc.3 sends ahead and what each packet carries for
    its stripe cost about that much.
- **A server on several ports, and a client that finds the flows that lose
  least, each way** (`-listen :15300-15307` on `tsubasa-server`,
  `tsubasa-tun` and `tsubasa-middle`: a range, 64 ports at most; nothing is
  set on the client). The routers between two hosts choose a flow's way by
  its addresses and both its ports, and choose again for the way back, so
  that two flows between the same hosts may lose very differently, and one
  flow differently each way. A client told of several ports keeps one flow
  more than it uses, on trial, to a port drawn from them. Each end measures
  its own sending on it (the loss the other end counts, and the delay on the
  way out, not the round trip), and moves its traffic to it when it is
  clearly better; a flow neither end takes up is drawn again, and a flow in
  use is never touched. The wait between trials grows with the number made.
  `-paths N` is then the most flows that carry traffic in each direction.
  - In an emulated network whose router sends each flow down one of four
    links by its ports, each way by a draw of its own, the links back losing
    25, 24, 8 and 26 %, with a UDP stream of 200 datagrams a second each way
    through `tsubasa-tun -fec` for four minutes: with one port the client's
    inbound loss stayed where its flow had fallen (23 to 27 % in the runs
    that began on a bad link) at 3.2 to 3.5 bytes on the wire for each
    carried; with eight ports it went from 23 to 27 % to 8 % in every such
    run, after one to six trials, and the wire cost from 3.2 to 2.3. No
    datagram was lost to the changes of flow. Where the good link lost
    nothing, the sessions on it sent no repairs: 1.24 to 1.26.
  - A session with several paths no longer takes a keepalive lost on a path
    that carries none of its traffic for a loss of its own. Counted so, a
    session whose traffic lost nothing was never told that it need send no
    repairs (see below, on a path that loses nothing) while any other of its
    paths lost.
  - Under the QUIC look each flow opens with a handshake flight; fake-TCP
    sessions do not try other ports. What is found belongs to the session:
    a new one (`-hop`, a reconnection) looks again.

- **Behind a fake-TCP server with a look, the look's site.** With
  `-look-site`, a stranger's connection to a fake-TCP port -- its SYN not a
  client's -- is answered by a userspace TCP stack (gVisor's, which the
  server now depends on) and carried to the site's TCP port of the same
  number: a prober talks to the site. The stack's packets go out with a
  Linux server's marks where its own differ: "don't fragment" on all, a
  SYN-ACK with Linux's window (65160 with timestamps, 64240 without) and IP
  identification 0, an identification that counts up after it, and a
  default Linux server's window scale, 7.
  - Between two network namespaces, the links' checksums made in full: a
    stranger's HTTP request to the fake-TCP port got the site's answer, and
    its SYN-ACK read as a default Linux server's (`win 65160`, `mss
    1460,sackOK,TS,nop,wscale 7`, TTL 64, ID 0, DF). yamabiko's requests
    through the server went through beside it.
  - On a real path of some 200 ms, with a public HTTPS site behind the
    server: a stranger's HTTPS request to the fake-TCP port was answered by
    the site, its certificate checked as valid for the name; yamabiko with
    the look, through the same port, fetched 4 MB at the path's limit.
- **Under a look, a fake-TCP server answers its clients' SYNs and no one
  else's.** It answered every SYN, and then said nothing to whatever a
  stranger sent: a port that takes a connection and never speaks is what a
  prober looks for. A client with a look now makes its flow's initial
  sequence number a token -- 16 random bits and 16 keyed by its password and
  the minute, as random to the eye as any stack's -- and the server answers a
  SYN only with a token under one of its passwords, within the handshake's
  allowance for clocks, and not one seen from another address. To a stranger
  the port is closed. Without a look nothing changes.
  - Between two network namespaces, the links' checksums made in full, a
    stranger's plain TCP connection to the port of a fake-TCP server with a
    look: before, it was taken and its data met silence; now its SYN is not
    answered. yamabiko's requests through the server went through on both.
- **Fake-TCP on a range of ports** (`-listen :15300-15307` with `-transport
  faketcp` or `auto`, on `tsubasa-tun` and `tsubasa-server`). One rule keeps
  the kernel's resets off the whole range, and each flow is answered from the
  port it came to. A fake-TCP client tries no other flows, having one, but asks
  for the ports and makes its next session on one that answers, as above: on
  fake-TCP a censor's reset with the right numbers ends the flow, and the
  block that follows it is of the server's port.
  - Between two network namespaces, a fake-TCP server on eight ports, small
    requests going through yamabiko's SOCKS port, the port the client was
    given blocked both ways: before, nothing was answered for the rest of
    the run (the server restarted in it); now requests were answered again
    10 s after the block, the session made on the next port.
- **A new session is made on a port of the server that answers.** A
  session's traffic goes over the flows to the server's other ports when the
  one it was made on dies, but each new session -- after the server
  restarted, the network changed, or the session was left for a new one --
  was made on the port the client was given. A censor that has judged a flow
  blocks everything from the client to that one port, for some minutes or
  for good, and the client could make no new session until then. A client
  now keeps the ports a server said it has: the next session goes to a port
  whose flow carries the traffic once every flow to the first is dead, and a
  handshake that goes unanswered sends the next to the server's next port.
  A flow on trial that dies is given up at once, and a port whose flow died
  takes no trial while there are ports that have not been seen to (a trial
  drawn to it held the search for 40 s).
  - Between two network namespaces, a server on eight ports, small requests
    going through yamabiko's SOCKS port: the port the client was given
    blocked both ways, and the server restarted 15 s later. Before, no
    request was answered in the minute after the restart; now 159 of 162
    were answered, the three that were not at the moment of the block.
- **A client can leave its session for a new one every so often** (`-hop 10m`
  on `tsubasa-client` and a client `tsubasa-tun`; in yamabiko `hop = "10m"`).
  At intervals drawn within a third of the one given, a session that has
  carried something is replaced as a reconnection replaces it: new source
  ports, a handshake of its own under whatever look is set, new keys and
  identifiers, the new session serving before the old is let go. Streams go
  on across it. What an observer sees is then a flow of minutes to one port,
  not of days. Off unless asked for. On an emulated path of 60 Mbit/s, hopping
  every 4 s where one would every few minutes, a 60 MB download ran at 49 to
  51 Mbit/s against 52.5 to 53 without: some 0.2 s of transfer a hop, and a
  response under way across one took another round trip.
  Through the adapter (`tsubasa-tun`, a server for one client) on an emulated
  path of 100 Mbit/s and 120 ms, hopping every 5 s, a download ran at
  85 Mbit/s and none of 4800 UDP datagrams was lost, at 1.22 bytes on the wire
  for each carried where it is 1.21 with no hop: such a server keeps the
  session its client leaves until it hears the client on the new one, and two
  seconds more. A server older than this closes the old session when the new
  one is made, and a hop there loses what is sent in the two round trips a
  session takes to make (48 datagrams of that stream each time, and the
  download ran at 23 Mbit/s). With error correction on, the new session
  begins where the old one was: each end sends the repairs it was last asked
  for and asks for what it was asking, and the old session's last packets
  get their repairs. On the same path losing 20 % each way and hopping every
  5 s, 2 of 19 200 datagrams were lost one way and 1 of 12 800 the other,
  which is what the path loses with no hop; before, a hop could cost twenty
  or thirty. What the server still sends on the old session while the client
  is moving is read as it arrives; it used to wait for the first packet on
  the new session and then reach the application behind what was sent after
  it, which a TCP inside the tunnel took for loss: a download through a
  server of several clients, hopping every 5 s, ran at 62 to 70 Mbit/s and
  now runs at 85, as with no hop.
- **A client whose network changes has its new session in a second or two.**
  Every second a client asks which local address it would send to the server
  from, and reconnects at once when that is no longer the one its session was
  made on; it used to find out by five seconds of silence. With two links
  between the ends of an emulated path and the first taken down, the response
  under way took 1.6 s where it took 11.2 s; streams go on across it.
- **A new session takes the old one's place at the server, on the client's
  word.** A client that moves to a new session with the same server (a hop, a
  network that changed, a reconnection on a path that still answers) says on
  the new session which one it leaves, with a packet of the old session
  inside as proof that it holds the keys of both. The server gives the new
  session what was the client's and not the session's. On a server of
  several clients (`tsubasa-tun -multi`) that is the client's inner
  addresses: a client that moved and then only listened was sent nothing
  until it next sent from each (1340 and 1600 of a stream's 1600 datagrams
  lost in the test; none now). On a relay (`tsubasa-server -upstream`) it is
  the upstream socket: the service behind sees the source port it knew, and
  not a new one at every reconnection. On any, it is the error correction
  asked for each way, and a path's rest. An end older than this reads the
  word as a keepalive, and its server learns of the move from what the
  client next sends, as before.
- **Fake-TCP on a host with nft and no iptables.** The rule that keeps the
  kernel from resetting the flow goes in an nft table of its own for the
  port, removed when the program stops; fake-TCP would not start there.
- **The QUIC look** (`-look quic` on both ends; in yamabiko `look = "quic"`,
  in a share link `look=quic&sni=NAME`). In the obfuscation's place, a
  session opens as a browser's HTTP/3 handshake to a site the client names,
  and every packet after has the form of a QUIC packet. The first flight is a
  ClientHello captured from Chrome, and tsubasa's handshake rides in the two
  fields of it that are large and random-looking in a browser's too. A server
  is given a real site (`-look-site HOST:443`): whatever reaches it that is
  not a handshake under one of its passwords is carried to that site, so a
  prober completes a handshake with the site and is shown its certificate.
  - The session has its post-quantum keys after one round trip, not two.
  - A data packet is 9 bytes longer than the bare one from a client and 1
    from a server, where obfuscation adds 17 each way.
  - Measured on a real path of 220 ms losing 1 to 14 % of datagrams: 200 of
    200 handshakes completed, the median in 227 ms (223 ms without the
    look); a page of 94 kB fetched through the server from its site with an
    HTTP/3 client arrived whole 20 times of 20.
  - It needs a path that carries datagrams of 1250 bytes, and it imitates
    how a connection opens, not how a browser behaves afterwards: see the
    limitations in `docs/how-it-works.md` and `THREAT-MODEL.md`.
- **Fake-TCP from Windows** (`-transport faketcp` on `tsubasa-client` and
  `tsubasa-tun`, `transport = "faketcp"` in yamabiko), through WinDivert: its
  driver takes the server's segments for the one flow off the inbound path
  before the system's TCP can answer them, and sends ours whole. It needs
  `WinDivert.dll` and `WinDivert64.sys` beside the executable and an
  administrator (see `deploy/yamabiko-windows.md`). Windows dials; the server
  is still Linux.
  - Checked on Windows 11 with Secure Boot on, against a server 230 ms away:
    the driver loads, and the server sees the SYN as the dialer's look has it.
    By turns with UDP to the same server, seven 15-second downloads each:
    fake-TCP 21.9 to 27.1 Mbit/s, UDP 52.7 to 63.5, both losing about 16 % at
    their most. Plain TCP from that server got about 1 Mbit/s a connection.
    The client's receiving thread waited for packets nearly all the time, and
    taking up to 64 packets a call barely moved the figure (27.3 to 30.5):
    what holds fake-TCP there is how the path treats TCP, not the client.

- **A session of the two ends' own through a chain of relays** (`-via` and
  `-via-password` on a `tsubasa-tun` client, `via=` in a node's link in
  yamabiko, `-carry-listen` and `-carry-password` on a `tsubasa-tun`
  server). A chain seals each hop with
  that hop's keys, so a relay read what it carried, the server at the end
  knew the relay and not the client, and streams stopped at the first relay.
  A client can now keep a session with its server which the chain only
  carries, each datagram behind two bytes that say whose it is. The relays
  carry bytes they cannot read; the server knows the client by its own
  password, and what it allows a password holds through the chain; streams
  go end to end, their packets passed on bare by every hop, as a session
  sends them outside its own error correction. What the path needs (error
  correction, sizes, a look) stays each hop's. In an emulated chain of two
  hops losing a tenth each, a download as a stream ran at 33 Mbit/s of 50
  carried so, as it did straight over the two hops' path, and at 23 to 26
  with every packet repaired and ordered by the hops. Over real paths (a
  relay 160 ms round trip from both ends, one run), 45.2 Mbit/s carried so
  and 27.1 with the session cut at the relay; a 64 kB response in one round
  trip, 328 ms, against 1464. See *How it works*.
- **A relay is a client of its next hop like any other** (`tsubasa-middle`).
  The half of a relay that faces `-next` was a client written apart from the
  one the other programs run, and had none of what that one has since
  learned. It is that client now, so toward `-next` a relay takes several
  addresses and goes to the next when one falls silent (`-next a,b`,
  `-failover`), finds the flows that lose least to a next hop on several
  ports, changes to the wire under TCP headers when UDP stops getting through
  (`-up-transport udp|faketcp|auto`), and leaves a session for a fresh one
  after a while (`-hop`). Toward the client side it listens as
  `tsubasa-server` does: `-transport udp|faketcp|auto`. A chain's per-hop
  report is unchanged; each relay now sends on, every `-status`, the whole of
  what it knows of the chain beyond it.

### Changed

- **On a path that has lost nothing for long, repairs are sent only where
  they cost little** (`-fec-min 0`, the default now; yamabiko `fec.min`). The
  least an end asked of its peer was one repair to a generation, whatever the
  path. Of a full stream that is one packet in sixteen: a download through
  the adapter ran at 78 Mbit/s of 100 where WireGuard's ran at 86. Of 200
  small datagrams a second, whose generations the timer closes after a few,
  it was half as many bytes again: 1.47 on the wire for each carried, on a
  path that lost nothing. Now an end that has had 3 / `-fec-target` packets
  arrive with none missing (3001 by default) says so to its peer, and the
  peer does by what it sends.
  - Where it sends sixteen packets and more in a flush interval (25 ms) it
    keeps the repair and makes the generation as wide as the interval fills,
    up to 128 packets: a hundredth of a full stream. The packet that is lost
    after all is rebuilt within the interval, before the far end stops
    holding what came after it, so a TCP inside the tunnel does not learn of
    the loss.
  - Where it sends less, a repair is a large part of what it sends, and it
    sends none: 1.21 bytes for each carried. This takes a path that has lost
    nothing at all while trusted: any loss sets it back, also one that a
    wide generation rebuilt.

  One packet missing ends either within a flush. A guess that cost something
  makes the next take twice as long to earn, up to 64 times. `-fec-min 1` or
  more is never fewer, as before. Measured on an emulated path of 100 Mbit/s
  and 120 ms, a download of 30 s with cubic inside: with no loss 87 Mbit/s;
  losing one packet in 33 000, 83 to 87 Mbit/s in eight runs and no segment
  sent again by the TCP inside, where `-fec-min 1` ran at 82.6 in each and
  sending a full stream with no repairs at all ran at 71 to 86, its TCP
  sending 580 to 850 segments again. From one in 10 000 up it is as
  `-fec-min 1`, and the thin stream that follows the download keeps its
  repairs and loses nothing.
- **A one-way stream is not taken for a dead path.** A client that sent and
  heard nothing for five seconds made a new session, and datagrams of that
  moment were lost: so with a stream nobody answers, every five seconds, when
  error correction was off (or, now, at rest). A client silent for half that
  time while it sends asks with a keepalive, and a server answers a keepalive
  with one. Both ends need this build for it.
- **Streams lose less to the first packets of a connection and to loss above
  three in ten.** Each end counts what never arrived of the other's packets
  and says so; a sender whose own count rests on little -- an end that mostly
  listens, a connection's first packets -- sizes its repairs by that, or by
  what the tunnel itself has counted of the path. On an emulated path of 80 ms
  losing a fifth, a new session's first 64 kB response took over a second 5
  times in 30 before and not once in 18 after, and of the next responses 1 in
  60 took a third trip where 7 in 60 did. And the rate makes up for random
  loss up to a half, not three tenths: a simulated path of 100 Mbit/s that
  lost four packets in ten was read at 92 where it was read at 79, and one
  that lost half at 90 where the rate had collapsed to 3.
- **Streams are carried in stripes, and not with an end of rc.2.** The stream
  layer no longer sends a lost packet again: its packets go in stripes, a
  stripe is whole once enough of its pieces have arrived, and the sender tops
  up what a stripe is short of. These are not the packets 1.0.0-rc.2 to
  rc.2.5 read. Streams have a capability bit of their own now, and none is
  opened between an end of this build and an end of those: the session comes
  up and carries packets as before, what would have gone as a stream goes as
  packets, and this build's end says in its log which release its peer is.
  To carry TCP as streams, both ends need this build.
- **What a stream's receiver tells its sender is the state of its account,
  not a list of what arrived.** A report says how far the numbers that
  reached it go, up to where it waits for nothing more, how many numbers are
  missing and how many bytes arrived, and what it holds of each stripe it
  does not know to be whole. It has no number of its own, is no part of a
  stripe and is not itself acknowledged, and one that is lost took nothing
  with it that the next does not say. Lists of the packet numbers that
  arrived are gone, and with them the sender's rules for when a packet is
  lost: the rate, the round trip, the loss and what is still on its way are
  all read off the report.
  - How long a packet out of order is waited for before it counts as lost
    is measured by the receiver, which sees the order packets come in: as
    long as such packets have lately been late, a length of time (the
    difference between the delays of the ways they took), and no wait at
    all until one has been late. In a simulated path of 40 Mbit/s that sends
    every other packet a way 15 ms slower, 8 MB went at 7.7 to 10.4 Mbit/s
    before (three runs; the sender never filled the path) and at 32.9 to
    33.9 Mbit/s now.
  - On the two real paths this was tried on, with one flow each, nothing
    changed that the runs could tell apart: 86.8 and 87.0 Mbit/s before
    against 86.6 and 85.7 after on a clean path of some 95 Mbit/s (2.4 and
    2.7 % of what was sent lost, against 2.9 and 2.6 %), 9.1 and 9.2
    against 8.9 and 9.2 Mbit/s through a limiter of 9 (21.6 and 21.3 %
    lost, against 23.6 and 20.0 %).
  - A stripe that carries both stream data and datagrams is topped up until
    it is whole: the report says how many of its packets are missing, not
    which.
- **Fake-TCP segments say what real stacks say.** A SYN went with no
  options, every segment offered a window of 65535 with no scale agreed, the
  IP identification was zero and what was acknowledged followed the last
  segment to arrive, backwards too: a flow no system sends. The dialer's SYN
  now has what a desktop running Windows puts in one (`mss 1460, nop, wscale
  8, nop, nop, sackOK`, a window of 64240, a time to live of 128), which is
  the system the ClientHello it opens with was taken from, and the
  listener's SYN-ACK what a Linux server answers it with. Windows are to
  each end's scale and move with what arrives, the identification counts up,
  and what is acknowledged never goes back. Data segments are the size they
  were. An end of an earlier build is answered in kind. What is not copied
  is what the transport does not do: nothing is sent again, so a device
  that puts the byte stream together still finds holes in it, and there is
  no server behind the port for a stranger who connects.
- **Error correction's arithmetic goes by the processor's vector
  instructions.** A symbol times a coefficient, added to another, went a byte
  at a time through logarithm tables. It now goes through a kernel for what
  the processor has: on amd64 `gfni512` (AVX-512 with GFNI), `gfni` (AVX2
  with GFNI) or `avx2`; on arm64 `neon-eor3` or `neon`; elsewhere, and in
  builds tagged `purego`, one row of a table of products. Every kernel gives
  the same bytes, which a test holds each of them to for all 256
  coefficients; `-version` names the one in use. A generation's repairs, 32
  sources and 12 repairs of 1200 bytes: 441 to 30 µs on a Xeon 8457C, 213 to
  18 µs on a Ryzen 9 9950X3D. Through a packet tunnel with error correction
  over a path losing a tenth each way, 100 MB took 1.23 s of processor time
  at the sending end, where it had taken 1.70, and 2.07 at the receiving end,
  where it had taken 2.18.
- **What is lost is rebuilt by solving for it alone.** Rebuilding a stripe
  or a generation set every source that arrived into the equations beside
  the repairs, and solved for all of them, copying each. The sources that
  arrived are now taken out of the repairs, and only the missing ones are
  solved for. A stripe of 256 packets 5 % lost is rebuilt in 0.21 ms where it
  took 0.90, with 70 kB allocated where it took 2.2 MB. In network
  namespaces, a 20 s download with streams over a path of 100 Mbit/s and
  60 ms losing a twentieth took 2.65 s of the receiving end's processor
  time for each 100 MB, where it took 3.40 (1.0.0-rc.2.5: 2.07).
- **A stream's sender wakes for a millisecond's packets, not for each.** Its
  loop woke a millisecond before each packet was due and sent that one, and
  an application writing into a full buffer was woken by every packet and
  woke the loop in turn. Sending 340 Mbit/s from an eight-core host, the
  loop turned 26 000 times a second, a system call carried 1.4 packets, and
  a quarter of the processor time went on putting threads to sleep and
  waking them. Now a wake sends what is due within the next millisecond,
  and a writer is woken once a turn: 960 turns a second, 30 packets to a
  system call, and the processor time of a six-second download down from
  5.9-6.1 s to 2.8-3.7 s (four downloads of each build by turns). No packet
  goes later than it did.
  - The rate is the same: 255, 228, 247 and 261 Mbit/s before, 245, 224, 262
    and 274 after, whichever ran first of a pair the faster; in the
    simulator, 100 MB over 100 Mbit/s in 9.54 s before and 9.55 after, 400
    MB over 400 Mbit/s in 10.32 s both.
  - A small request through the same tunnel took 180 to 186 ms (the median
    of ten, four times) before and 175 to 186 ms after, alone or beside the
    download: the round trip of the path.
- **There is no most to the loss a stream's rate makes up for.** A stream
  sends 1/(1-p) of its estimate on a path that loses the share p at random,
  so that the estimate arrives; p was taken as a half at most. Past a half a
  round delivered less than the estimate it was sent at, and the estimate
  followed it down. Loss that rises with the rate -- a limiter's -- is not
  made up for at all, as before. In the simulator (100 Mbit/s, 160 ms, 20 s
  of bulk): with half the packets lost 46.7 Mbit/s were read before and 70
  to 89 now (four runs); with six in ten lost, 7.9 before and 89 to 91 now.
  With seven in ten lost a stream now either runs at 88 or does not get
  started, where it crawled at 0.5: starting under such loss is another
  matter. Below a half nothing changes. Not tried on a real path that loses
  more than a half.
- **A session no longer opens with datagrams of one length.** Each handshake
  datagram, and each datagram of the post-quantum exchange that follows it, is
  now from 128 to 280 bytes long, the length drawn afresh, and each side of
  the exchange sends a drawn number of spare pieces. Before, every session
  began with some fifty datagrams of exactly 128 bytes, which a classifier
  could match on even through the obfuscation. Ends of every earlier build
  read the new lengths.
- **Keepalives and calibration keep no fixed beat.** Keepalives come at
  intervals drawn within 30 % of the configured one. Calibration moves its
  probe sizes by a few bytes on each run, asks for them and sends them back in
  a shuffled order, and re-checks five minutes apart give or take a minute,
  where it used to draw the same staircase of lengths at the same beat.
- **Fake-TCP that would open with random-looking bytes is warned about.** A
  censor is known to block a TCP flow whose first data looks random and to
  let through those that begin as TLS or HTTP do; a fake-TCP flow under the
  obfuscation with no prefix and no look opens so. A client says so at start,
  and how to give the flows a look (`look = "tls"` in yamabiko; `-look quic`
  on `tsubasa-tun` and `tsubasa-client`, which under TCP headers opens as
  TLS) or at least the TLS prefix.
- **Running without obfuscation is warned about.** Every command warns at
  start when it runs the wire to or from anywhere but its own machine without
  `-obfs`. `tsubasa-tun` also warns about an option given to the mode that
  does not read it, such as `-paths` on a server or `-listen` on a client.
  The help of `-reorder` no longer calls it a client option: each end
  resequences what it receives.

### Fixed

- **A chain that had sat idle lost what was sent next.** A relay answered the
  keepalives of the client before it and sent none to the hop after it, which
  let the silent session go (`-idle`, two minutes). What the client sent next
  went nowhere until the relay took the silence for a dead path (`-failover`,
  five seconds) and made the session again. A relay now says it is there as
  a client does (`-keepalive`, every 15 s). In a test with the times
  shortened, a datagram sent after the idle spell came back at once where it
  had taken over a second and a second handshake.
- **The first datagrams through a relay were dropped.** They reach the relay
  ahead of the handshake with the next hop that they set off, and were
  discarded until it was done. They wait for it now.

- **Stopping yamabiko no longer leaves a fake-TCP rule behind on Linux.**
  The client closes its wire when it is told to stop, and a fake-TCP wire
  takes its firewall rule away as it closes; but yamabiko ended as soon as it
  was told, before the wire had closed, and each run left its rule. It now
  waits for its clients' wires, two seconds at most. Seen on a real path:
  one rule left after a run; after the fix, none.
- **A reset from the path no longer ends a fake-TCP flow.** Any reset ended
  it, whatever its numbers, and on a real path a server was sent resets with
  random numbers and times to live during a heavy download. Twice an idle
  fake-TCP session beside such a download heard nothing for 9 to 13 s and
  moved to a new flow, which is what a reset taken at the server makes it do
  (no capture was running then). A reset now ends the flow only at the very
  byte expected next, as RFC 5961 has stacks do; one elsewhere in the window
  is answered with an acknowledgement, and one outside it is dropped.
  - Five resets with random numbers sent to the server of a fake-TCP flow
    between two network namespaces, with small requests going through it:
    before, requests went unanswered for 6 s and the client moved to a new
    flow; now none went unanswered.
- **A server that restarts no longer leaves its clients' streams dead.** A
  client keeps its stream connection across a new session to the same
  server, as it should when only the path changed. A server that had
  restarted, or had let the connection go for being idle, had none, and the
  one it started for the client numbered its packets from 1, below what the
  client had heard from the old one: the client took them all for copies,
  and every stream failed for as long as the new one went on answering. A
  connection told, in a report, of packets it never sent now says so, and
  both ends close it; what the client opens next goes on a new one.
  - Between two network namespaces, the server restarted after a 300 MB
    download through yamabiko's SOCKS port: before, no request was answered
    in the 150 s after, over fake-TCP or over UDP; now the first is answered
    6 s after (5 of them are the wait before the client takes the path for
    dead). The same over fake-TCP with 230 ms round trips and 3 % loss.
- **Behind a limiter the traffic no longer goes from flow to flow.** A
  client of a server on several ports compared the flow that carried its
  traffic with a flow on trial that carried keepalives alone. Where a limiter
  drops what is sent past a rate, the flow with the traffic loses and the one
  without does not: the trial flow took the traffic, lost as much, and was
  left for the next. A flow that is taken up now shows what carrying costs --
  of what it delivered with nothing on it, the share it loses with the
  traffic on it -- and a flow that carries nothing is compared as it would be
  carrying. A flow the traffic would really lose less on is still taken.
  - Over a real path limited to some 5 Mbit/s, with 7.7 Mbit/s of UDP sent
    through `tsubasa-tun -fec` to a server on eight ports for 90 s, three
    runs of each build by turns: the flow that carried the client's traffic
    changed 7, 5 and 5 times before, and 0, 1 and 0 times now. (The flow in
    use lost 80 % and each flow on trial some 50 %, until it was taken up.)
- **Streams nobody reads no longer stop the rest.** How far ahead of its
  reader a stream lets its peer send was a constant, 8 MB, and all streams
  together 32 MB: a stream that was not read came to hold its 8 MB, and four
  of them all 32, after which nothing was sent on any stream, new ones
  included, until one of the four was read or closed -- four large downloads
  paused in a browser stopped every connection through the same exit. A
  stream's window now follows its reader: four times what the reader takes
  in a round trip, a first flight at least and 8 MB at most. A reader that
  takes all that arrives is sent to as fast as before; one that stops is
  owed no more than it was taking.
  - In the simulator, with four streams read for a megabyte each and then
    left, a stream opened after them is carried; with the constant it was
    sent nothing. A stream that is never read at all, from its first byte,
    still comes to hold a whole window: four of those still stop the rest.
  - The rate is what it was: 96 MB over a simulated path of 100 Mbit/s and
    160 ms in 9.19 s before and after (9.67 and 9.70 s with a tenth of the
    packets lost); over a real path of some 95 Mbit/s, 88.4 Mbit/s before
    and 88.3 after, five downloads of each by turns. (At twice what the
    reader takes, the least that lets a sender speed up, it was 87.6
    against 88.4.)
- **An end's stream windows are its own.** Each end took its peer's windows
  to be what it was set to itself, so they had to be set alike: with one end
  set lower, its peer sent by the larger, and a stream whose reader fell a
  window behind was reset. An end whose windows are not the usual 8 MB and
  32 MB now tells its peer, which sends by them. Ends with the usual windows
  send what they did.
- **yamabiko holds less unsent where its memory is limited.** An upload is
  written faster than the path carries, and each stream took 8 MB from its
  writer ahead of what it had sent. A run whose runtime was told a memory
  limit (a phone's VPN service is; `GOMEMLIMIT` tells any run) takes a
  thirty-second of the limit for each stream, 64 kB at least. The rate does
  not pay for it; a run told nothing is as before.
- **A good path of several was taken for dead when its reports were lost.**
  An end reports on a path by that path, and stops sending on a path it has
  had no report of for a second. Where the way back lost three packets in
  ten, four reports in a row were lost every two minutes or so, and the
  traffic left a path that carried it well. The silence that makes a path
  dead is now as long as the loss of the way back would explain once in a
  million, a second at the least. Nor is a path dead for a report lost
  before a pause in the traffic, or for the reports nobody owed it while the
  session had one path.

- **Behind a limiter, a stream sent above what the limiter passes for as
  long as it ran.** Its rate is the best its packets were delivered at
  lately, and a limiter lets through at once what it saved up while the
  stream's cycle sent a little less: the cycle kept measuring the burst. On a
  real path of some 95 Mbit/s that lost nothing of its own, 3 to 9 % of what
  was sent was lost every second of a download. A stream now compares what
  becomes of the packets it sends below its rate, at it and above it, within
  the cycles that sent them, and where those sent at the rate are lost more
  and the extra sent above it does not arrive, it comes down to what the
  path delivered and counts nothing above that; it tries above again as its
  probes show room, less often each time that fails. A path that loses at
  random, however much and however unevenly, shows no such difference and is
  paced as before. On that real path, two downloads each way in turn: 6.0
  and 6.7 % of what was sent lost before, 3.1 and 2.7 % now; 82.3 and 82.8
  Mbit/s read before, 86.4 and 84.8 now (92.5 outside the tunnel); the
  server's one core at 63 to 68 % before, 58 to 59 % now. Into a host whose
  limiter passes some 9 Mbit/s on a path that loses a sixth besides, the
  same 8.6 Mbit/s read, for 11.8 and 12.5 sent where it took 12.6 and 15.3.

- **A stream took its own queue for the length of the path.** The shortest
  round trip a stream goes by is the path's with no queue on it. When no
  sample had been that short for ten seconds, the next sample became the
  shortest, whatever queue the stream itself had standing: the window that
  goes by it grew, and let the queue stand. On an emulated path of 40 Mbit/s
  and 110 ms with a queue, a transfer of half a minute ended holding 183 ms
  for the path. Now a stream whose shortest round trip has gone unconfirmed
  empties its share for a moment and measures (a tenth of a second in three,
  there), and takes what it finds, also when the path has become longer;
  a sample as short as the one held confirms it, and the first sample after
  a pause is taken as it comes. On a path where the round trip keeps coming
  back to its shortest, nothing changes: no such pause in thirty seconds of
  download on the real path above. (Found by aborkun in pull request 9.)

- **A UDP datagram on a stream could be dropped, or wait, behind an
  acknowledgement.** A datagram of the largest size fills a packet. With an
  acknowledgement already written into the packet it did not fit: one that
  would have filled a packet by itself was dropped as too large for any, and
  behind an acknowledgement that was only riding along nothing was sent, the
  connection's loop turning without pause until the acknowledgement came
  due. An acknowledgement that is due now goes first by itself, and one that
  is not waits for the next packet. (Found by aborkun in pull request 10.)
- **The end that sends a download answered each acknowledgement its peer
  lost.** A gap in the packets that arrive was told at once, so that what was
  missing could be sent again; between packets that only acknowledge, a gap
  is a lost acknowledgement, which nobody sends again. What a stream's
  receiver reports now rides on the packets it sends anyway. In the
  simulator, a download of 8 MB over 40 Mbit/s with the way back losing 5, 10
  and 25 %: of the server's packets 0.56, 1.24 and 2.07 % carried nothing but
  such an answer in 1.0.0-rc.2.5, and 0.01 % now. (Found by aborkun in pull
  request 8.)

### Fixed after the tag

The archives were built again from a commit after the tag, with this fix;
`go install` of the tag builds the code without it.

- **Streams reset with data on the way no longer wear the connection's
  window away.** A stream's reset carries no final size, and the end it is
  sent to counted as read only what its application had read: what had
  arrived unread, what waited behind a gap and what was still on its way had
  been counted against the connection's window by the sending end, and were
  never given back. A speed test, which drops its connections when it is
  done, used up the 32 MiB in some hundreds of megabytes; after that nothing
  was sent on any stream, new ones included, until the connection was made
  again. 1.0.0-rc.2 to rc.2.5 have it too. Now all that arrives of a stream
  that is reset is taken as read, also what arrives after the stream is
  forgotten. Nothing changes on the wire: it is the receiving end's fix, so
  downloads are mended by this yamabiko and uploads by this server, whatever
  the other end. In the simulator (100 Mbit/s, 50 ms each way, a queue of
  500 ms; eight streams each read for 1.5 s and then reset, round after
  round): the connection stalled after ten rounds, 1.0.0-rc.2.5's after
  seven; now it is whole after twelve. (Found by a user, from the stacks of a
  client stalled after speed tests.)

## 1.0.0-rc.2.5 — 2026-12-16

rc.2.1 with what has been mended since, and the last package before rc.3.
Wire protocol 1; nothing changes between the ends. An rc.2.5 end and an
rc.2.1 end were run against each other both ways: over UDP in packets and in
streams, under TCP headers (`-transport faketcp`), and over the TCP listener.

rc.3 will carry streams in another way, and its streams will need rc.3 at
both ends. What changes the wire waits for it; this release is repairs.

### Fixed

- **An idle stream connection kept a processor busy.** With a keepalive set,
  a connection whose last stream had closed woke again at once, over and
  over, until the idle timeout closed it two minutes on; a client between
  links, with no packet size to send by, did the same. rc.2 and rc.2.1 have
  this. On a real path, an idle rc.2.1 client on a machine of two processors
  took 40 s of processor time in 30 s; this one takes 0.03 s.
- **Behind a limiter that drops what is over its rate, a stream sent several
  times what arrived.** The rate estimate held the limiter's saved-up burst
  for ten rounds, the copies of twice-lost data went besides what the pacing
  allowed, and the loss this made read as the path's own, to be made up for
  with more. The estimate now comes down when a startup has overrun its
  path, copies have an allowance, and loss that rises with the rate is told
  from loss that does not. On a real path limited to about 9 Mbit/s the
  server put 2.6 to 3.1 bytes on the wire for each byte of a 14 MB download
  that arrived, and now puts 1.7 to 1.9; the download takes as long as it
  did.
- **A connection's first responses waited for lost packets.** The repairs
  that go after a burst are sized by the loss the connection has seen, and
  that measure took some five responses to form; until then a 64 kB response
  that lost a packet near its end waited a round trip for it, or a probe
  timeout. The measure is now the mean of what has been seen so far. On the
  same real path, of the first six responses of a new connection, over four
  connections: 19 of 24 took more than 450 ms before, 7 of 24 now, four of
  those the very first, which nothing protects yet.
- **A client that came back did not start from what the path had shown.** A
  connection from an address the server has measured starts near the rate it
  remembers. On a path losing a fifth of its packets the start was judged
  against no loss at all and taken back every time, and the measures kept
  were five seconds old. In a lab path (60 Mbit/s, 220 ms, 18 % loss) the
  first 3 s after a reconnect carried 5.7 to 11.5 MB before and 8.7 to
  12.3 MB now; a first connection carries 4.3 to 5.3 MB.
- **ProbeRTT did not end.** The rate control's state for measuring the round
  trip anew, once entered, kept the sender at half its window for good. It
  was entered seldom, which is why it went unseen: a stream sent at a
  twentieth of the path's rate whose records, ten seconds in, arrived 800 ms
  late and stayed so. (Found here and, independently, by aborkun in pull
  request 5.)
- **On a fast path, reordering was sent again as loss.** Packets that arrive
  out of order, as those spread over several paths do, widen the loss
  thresholds once the first ones found lost turn up. With more than 128
  packets to a round trip none was seen to turn up, and once the thresholds
  had narrowed again they stayed narrow. A transfer at 40 Mbit/s over two
  paths 15 ms apart fell to half its rate for five seconds in every twenty,
  sending 21.8 MB for 12.5 MB read; it now holds 38 to 41 Mbit/s throughout.
  (Pull request 6, by aborkun.)
- **A stream's end, lost, waited a round trip more than it had to.** A probe
  timeout passed over an end that had gone with no bytes and sent a PING in
  its place. Over a round trip of 200 ms the far end read such an end 815 ms
  after it was written, and now reads it after 615 ms. (Pull request 7, by
  aborkun.)
- **The record of what was sent forgot at random.** Each packet sent on a
  path is noted, so that a report of how it fared gives a round trip. The
  notes were a map that, once full, dropped one at random at every send: a report 5,000 packets behind found its packet's note 65 % of
  the time. They are now the last 16,384 sends, each in its place, and a
  send costs 12 ns where it cost 80. (Reported, with the remedy, by aborkun
  in pull request 3.)
- **Calibration took chance for a drop window where much is lost.** A size
  was held to be dropped when two requests of three probes each brought
  nothing, which at high loss happens to sizes the path passes. It is now
  held so when the loss measured in the same flights no longer explains it.
  Over 50,000 simulated runs at each loss: one wrong answer in 1,200 at 20 %,
  one in a hundred at 30 % and one in nineteen at 40 % before; none at 20 %,
  one in 50,000 at 30 % and one in 4,300 at 40 % now.
- **Packages.** The winget manifests put the folder on PATH, so that the
  panel finds its libraries; Chocolatey versions carry no dot in the
  pre-release label (`1.0.0-rc2-5`), and its manifests a title, an icon and
  links to the documentation.

### Changed

- **Warnings at start.** Every command says so when it runs the wire to or
  from another machine without `-obfs`, and `tsubasa-tun` when an option is
  set that its mode does not read (issue 2).
- **`tsubasa-tun -h` lists the options by the mode that reads them:** both,
  the client only, the server only (issue 2).
- **CONTRIBUTING.md** says what a change from outside should come with and
  on what terms it is taken; the pull request form asks for the same.

### Added after the tag

- **An adapter on macOS.** `tsubasa-tun` and yamabiko had none there. The
  device is a utun, the routes go through the routing socket as on FreeBSD,
  and the resolvers are set with `networksetup`. Tested on a Mac as root:
  a packet out of the device and one back into it; the address, a split
  tunnel's routes, the IPv6 sink and the resolvers made and taken out;
  yamabiko's adapter mode end to end. It is in the tree after the tag
  `v1.0.0-rc.2.5`: yamabiko's macOS archives are built from there, and this
  release's own macOS archive, built from the tag, has the relays alone.

## 1.0.0-rc.2.1 — 2026-12-15

rc.2 with one fault of its streams mended, found by measuring it on a path at
its worst. Wire protocol 1; nothing changes between the ends.

### Fixed

- **Streams stood still on a path losing a fifth of its packets.** A download
  through `-streams` over a long path that lost 15 to 30 % of its packets
  stopped for seconds at a time, the sending end's processor fully busy and
  almost nothing sent: sizing the repairs for the end of a burst, and keeping
  count of the bytes to send again, each took time that grew with the loss.
  Both are done in a few microseconds now. Measured again on such a path,
  three downloads that had been 51, 29 and 1.2 Mbit/s were 54, 49 and
  58 Mbit/s.

## 1.0.0-rc.2 — 2026-12-14

The second release candidate. Wire protocol 1, as before: an rc.1 end and an
rc.2 end work together, and what is new is used only where both ends have it.

### New

- **Streams.** With `-streams` on a `tsubasa-tun` server, a client's TCP
  connections no longer travel as packets inside the tunnel: each ends at the
  client, crosses the tunnel as a reliable stream, and is opened again by the
  server, which also resolves the name. One layer does the retransmitting
  instead of two stacked ones. The stream layer paces by the path's measured
  rate, tells random loss from congestion, repairs the ends of bursts on
  arrival instead of a round trip later, and resumes a path it has used
  before at the rate it had, also for a client that comes back from another
  address of the same network. yamabiko uses streams where the server offers
  them; `streams.tcp = false` keeps TCP in packets. UDP stays in packets,
  where loss recovery protects it (`streams.udp = true` sends it as
  unprotected datagrams on the stream connection instead; in our
  measurements that lost more).
- **FreeBSD.** `tsubasa-tun` and `yamabiko` run on FreeBSD (tun(4), the
  routing socket, pf for `-gateway`, resolvconf), with an rc.d script.
  Tried in a FreeBSD 14.5 virtual machine; yamabiko's limits there are in
  its README.
- **An exit at an IPv6 address.** A client reaches its server over IPv6 and
  keeps that address off the tunnel.
- **`-reorder-hold`** on `tsubasa-tun` sets how long the receiver holds the
  packets behind a missing one (40 ms by default). The README now says what
  that hold costs when packets are lost, and when to turn it off.
- **Packages.** Manifests for winget, Chocolatey, FreeBSD ports, Nixpkgs and
  Termux are in `packaging/`, rendered from a release's archives; Windows
  archives are zip files.

### Fixed

- **Socket buffers on FreeBSD and macOS.** A wire socket asked for 8 MiB and
  these systems refuse a request over their limit outright, which left the
  42 KB default: bursts overflowed it. The request now steps down until it
  is taken.
- **Forward error correction** could build repair packets that were not
  independent of each other when a generation needed many, so that some
  losses it had paid to repair stayed lost.
- **Windows: routes made on an adapter that is not connected.** The gateway
  the split routes go by was chosen among the default routes by interface
  metrics that were read wrongly, and a disconnected adapter that still had
  a default route (Wi-Fi switched off) could win. The routes that keep
  servers and direct networks off the tunnel were then made on it and had no
  effect: that traffic went through the tunnel, and a session opened after
  the first (a reconnect, another path) ran inside the tunnel it belonged
  to. The metrics are read rightly, a connected adapter comes first, and a
  client's sockets are bound to the way out besides.
- **Two `-gateway` servers on one host** (Linux). Where NAT is set with nft,
  the second to start removed the first one's rule, and whichever stopped
  first took the other's with it; with nft or iptables, the first to stop
  turned IP forwarding off under the one still running. Each now has a
  table of its own, and forwarding stays on while another gateway is up.

### Coming from rc.1

Nothing to do. A server gains streams with `-streams`; without it everything
is carried as in rc.1.

## 1.0.0-rc.1 — 2026-12-12

The first release candidate. Until now tsubasa was developed without
releases; this is the point at which its wire protocol gets a number and a
promise.

It is released under the PolyForm Noncommercial License 1.0.0: free to use,
change and pass on for any noncommercial purpose; commercial use needs a
licence from the author (see the README).

### What 1.x promises

- **Wire protocol 1.** Any two 1.x builds work together. A later 1.x build may
  add optional parts; they are announced in the handshake as capabilities and
  used only when both ends have them, so a build without one loses nothing it
  had. A change an older build would misread takes a new protocol version,
  and when two ends share none, both logs say which versions the other speaks.
- **Flags and config keys** of `tsubasa-server`, `tsubasa-client`,
  `tsubasa-middle`, `tsubasa-tun` and `yamabiko` keep their names and meaning.
  New ones may be added.
- **Not covered:** anything marked experimental below, and the Go packages
  under `internal/`, which are not an API.

### What is in it

- **The tunnel.** UDP reshaped so that no datagram lands in a path's
  packet-length drop window, with the window and the path MTU found at run
  time; optional obfuscation of the wire; a fake-TCP wire (Linux) and a
  TCP/TLS stream fallback for paths that scrub UDP; chained relays.
- **Loss recovery without retransmitting the stream.** Forward error
  correction whose redundancy follows the measured loss, and repair requests
  for what it could not rebuild. Over a path losing one datagram in eight it
  delivered all but 0.05 %, for 1.47 bytes on the wire per application byte
  against a plain tunnel's 1.20.
- **A VPN and a client.** `tsubasa-tun` carries IP; `yamabiko` adds a split
  tunnel (domestic addresses direct, the rest through the tunnel), a local
  SOCKS/HTTP proxy
  mode that needs no administrator rights, per-application routing, a local
  control plane and a desktop GUI. On Windows and Linux.
- **Several paths under one session** (`-paths N`). A client opens N sockets
  to its server; routers send different source ports over different links,
  and those links lose differently. Each end measures every path from the
  other's reports and sends on the ones that lose least. Over a real
  international path a single flow lost 21 % of an echo test and eight paths
  1.6 %.
- **Keys.** A password becomes the key through Argon2id; each client of a
  server can have a password of its own, bound to the addresses it may use.
  A server answers nothing it cannot authenticate, and the time it will spend
  finding that out is bounded. After the handshake every session moves to keys
  that also rest on ML-KEM-768, so that a recorded session stays closed to
  someone who later breaks X25519 and learns the password.
- **A written protocol.** `PROTOCOL.md` specifies the wire: the handshake, the
  packet format, every frame, the exchange above.

### Experimental

- **`-cc`, congestion control.** Paces on the queueing delay towards the
  peer. In loopback tests it fills bottlenecks from 60 KB/s to 8 MB/s and
  keeps the delay near its minimum; it has not been measured under load on a
  real long path. Off by default.
- **`yamabiko`'s `direct` bucket in per-application routing.** The least
  proven path of the client; see yamabiko's limits.

### Known limitations

The *Limitations* section of `docs/how-it-works.md` is the full list. Two
that a first user meets:

- `yamabiko`'s tunnel carries IPv4. While it is up, IPv6 is refused so that
  applications fall back; on Windows a TCP connection learns of the refusal
  after about two seconds (the system's own retries), and a UDP application
  is not told at all and has to time out.
- The handshake's cryptography is built from standard primitives and is
  tested and specified, but has not been reviewed by anyone outside the
  project.
- A tunnel takes one round trip longer to open than the handshake alone would,
  for the exchange that follows it.

### Coming from a build before this one

Builds from before the handshake carried a version, and before passwords were
derived with Argon2id, do not connect to this one in either direction. Upgrade
both ends of a link together.

A `tsubasa-tun` server without `-multi` from an earlier build lost part of
the replies to a client that came back (restarted, or reconnected): the
session it left behind went on reading the shared TUN. This one has a
single reader that sends to the newest session. Servers with `-multi` were
not affected.
