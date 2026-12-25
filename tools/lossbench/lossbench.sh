#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# A lossy long path on one Linux machine, and the same downloads and the same
# UDP stream over it six ways: with no tunnel, through WireGuard (TCP with
# cubic, then with BBR), through tsubasa-tun with error correction (the same
# two), and with TCP carried as streams (yamabiko, if given). Three network
# namespaces: the two ends, and a router between them where netem gives each
# direction its delay, its loss and its rate.
#
#   sudo tools/lossbench/lossbench.sh /path/to/tsubasa-tun [/path/to/yamabiko]
#
# Needs root, iproute2 with netem, WireGuard (the kernel's, and wg(8)), curl
# and python3. Environment: LOSSES (percent each way, default "0 1 5 10 20"),
# DELAY (ms each way, 60), RATE (Mbit/s, 100), SECS (per download, 15),
# WG and CURL (the programs, where they are not on PATH).
#
# For each loss it prints the rate of a download cut off after SECS seconds,
# the median time of five 64 kB responses, and the share lost of a UDP stream
# of 200 packets of 500 bytes a second; and, as xN beside the download and
# the stream, the bytes the sending end put on the wire, lost on the way or
# not, for each byte delivered or carried. The numbers are this machine's: the two
# ends, the tunnels and netem share its processors.
set -euo pipefail
TUN=${1:?usage: lossbench.sh /path/to/tsubasa-tun [/path/to/yamabiko]}
YB=${2:-}
LOSSES=${LOSSES:-"0 1 5 10 20"}; DELAY=${DELAY:-60}; RATE=${RATE:-100}; SECS=${SECS:-15}
WG=${WG:-wg}; CURL=${CURL:-curl}
[ "$(id -u)" = 0 ] || { echo "lossbench: needs root"; exit 1; }
for p in ip tc python3 "$WG" "$CURL"; do command -v "$p" > /dev/null || { echo "lossbench: $p is not here"; exit 1; }; done
T=$(mktemp -d)
S="ip netns exec lbs"; C="ip netns exec lbc"
export TSUBASA_PASSWORD="lossbench, not a secret"

cleanup() {
	for ns in lbs lbc lbr; do
		for p in $(ip netns pids $ns 2> /dev/null); do kill "$p" 2> /dev/null || true; done
	done
	sleep 0.5
	for ns in lbc lbs lbr; do ip netns del $ns 2> /dev/null || true; done
	rm -rf "$T"
}
trap cleanup EXIT

# The path, with this much loss each way: the two ends, and between them a
# router whose two interfaces delay, lose and limit what they send on. What an
# end's own interface counts as sent is then all of it, lost later or not.
path() {
	cleanup; mkdir -p "$T"
	for ns in lbs lbc lbr; do ip netns add $ns; ip -n $ns link set lo up; done
	ip link add lbvs type veth peer name lbrs; ip link set lbvs netns lbs; ip link set lbrs netns lbr
	ip link add lbvc type veth peer name lbrc; ip link set lbvc netns lbc; ip link set lbrc netns lbr
	ip -n lbs addr add 10.250.1.1/24 dev lbvs; ip -n lbr addr add 10.250.1.254/24 dev lbrs
	ip -n lbc addr add 10.250.2.2/24 dev lbvc; ip -n lbr addr add 10.250.2.254/24 dev lbrc
	for l in "lbs lbvs" "lbc lbvc" "lbr lbrs" "lbr lbrc"; do set -- $l; ip -n "$1" link set "$2" up; done
	ip -n lbs route add default via 10.250.1.254; ip -n lbc route add default via 10.250.2.254
	ip netns exec lbr sysctl -q -w net.ipv4.ip_forward=1
	# Each knows its neighbour's address for good. Asked for, it is lost like
	# anything else: at 30 % loss the kernel went without it, and sent nothing
	# at all, for one second or more every few minutes.
	know() { ip -n "$1" neigh replace "$3" lladdr "$(ip netns exec "$4" cat "/sys/class/net/$5/address")" dev "$2" nud permanent; }
	know lbs lbvs 10.250.1.254 lbr lbrs; know lbr lbrs 10.250.1.1 lbs lbvs
	know lbc lbvc 10.250.2.254 lbr lbrc; know lbr lbrc 10.250.2.2 lbc lbvc
	for dev in lbrs lbrc; do
		ip netns exec lbr tc qdisc add dev $dev root netem delay "${DELAY}ms" loss "$LOSS%" rate "${RATE}mbit" limit 20000
	done
	mkdir -p "$T/www"; truncate -s 512M "$T/www/big"; head -c 65536 /dev/urandom > "$T/www/small"
	$S python3 -m http.server 8080 --bind 0.0.0.0 --directory "$T/www" > /dev/null 2>&1 &
	cat > "$T/recv.py" <<-'PY'
	import socket, sys, time
	s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 9)); s.settimeout(0.5)
	seen, end = set(), time.time() + float(sys.argv[2])
	while time.time() < end:
	    try: seen.add(s.recvfrom(2000)[0][:8])
	    except socket.timeout: pass
	print(len(seen))
	PY
	cat > "$T/send.py" <<-'PY'
	import socket, sys, time
	s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	n, gap = int(sys.argv[2]), 1 / 200
	start = time.time()
	for i in range(n):
	    s.sendto(i.to_bytes(8, "big") + bytes(492), (sys.argv[1], 9))
	    time.sleep(max(0, start + (i + 1) * gap - time.time()))
	PY
	sleep 0.5
}
sent() { ip netns exec "$1" cat "/sys/class/net/$2/statistics/tx_bytes"; }

# measure NAME HOST [curl options]: the three figures for what is reached at
# HOST; without a HOST for UDP (streams carry TCP), that column is a dash.
measure() {
	local name=$1 host=$2 udp=$3; shift 3
	local up=no i
	for i in $(seq 1 40); do
		[ "$($C "$CURL" -s --max-time 4 -o /dev/null -w '%{http_code}' "$@" "http://$host:8080/small" 2> /dev/null || true)" = 200 ] && { up=yes; break; }
		sleep 0.5
	done
	if [ $up = no ]; then printf '  %-34s did not come up\n' "$name"; return; fi
	local bulk small lost=- o0 o1 cost
	o0=$(sent lbs lbvs)
	bulk=$($C "$CURL" -s --max-time "$SECS" -o /dev/null -w '%{size_download} %{time_total}' "$@" "http://$host:8080/big" 2> /dev/null || true)
	o1=$(sent lbs lbvs)
	cost=$(echo "$bulk" | awk -v a="$o0" -v b="$o1" '{ if ($1 > 0) printf "%.2f", (b - a) / $1; else printf "-" }')
	bulk=$(echo "$bulk" | awk '{ printf "%.1f", $1 * 8 / $2 / 1e6 }')
	small=$(for i in 1 2 3 4 5; do $C "$CURL" -s --max-time 30 -o /dev/null -w '%{time_total}\n' "$@" "http://$host:8080/small" 2> /dev/null || echo 30; done | sort -n | sed -n 3p | awk '{ printf "%.0f", $1 * 1000 }')
	local wire=-
	if [ -n "$udp" ]; then
		$S python3 "$T/recv.py" "$udp" 11 > "$T/got" &
		local r=$!; sleep 0.5
		o0=$(sent lbc lbvc)
		$C python3 "$T/send.py" "$udp" 1600
		sleep 0.5; o1=$(sent lbc lbvc)
		wait $r
		lost=$(awk '{ printf "%.1f %%", (1600 - $1) / 16 }' "$T/got")
		wire=$(awk -v a="$o0" -v b="$o1" 'BEGIN { printf "%.2f", (b - a) / (1600 * 500) }')
	fi
	printf '  %-34s %6s Mbit/s x%-5s %6s ms   %7s x%-5s\n' "$name" "$bulk" "$cost" "$small" "$lost" "$wire"
}

cc() { for ns in lbs lbc; do ip netns exec $ns sysctl -q -w net.ipv4.tcp_congestion_control="$1"; done; }
bbr=yes; modprobe tcp_bbr 2> /dev/null || true
grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control || bbr=no

echo "path: ${RATE} Mbit/s, ${DELAY} ms each way; downloads cut off after ${SECS} s"
for loss in $LOSSES; do
	echo "loss ${loss} % each way                       download, and its cost   64 kB   UDP lost, and its cost"
	LOSS=$loss; path; cc cubic
	measure "no tunnel" 10.250.1.1 10.250.1.1

	umask 077; "$WG" genkey > "$T/ks"; "$WG" genkey > "$T/kc"
	$S ip link add wgs type wireguard; $C ip link add wgc type wireguard
	$S "$WG" set wgs private-key "$T/ks" listen-port 39910 peer "$("$WG" pubkey < "$T/kc")" allowed-ips 10.251.0.2/32
	$C "$WG" set wgc private-key "$T/kc" peer "$("$WG" pubkey < "$T/ks")" allowed-ips 10.251.0.1/32 endpoint 10.250.1.1:39910 persistent-keepalive 5
	$S ip addr add 10.251.0.1/24 dev wgs; $C ip addr add 10.251.0.2/24 dev wgc
	$S ip link set wgs up; $C ip link set wgc up
	measure "WireGuard, TCP cubic" 10.251.0.1 10.251.0.1
	if [ $bbr = yes ]; then cc bbr; measure "WireGuard, TCP BBR" 10.251.0.1 ""; cc cubic; fi
	$S ip link del wgs; $C ip link del wgc

	$S "$TUN" -mode server -listen :39900 -tun lbts -tun-addr 10.252.0.1/24 -fec -streams > "$T/srv.log" 2>&1 &
	sleep 1
	$C "$TUN" -mode client -server 10.250.1.1:39900 -tun lbtc -tun-addr 10.252.0.2/24 -fec > "$T/cli.log" 2>&1 &
	cpid=$!
	measure "tsubasa-tun, error correction" 10.252.0.1 10.252.0.1
	if [ $bbr = yes ]; then cc bbr; measure "tsubasa-tun, the same, TCP BBR" 10.252.0.1 ""; cc cubic; fi
	if [ -n "$YB" ]; then
		kill $cpid; wait $cpid 2> /dev/null || true
		printf 'exits = ["lab=10.250.1.1:39900"]\nsocks-listen = "127.0.0.1:39901"\n[fec]\nenabled = true\n[streams]\ntcp = true\n' > "$T/yb.toml"
		$C "$YB" -config "$T/yb.toml" > "$T/yb.log" 2>&1 &
		measure "tsubasa, TCP as streams (yamabiko)" 10.252.0.1 "" --socks5-hostname 127.0.0.1:39901
	fi
done
