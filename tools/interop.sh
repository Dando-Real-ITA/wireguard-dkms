#!/bin/bash
# Kernel <-> unmodified wireguard-go functional matrix, each peer in its own netns over veth. Run as root.
# Usage: interop.sh <path-to-wireguard.ko|intree> <stage...>
# Stages: basic ports rebind reorder dup rekey churn
# Env (or tools/site.conf): WG (stock wg tool), WGGO (wireguard-go binary), RX_SPREAD (rx_spread).
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: $0 <ko|intree> <stage...>" >&2; exit 2; }
KO=$1; shift
for stage in "$@"; do
	case $stage in
	basic|ports|rebind|reorder|dup|rekey|churn) ;;
	*) echo "unknown stage: $stage" >&2; exit 2 ;;
	esac
done
TOOLS=$(cd "$(dirname "$0")" && pwd)
[ -f "$TOOLS/site.conf" ] && . "$TOOLS/site.conf"
WG=${WG:-wg}
WGGO=${WGGO:-wireguard-go}
A="ip netns exec wgA"; B="ip netns exec wgB"
SOCK=/var/run/wireguard/wggo0.sock

cleanup() {
	local rc=$? pid ns m
	set +e
	for pid in $(jobs -pr); do kill "$pid" 2>/dev/null; done
	wait
	for ns in "${owned_ns[@]}"; do ip netns del "$ns" || rc=1; done
	if ((loaded)); then sleep 1; rmmod wireguard || rc=1; fi
	for m in libcurve25519 ip6_udp_tunnel udp_tunnel; do
		((loading)) && ! grep -qx "$m" <<<"$PREMODS" && rmmod "$m" 2>/dev/null
	done
	rm -rf "$D"
	exit "$rc"
}

PREMODS=$(lsmod | awk 'NR>1{print $1}')
grep -qx wireguard <<<"$PREMODS" && { echo "wireguard already loaded; refusing"; exit 1; }
namespaces=$(ip netns list)
grep -Eq '^wg[AB]([[:space:]]|$)' <<<"$namespaces" && { echo "wgA or wgB exists; refusing"; exit 1; }
[[ ! -e $SOCK && ! -L $SOCK ]] || { echo "$SOCK exists; refusing"; exit 1; }
DM0=$(dmesg | wc -l)
owned_ns=(); loading=0; loaded=0
D=/run/wginterop.$$.$RANDOM
mkdir -m 700 "$D"
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
ip netns add wgA; owned_ns+=(wgA)
ip netns add wgB; owned_ns+=(wgB)

loading=1
if [ "$KO" = intree ]; then modprobe --first-time wireguard $(tr , " " <<<"${WG_PARAMS:-}"); else
	modprobe -a udp_tunnel ip6_udp_tunnel libcurve25519; insmod "$KO" $(tr , " " <<<"${WG_PARAMS:-}"); fi
loaded=1
[ -n "${RX_SPREAD:-}" ] && echo "$RX_SPREAD" > /sys/module/wireguard/parameters/rx_spread
echo "module: $(dmesg | grep "WireGuard .* loaded" | tail -1 | sed "s/.*WireGuard/WireGuard/")"

ip link add vA netns wgA type veth peer name vB netns wgB
$A ip link set lo up; $B ip link set lo up
$A ip addr add 10.99.0.1/24 dev vA; $B ip addr add 10.99.0.2/24 dev vB
$A ip link set vA up; $B ip link set vB up

umask 077
KA=$($WG genkey); KB=$($WG genkey)
PA=$(echo "$KA" | $WG pubkey); PB=$(echo "$KB" | $WG pubkey)
echo "$KA" > $D/ka; echo "$KB" > $D/kb

# Side A: kernel module under test
$A ip link add wg0 type wireguard
$A $WG set wg0 private-key $D/ka listen-port 51820 peer "$PB" endpoint 10.99.0.2:51821 allowed-ips 192.168.77.2/32,fd77::2/128
$A ip addr add 192.168.77.1/24 dev wg0; $A ip addr add fd77::1/64 dev wg0
$A ip link set wg0 up

# Side B: unmodified wireguard-go
mkdir -p /var/run/wireguard
WG_PROCESS_FOREGROUND=1 $B $WGGO -f wggo0 >$D/wggo.log 2>&1 &
GOPID=$!
for i in $(seq 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
[[ -S $SOCK ]] && kill -0 "$GOPID" || { cat "$D/wggo.log" >&2; exit 1; }
$B $WG set wggo0 private-key $D/kb listen-port 51821 peer "$PA" endpoint 10.99.0.1:51820 allowed-ips 192.168.77.1/32,fd77::1/128
$B ip addr add 192.168.77.2/24 dev wggo0; $B ip addr add fd77::2/64 dev wggo0
$B ip link set wggo0 up
sleep 1

hs() { $A $WG show wg0 latest-handshakes | awk '{print $2}'; }

start_iperf() {
	$A iperf3 -s -1 >$D/iperf-server.log 2>&1 &
	IPERF_PID=$!; sleep 0.5
	kill -0 "$IPERF_PID" || { cat "$D/iperf-server.log" >&2; exit 1; }
}
run_iperf() { # args passed to client in B; server restarted each time
	start_iperf
	$B iperf3 -c 192.168.77.1 -P 4 "$@" 2>&1 | grep -E "SUM.*(receiver|sender)" | tail -2
	wait "$IPERF_PID"
}

for stage in "$@"; do
echo "=== stage: $stage"
case $stage in
basic)
	$B ping -c 3 -i 0.2 192.168.77.1 | tail -2
	$B ping -6 -c 3 -i 0.2 fd77::1 | tail -2
	$A ping -c 3 -i 0.2 192.168.77.2 | tail -2
	echo "-- TCP B(go)->A(kernel)"; run_iperf -t 5
	echo "-- TCP A(kernel)->B(go)"; run_iperf -t 5 -R
	echo "-- TCP IPv6 B->A"; start_iperf
	$B iperf3 -6 -c fd77::1 -t 5 -P 4 2>&1 | grep -E "SUM.*receiver"
	wait "$IPERF_PID"
	echo "-- UDP B->A 300M (4 x 75M)"; run_iperf -u -b 75M -l 1300 -t 5
	;;
ports)
	# The first data may leave from a pool port until the stock peer's reply triggers the fallback; check the steady state.
	$A ping -c 3 -i 0.2 -q 192.168.77.2 >/dev/null
	$B ping -c 3 -i 0.2 -q 192.168.77.1 >/dev/null
	$B tcpdump -n -s 64 -i vB -w - 'udp dst port 51821' >"$D/ports.pcap" 2>/dev/null &
	CPID=$!
	sleep 0.3
	echo "-- TCP A(kernel)->B(go), 4 streams; stock peer must see only the listen port"
	run_iperf -t 5 -R
	jobs -pr | grep -Fx "$CPID" >/dev/null
	kill "$CPID"; wait "$CPID"
	ports=$($B tcpdump -nnr "$D/ports.pcap" 'udp dst port 51821' 2>/dev/null |
		awk '$3 ~ /^10\.99\.0\.1\./ { split($3, p, "."); print p[5] }' |
		sort -nu)
	echo "source ports observed: $(echo "$ports" | tr '\n' ' ')"
	# Stock peers trigger the single-port fallback (6eb4391): data must use only the listen port.
	listen=$($A $WG show wg0 listen-port)
	[ "$ports" = "$listen" ] || {
		echo "expected only listen port $listen toward a stock peer, observed: $ports"; exit 1;
	}
	;;
rebind)
	$B ping -c 2 -i 0.2 192.168.77.1 | tail -2
	echo "-- change listen port and rebuild socket pool"
	$A $WG set wg0 listen-port 51822
	test "$($A $WG show wg0 listen-port)" = 51822
	$B $WG set wggo0 peer "$PA" endpoint 10.99.0.1:51822
	$B ping -c 3 -i 0.2 192.168.77.1 | tail -2
	;;
reorder)
	# 90% go out immediately, 10% delayed 400 ms: at ~50 kpps that displaces
	# delayed packets ~20k counters behind (> 8,128 old window, < 131,008).
	$B tc qdisc add dev vB root netem delay ${DELAY:-400ms} reorder 90% limit 200000
	echo "-- UDP B->A ${RATE:-600}M (4 streams) with ${DELAY:-400ms} reorder of 10%"
	run_iperf -u -b $(( ${RATE:-600} / 4 ))M -l 1300 -t 8
	$B tc qdisc del dev vB root
	;;
dup)
	$B tc qdisc add dev vB root netem duplicate 50%
	$A tc qdisc add dev vA root netem duplicate 50%
	out=$($B ping -c 40 -i 0.05 192.168.77.1)
	echo "$out" | tail -2; n=$(awk '/DUP!/{n++} END{print n+0}' <<<"$out"); echo "DUP! lines: $n"
	[ "$n" = 0 ] || { echo "duplicates passed the replay check"; exit 1; }
	echo "-- TCP B->A under duplication"; run_iperf -t 4
	$B tc qdisc del dev vB root; $A tc qdisc del dev vA root
	;;
rekey)
	$B ping -c 2 -i 0.2 -q 192.168.77.1 >/dev/null
	h0=$(hs); echo "handshake t0=$h0"
	$B ping -i 1 -c 140 -q 192.168.77.1 >$D/rekey-ping.log &
	PP=$!
	start_iperf
	$B iperf3 -c 192.168.77.1 -t 135 -P 4 -b 12M >/dev/null 2>&1
	wait "$IPERF_PID"
	wait $PP; tail -2 $D/rekey-ping.log
	h1=$(hs); echo "handshake t1=$h1 (rekeyed: $([ "$h1" -gt "$h0" ] && echo yes || echo NO))"
	[ "$h1" -gt "$h0" ]
	;;
churn)
	# Remove/re-add the peer repeatedly while traffic flows (keypair free paths)
	$B ping -f -q -w 25 192.168.77.1 >$D/churn-ping.log 2>&1 &
	PP=$!
	for i in $(seq 40); do
		$A $WG set wg0 peer "$PB" remove
		sleep 0.2
		$A $WG set wg0 peer "$PB" endpoint 10.99.0.2:51821 allowed-ips 192.168.77.2/32,fd77::2/128
		sleep 0.3
	done
	wait $PP; tail -2 $D/churn-ping.log
	t=$(date +%s); r=0; $B ping -c 1 -i 0.5 -w 40 192.168.77.1 >/dev/null || r=$?
	echo "post-churn ping: $([ $r = 0 ] && echo ok || echo FAIL) after $(( $(date +%s) - t ))s"
	[ "$r" = 0 ]
	$B ping -c 3 -i 0.2 192.168.77.1 | tail -2
	;;
esac
kill -0 "$GOPID"
done
echo "=== kernel warnings since load:"
dmesg | tail -n +$((DM0+1)) | grep -iE "BUG|WARNING|Oops|use-after|refcount|kfree|vfree|wireguard.*(error|fail)" || echo none
