#!/bin/bash
# Kernel <-> unmodified wireguard-go functional matrix, each peer in its own netns over veth. Run as root.
# Usage: interop.sh <path-to-wireguard.ko|intree> <stage...>
# Stages: basic ports rebind reorder dup rekey churn
# Env (or tools/site.conf): WG (stock wg tool), WGGO (wireguard-go binary).
set -u
KO=$1; shift
TOOLS=$(cd "$(dirname "$0")" && pwd)
[ -f "$TOOLS/site.conf" ] && . "$TOOLS/site.conf"
WG=${WG:-wg}
WGGO=${WGGO:-wireguard-go}
D=/tmp/wginterop
mkdir -p $D
A="ip netns exec wgA"; B="ip netns exec wgB"

cleanup() {
	[ -n "${GOPID:-}" ] && kill "$GOPID" 2>/dev/null
	[ -n "${CPID:-}" ] && kill "$CPID" 2>/dev/null
	$A pkill -x iperf3 2>/dev/null
	ip netns del wgA 2>/dev/null; ip netns del wgB 2>/dev/null
	sleep 1
	rmmod wireguard 2>/dev/null
	for m in libcurve25519 ip6_udp_tunnel udp_tunnel; do
		echo "$PREMODS" | grep -qx $m || rmmod $m 2>/dev/null
	done
	rm -rf "$D"
}

lsmod | grep -q '^wireguard ' && { echo "wireguard already loaded; refusing"; exit 1; }
DM0=$(dmesg | wc -l)
PREMODS=$(lsmod | awk 'NR>1{print $1}')
trap cleanup EXIT

if [ "$KO" = intree ]; then modprobe wireguard; else
	modprobe -a udp_tunnel ip6_udp_tunnel libcurve25519; insmod "$KO"; fi
echo "module: $(dmesg | grep "WireGuard .* loaded" | tail -1 | sed "s/.*WireGuard/WireGuard/")"

ip netns add wgA; ip netns add wgB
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
for i in $(seq 50); do [ -S /var/run/wireguard/wggo0.sock ] && break; sleep 0.1; done
$B $WG set wggo0 private-key $D/kb listen-port 51821 peer "$PA" endpoint 10.99.0.1:51820 allowed-ips 192.168.77.1/32,fd77::1/128
$B ip addr add 192.168.77.2/24 dev wggo0; $B ip addr add fd77::2/64 dev wggo0
$B ip link set wggo0 up
sleep 1
$A iperf3 -s -D -1 >/dev/null 2>&1 || true

hs() { $A $WG show wg0 latest-handshakes | awk '{print $2}'; }

run_iperf() { # args passed to client in B; server restarted each time
	$A pkill -x iperf3 2>/dev/null; sleep 0.3
	$A iperf3 -s -D -1; sleep 0.5
	$B iperf3 -c 192.168.77.1 -P 4 "$@" 2>&1 | grep -E "SUM.*(receiver|sender)" | tail -2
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
	echo "-- TCP IPv6 B->A"; $A pkill -x iperf3; sleep 0.3; $A iperf3 -s -D -1; sleep 0.5
	$B iperf3 -6 -c fd77::1 -t 5 -P 4 2>&1 | grep -E "SUM.*receiver"
	echo "-- UDP B->A 300M (4 x 75M)"; run_iperf -u -b 75M -l 1300 -t 5
	;;
ports)
	# The first data may leave from a pool port until the stock peer's reply triggers the fallback; check the steady state.
	$A ping -c 3 -i 0.2 -q 192.168.77.2 >/dev/null
	$B ping -c 3 -i 0.2 -q 192.168.77.1 >/dev/null
	$B tcpdump -n -i vB -w "$D/ports.pcap" 'udp dst port 51821' >/dev/null 2>&1 &
	CPID=$!
	sleep 0.3
	echo "-- TCP A(kernel)->B(go), 4 streams; stock peer must see only the listen port"
	run_iperf -t 5 -R
	kill -INT "$CPID" 2>/dev/null || true
	wait "$CPID" 2>/dev/null || true
	unset CPID
	ports=$($B tcpdump -nnr "$D/ports.pcap" 'udp dst port 51821' 2>/dev/null |
		awk '$3 ~ /^10\.99\.0\.1\./ { split($3, p, "."); print p[5] }' |
		sort -nu)
	echo "source ports observed: $(echo "$ports" | tr '\n' ' ')"
	# Stock peers trigger the single-port fallback (6eb4391): data must use only the listen port.
	[ "$(echo "$ports" | sed '/^$/d' | tr -d ' \n')" = 51820 ] || {
		echo "expected only listen port 51820 toward a stock peer, observed: $ports"; exit 1;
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
	echo "$out" | tail -2; echo "DUP! lines: $(echo "$out" | grep -c 'DUP!')"
	echo "-- TCP B->A under duplication"; run_iperf -t 4
	$B tc qdisc del dev vB root; $A tc qdisc del dev vA root
	;;
rekey)
	$B ping -c 2 -i 0.2 -q 192.168.77.1 >/dev/null
	h0=$(hs); echo "handshake t0=$h0"
	$B ping -i 1 -c 140 -q 192.168.77.1 >$D/rekey-ping.log &
	PP=$!
	$A iperf3 -s -D; sleep 0.3
	$B iperf3 -c 192.168.77.1 -t 135 -P 4 -b 12M >/dev/null 2>&1
	wait $PP; tail -2 $D/rekey-ping.log
	h1=$(hs); echo "handshake t1=$h1 (rekeyed: $([ "$h1" -gt "$h0" ] && echo yes || echo NO))"
	$A pkill -x iperf3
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
	t=$(date +%s); $B ping -c 1 -i 0.5 -w 40 192.168.77.1 >/dev/null; r=$?
	echo "post-churn ping: $([ $r = 0 ] && echo ok || echo FAIL) after $(( $(date +%s) - t ))s"
	$B ping -c 3 -i 0.2 192.168.77.1 | tail -2
	;;
esac
done
echo "=== kernel warnings since load:"
dmesg | tail -n +$((DM0+1)) | grep -iE "BUG|WARNING|Oops|use-after|refcount|kfree|vfree|wireguard.*(error|fail)" || echo none
