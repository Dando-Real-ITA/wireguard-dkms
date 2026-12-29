#!/bin/bash
# Kernel <-> kernel functional matrix: both peers use the loaded module, each in its own netns over veth.
# Usage: sudo kk-test.sh <path-to-wireguard.ko|intree> <stage...>
# Stages: basic ports multiflow reorder dup roam rekey churn lifecycle (deletes and recreates A's wg0)
#         integrity integrity6 integrity-reorder integrity-dup: 8-stream TCP echo integrity test
#         (build first: cd tools/integrity && go build -o wg-integrity)
#         IT_BIN (tools/integrity/wg-integrity), IT_STREAMS (8), IT_DUR (150s for integrity/integrity6, crossing the 120 s rekey; 60s otherwise),
#         IT_RING/IT_PREFILL (1G/100M; 32M/3.2M under netem, where TCP is slow and must still wrap the ring)
# Env (or tools/site.conf): WG (stock wg tool).
set -u
KO=$1; shift
TOOLS=$(cd "$(dirname "$0")" && pwd)
[ -f "$TOOLS/site.conf" ] && . "$TOOLS/site.conf"
D=/tmp/wgkk
WG=${WG:-wg}
IT_BIN=${IT_BIN:-$TOOLS/integrity/wg-integrity}
A="ip netns exec wgA"; B="ip netns exec wgB"
mkdir -p $D

cleanup() {
	[ -n "${CPID:-}" ] && kill "$CPID" 2>/dev/null
	ip netns pids wgA 2>/dev/null | xargs -r kill 2>/dev/null
	ip netns pids wgB 2>/dev/null | xargs -r kill 2>/dev/null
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
[ -n "${DYNDBG:-}" ] && echo 'module wireguard +p' > /sys/kernel/debug/dynamic_debug/control
echo "module: $(cat /sys/module/wireguard/version) src_ports=$(cat /sys/module/wireguard/parameters/src_ports)"

ip netns add wgA; ip netns add wgB
ip link add vA netns wgA type veth peer name vB netns wgB
$A ip link set lo up; $B ip link set lo up
$A ip addr add 10.98.0.1/24 dev vA; $B ip addr add 10.98.0.2/24 dev vB
$A ip link set vA up; $B ip link set vB up

umask 077
KA=$($WG genkey); KB=$($WG genkey)
PA=$(echo "$KA" | $WG pubkey); PB=$(echo "$KB" | $WG pubkey)
echo "$KA" > $D/ka; echo "$KB" > $D/kb
wg0_a() {
	$A ip link add wg0 type wireguard
	$A $WG set wg0 private-key $D/ka listen-port 51820 peer "$PB" endpoint 10.98.0.2:51821 allowed-ips 192.168.78.2/32,fd78::2/128
	$A ip addr add 192.168.78.1/24 dev wg0; $A ip addr add fd78::1/64 dev wg0 nodad; $A ip link set wg0 up
}
wg0_a
$B ip link add wg0 type wireguard
$B $WG set wg0 private-key $D/kb listen-port 51821 peer "$PA" endpoint 10.98.0.1:51820 allowed-ips 192.168.78.1/32,fd78::1/128
$B ip addr add 192.168.78.2/24 dev wg0; $B ip addr add fd78::2/64 dev wg0 nodad; $B ip link set wg0 up
sleep 0.5

FAIL=0
fail() { echo "FAIL: $*"; FAIL=1; }
hs() { $A $WG show wg0 latest-handshakes | awk '{print $2}'; }
drops() { echo "A=$($A cat /sys/class/net/wg0/statistics/rx_dropped) B=$($B cat /sys/class/net/wg0/statistics/rx_dropped)"; }
nreset() { NSTAT_HISTORY=$D/nsA $A nstat -n; NSTAT_HISTORY=$D/nsB $B nstat -n; }
nshow() {
	for s in A B; do
		echo "   $s: $(NSTAT_HISTORY=$D/ns$s ip netns exec wg$s nstat -z TcpRetransSegs TcpExtTCPOFOQueue TcpExtTCPDSACKRecv 2>/dev/null |
			awk 'NR>1 && $1 !~ /^#/ {printf "%s=%s ", $1, $2}')"
	done
}
run_iperf() { # client in B, server in A
	$A pkill -x iperf3 2>/dev/null; sleep 0.3
	$A iperf3 -s -D -1; sleep 0.5
	$B iperf3 -c 192.168.78.1 "$@" 2>&1 | grep -E "SUM.*(receiver|sender)|error" | tail -4
}
ports_seen() { # <ns-exec> <iface> <src-ip> <dst-port> <iperf args...>
	local X=$1 IF=$2 SRC=$3 DP=$4; shift 4
	$X tcpdump -n -i $IF -w $D/p.pcap "udp and src host $SRC and dst port $DP" >/dev/null 2>&1 &
	CPID=$!; sleep 0.5
	run_iperf "$@" >/dev/null
	kill -INT $CPID; wait $CPID 2>/dev/null; unset CPID
	$X tcpdump -nnr $D/p.pcap 2>/dev/null | awk '{n = split($3, p, "."); print p[n]}' | sort -nu | wc -l
}

cpustat() { awk '/^cpu[0-9]/ {print $1, $2+$3+$4+$7+$8, $2+$3+$4+$5+$6+$7+$8}' /proc/stat; }
cpubusy() { # <before-file>: per-CPU busy % since the snapshot, all CPUs (namespaces share them)
	cpustat | paste -d' ' "$1" - | awk '{d = $6 - $3; printf "%s:%d ", substr($1, 4), d ? 100 * ($5 - $2) / d : 0} END {print ""}'
}
run_integrity() { # <server addr> <dur> <ring> <prefill>
	local addr=$1 port=7000
	$A $IT_BIN -server -listen "$addr:$port" -conns ${IT_STREAMS:-8} >$D/it-srv.log 2>&1 &
	local SP=$!; sleep 0.5
	$B ping -c 1 -w 5 -q 192.168.78.1 >/dev/null
	d0=$(drops); nreset; h0=$(hs); cpustat >$D/cpu0
	# Outer source ports in each direction, sampled for 3 s after the streams start.
	( sleep 2; $A timeout 3 tcpdump -n -i vA -s 64 -w $D/ba.pcap 'udp and src host 10.98.0.2 and dst port 51820' >/dev/null 2>&1 ) &
	( sleep 2; $B timeout 3 tcpdump -n -i vB -s 64 -w $D/ab.pcap 'udp and src host 10.98.0.1 and dst port 51821' >/dev/null 2>&1 ) &
	$B $IT_BIN -connect "$addr:$port" -streams ${IT_STREAMS:-8} -duration $2 -ring $3 -prefill $4 \
		-progress 15s >$D/it-cli.log 2>&1
	local rc=$?
	echo "   per-CPU busy %: $(cpubusy $D/cpu0)"
	wait $SP 2>/dev/null; wait
	grep -vE "^stream [0-9]+: " $D/it-cli.log | sed 's/^/   /'
	grep -E "^stream [0-9]+: " $D/it-cli.log | awk '{printf "%s%s", (NR > 1 ? ", " : "   inner 5-tuples (B -> A): "), $3} END {print ""}'
	grep -E "server:.*mss" $D/it-srv.log | awk '{print $NF == "err=<nil>" ? $5 : $5 " " $NF}' | sort | uniq -c | sed 's/^/   server side /'
	for f in ab ba; do
		echo "   outer source ports ${f/ab/A->B}: $(tcpdump -nnr $D/$f.pcap 2>/dev/null | awk '{n = split($3, p, "."); c[p[n]]++} END {for (k in c) printf "%s(%d) ", k, c[k]}')" | sed 's/ba:/B->A:/'
	done
	echo "   rx_dropped before: $d0 after: $(drops)"; nshow
	echo "   handshakes: t0=$h0 t1=$(hs)"
	[ $rc = 0 ] || fail "integrity test failed"
}

for stage in "$@"; do
echo "=== stage: $stage"
case $stage in
basic)
	$B ping -c 3 -i 0.2 192.168.78.1 | tail -2 | head -1
	$B ping -6 -c 3 -i 0.2 fd78::1 | tail -2 | head -1
	$A ping -c 3 -i 0.2 192.168.78.2 | tail -2 | head -1
	echo "-- TCP B->A 4 streams"; run_iperf -P 4 -t 5
	echo "-- TCP A->B 4 streams"; run_iperf -P 4 -t 5 -R
	echo "-- UDP B->A 4 x 150M"; run_iperf -u -b 150M -l 1300 -P 4 -t 5
	;;
ports)
	na=$(ports_seen "$B" vB 10.98.0.1 51821 -P 8 -t 4 -R); echo "A->B outer source ports: $na"
	nb=$(ports_seen "$A" vA 10.98.0.2 51820 -P 8 -t 4); echo "B->A outer source ports: $nb"
	[ "$na" -gt 1 ] && [ "$nb" -gt 1 ] || fail "expected multiple source ports in both directions"
	;;
multiflow)
	d0=$(drops); nreset
	echo "-- TCP 8 streams bidirectional, 20 s"; run_iperf -P 8 --bidir -t 20
	echo "   rx_dropped before: $d0 after: $(drops)"; nshow
	;;
reorder)
	$B tc qdisc add dev vB root netem delay ${DELAY:-400ms} reorder 90% limit 200000
	d0=$(drops)
	[ -n "${PCAP:-}" ] && { $A tcpdump -n -i vA -s 80 -B 262144 -w "$PCAP" 'udp dst port 51820' >/dev/null 2>&1 & CPID=$!; sleep 0.5; }
	echo "-- UDP B->A 4 x 150M with ${DELAY:-400ms} delay on 10% of packets"
	run_iperf -u -b 150M -l 1300 -P 4 -t 8
	echo "-- TCP B->A 8 streams under the same reorder"; run_iperf -P 8 -t 8
	echo "   rx_dropped before: $d0 after: $(drops)"
	[ -n "${PCAP:-}" ] && { kill -INT "$CPID"; wait "$CPID"; unset CPID; }
	$B tc qdisc del dev vB root
	;;
dup)
	$B tc qdisc add dev vB root netem duplicate 50%; $A tc qdisc add dev vA root netem duplicate 50%
	out=$($B ping -c 40 -i 0.05 192.168.78.1)
	echo "$out" | tail -2 | head -1; n=$(echo "$out" | grep -c 'DUP!'); echo "DUP! replies: $n"
	[ "$n" = 0 ] || fail "duplicates passed the replay check"
	echo "-- TCP B->A 8 streams under duplication"; run_iperf -P 8 -t 5
	$B tc qdisc del dev vB root; $A tc qdisc del dev vA root
	;;
roam)
	echo "-- B moves 10.98.0.2 -> 10.98.0.3 during 8-stream B->A TCP and flood ping"
	$A pkill -x iperf3 2>/dev/null; sleep 0.3; $A iperf3 -s -D -1; sleep 0.5
	$B iperf3 -c 192.168.78.1 -P 8 -t 12 >$D/roam-iperf.log 2>&1 &
	IP=$!
	$B ping -f -q -w 12 192.168.78.1 >$D/roam-ping.log 2>&1 &
	PP=$!
	sleep 4
	$B ip addr add 10.98.0.3/24 dev vB; $B ip addr del 10.98.0.2/24 dev vB
	wait $IP $PP
	grep -E "SUM.*receiver" $D/roam-iperf.log; tail -2 $D/roam-ping.log | head -1
	ep=$($A $WG show wg0 endpoints | awk '{print $2}'); echo "A's endpoint for B: $ep"
	case $ep in 10.98.0.3:*) ;; *) fail "endpoint not roamed";; esac
	$A ping -c 3 -i 0.2 192.168.78.2 | tail -2 | head -1
	$B ip addr add 10.98.0.2/24 dev vB; $B ip addr del 10.98.0.3/24 dev vB
	$B ping -c 3 -i 0.2 192.168.78.1 >/dev/null; echo "restored: $($A $WG show wg0 endpoints | awk '{print $2}')"
	;;
rekey)
	$B ping -c 2 -i 0.2 -q 192.168.78.1 >/dev/null
	h0=$(hs); echo "handshake t0=$h0"
	$B ping -i 1 -c 140 -q 192.168.78.1 >$D/rekey-ping.log &
	PP=$!
	$A pkill -x iperf3 2>/dev/null; sleep 0.3; $A iperf3 -s -D -1; sleep 0.3
	$B iperf3 -c 192.168.78.1 -t 135 -P 8 --bidir -b 20M 2>&1 | grep -E "SUM.*receiver"
	wait $PP; tail -2 $D/rekey-ping.log | head -1
	h1=$(hs); echo "handshake t1=$h1"; [ "$h1" -gt "$h0" ] || fail "no rekey"
	;;
churn)
	$B ping -f -q -w 25 192.168.78.1 >$D/churn-ping.log 2>&1 &
	PP=$!
	for i in $(seq 40); do
		$A $WG set wg0 peer "$PB" remove; sleep 0.2
		$A $WG set wg0 peer "$PB" endpoint 10.98.0.2:51821 allowed-ips 192.168.78.2/32,fd78::2/128; sleep 0.3
	done
	wait $PP; tail -2 $D/churn-ping.log | head -1
	$B ping -c 1 -w 40 192.168.78.1 >/dev/null && echo "post-churn ping: ok" || fail "post-churn ping"
	;;
lifecycle)
	$A pkill -x iperf3 2>/dev/null; sleep 0.3; $A iperf3 -s -D -1; sleep 0.3
	$B iperf3 -c 192.168.78.1 -P 8 --bidir -t 15 >/dev/null 2>&1 &
	IP=$!
	for i in 1 2 3 4 5; do sleep 1; $A ip link set wg0 down; sleep 0.3; $A ip link set wg0 up; done
	wait $IP
	$B ping -c 1 -w 10 192.168.78.1 >/dev/null && echo "ping after down/up under load: ok" || fail "ping after down/up"
	$A pkill -x iperf3 2>/dev/null; sleep 0.3; $A iperf3 -s -D -1; sleep 0.3
	$B timeout 20 iperf3 -c 192.168.78.1 -P 8 --bidir -t 10 >/dev/null 2>&1 &
	IP=$!
	sleep 3; $A ip link del wg0; echo "A wg0 deleted under load"
	wait $IP
	wg0_a
	$B ping -c 1 -w 10 192.168.78.1 >/dev/null && echo "ping after A wg0 recreated: ok" || fail "ping after A wg0 recreated"
	;;
integrity)
	run_integrity 192.168.78.1 ${IT_DUR:-150s} ${IT_RING:-1G} ${IT_PREFILL:-100M}
	;;
integrity6)
	run_integrity "[fd78::1]" ${IT_DUR:-150s} ${IT_RING:-1G} ${IT_PREFILL:-100M}
	;;
integrity-reorder)
	echo "-- netem on B: ${DELAY:-400ms} delay on 10% of packets"
	$B tc qdisc add dev vB root netem delay ${DELAY:-400ms} reorder 90% limit 200000
	run_integrity 192.168.78.1 ${IT_DUR:-60s} ${IT_RING:-32M} ${IT_PREFILL:-3.2M}
	echo "   netem B: $($B tc -s qdisc show dev vB | grep -o 'Sent.*')"
	$B tc qdisc del dev vB root
	;;
integrity-dup)
	echo "-- netem on both sides: 50% duplication"
	$B tc qdisc add dev vB root netem duplicate 50%; $A tc qdisc add dev vA root netem duplicate 50%
	run_integrity 192.168.78.1 ${IT_DUR:-60s} ${IT_RING:-32M} ${IT_PREFILL:-3.2M}
	echo "   netem B: $($B tc -s qdisc show dev vB | grep -o 'Sent.*')"; echo "   netem A: $($A tc -s qdisc show dev vA | grep -o 'Sent.*')"
	$B tc qdisc del dev vB root; $A tc qdisc del dev vA root
	;;
esac
done
echo "=== kernel warnings since load:"
dmesg | tail -n +$((DM0+1)) | grep -iE "BUG|WARNING|Oops|use-after|refcount|kfree|vfree|lockdep|circular|wireguard.*(error|fail)" || echo none
[ $FAIL = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"
