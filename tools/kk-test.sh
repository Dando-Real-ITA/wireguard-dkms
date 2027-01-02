#!/bin/bash
# Kernel <-> kernel functional matrix: both peers use the loaded module, each in its own netns over veth.
# Usage: sudo kk-test.sh <path-to-wireguard.ko|intree> <stage...>
# Stages: basic ports multiflow reorder dup roam rekey churn lifecycle (deletes and recreates A's wg0)
#   latency (ping, netperf TCP_RR, 64 B UDP pps) pps (only the 64 B UDP pps runs; PPS_STREAMS, default "1 8") peers (idle peer memory/add/remove: PEERS_N; active peers: PEERS_ACTIVE)
#         integrity integrity6 integrity-reorder integrity-dup: 8-stream TCP echo integrity test
#         (build first: cd tools/integrity && go build -o wg-integrity)
#         IT_BIN (tools/integrity/wg-integrity), IT_STREAMS (8), IT_DUR (150s for integrity/integrity6, crossing the 120 s rekey; 60s otherwise),
#         IT_RING/IT_PREFILL (1G/100M; 32M/3.2M under netem, where TCP is slow and must still wrap the ring)
#         DELAY (netem delay for reorder stages, 400ms), RTO_MIN (B's inner route rto_min in integrity-reorder, 1000ms; must exceed DELAY)
# Env (or tools/site.conf): WG (stock wg tool), RX_SPREAD (rx_spread; 0 = decrypt on the receiving CPU), UDP_GSO (udp_gso; 0 = one outer send per packet).
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: $0 <ko|intree> <stage...>" >&2; exit 2; }
KO=$1; shift
for stage in "$@"; do
	case $stage in
	basic|ports|multiflow|reorder|dup|roam|rekey|churn|lifecycle|integrity|integrity6|integrity-reorder|integrity-dup|latency|pps|peers) ;;
	*) echo "unknown stage: $stage" >&2; exit 2 ;;
	esac
done
TOOLS=$(cd "$(dirname "$0")" && pwd)
[ -f "$TOOLS/site.conf" ] && . "$TOOLS/site.conf"
WG=${WG:-wg}
IT_BIN=${IT_BIN:-$TOOLS/integrity/wg-integrity}
A="ip netns exec wgA"; B="ip netns exec wgB"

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
	if ((rc)); then echo "RESULT: FAIL"; else echo "RESULT: PASS"; fi
	exit "$rc"
}

PREMODS=$(lsmod | awk 'NR>1{print $1}')
grep -qx wireguard <<<"$PREMODS" && { echo "wireguard already loaded; refusing"; exit 1; }
namespaces=$(ip netns list)
grep -Eq '^wg[AB]([[:space:]]|$)' <<<"$namespaces" && { echo "wgA or wgB exists; refusing"; exit 1; }
DM0=$(dmesg | wc -l)
owned_ns=(); loading=0; loaded=0
D=/run/wgkk.$$.$RANDOM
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
[ -n "${UDP_GSO:-}" ] && echo "$UDP_GSO" > /sys/module/wireguard/parameters/udp_gso
[ -n "${DYNDBG:-}" ] && echo 'module wireguard +p' > /sys/kernel/debug/dynamic_debug/control
echo "module: $(cat /sys/module/wireguard/version) src_ports=$(cat /sys/module/wireguard/parameters/src_ports)"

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
drops() {
	local s=/sys/class/net/wg0/statistics
	echo "A=$($A cat $s/rx_dropped) B=$($B cat $s/rx_dropped) (tx_dropped A=$($A cat $s/tx_dropped) B=$($B cat $s/tx_dropped))"
}
nreset() { NSTAT_HISTORY=$D/nsA $A nstat -n; NSTAT_HISTORY=$D/nsB $B nstat -n; }
nshow() {
	for s in A B; do
		echo "   $s: $(NSTAT_HISTORY=$D/ns$s ip netns exec wg$s nstat -z TcpRetransSegs TcpExtTCPOFOQueue TcpExtTCPDSACKRecv 2>/dev/null |
			awk 'NR>1 && $1 !~ /^#/ {printf "%s=%s ", $1, $2}')"
	done
}
start_iperf() {
	$A iperf3 -s -1 >$D/iperf-server.log 2>&1 &
	IPERF_PID=$!; sleep 0.5
	kill -0 "$IPERF_PID" || { cat "$D/iperf-server.log" >&2; exit 1; }
}
stop_job() {
	jobs -pr | grep -Fx "$1" >/dev/null && kill "$1"
}
run_iperf() { # client in B, server in A
	start_iperf
	$B iperf3 -c 192.168.78.1 "$@" 2>&1 | grep -E "SUM.*(receiver|sender)|error" | tail -4
	wait "$IPERF_PID"
}
ports_seen() { # <ns-exec> <iface> <src-ip> <dst-port> <iperf args...>
	local X=$1 IF=$2 SRC=$3 DP=$4; shift 4
	$X tcpdump -n -s 64 -i $IF -w - "udp and src host $SRC and dst port $DP" >$D/p.pcap 2>/dev/null &
	CPID=$!; sleep 0.5
	run_iperf "$@" >/dev/null
	stop_job "$CPID"; wait "$CPID"
	port_count=$($X tcpdump -nnr $D/p.pcap 2>/dev/null | awk '{n = split($3, p, "."); print p[n]}' | sort -nu | wc -l)
}

cpustat() { awk '/^cpu[0-9]/ {print $1, $2+$3+$4+$7+$8, $2+$3+$4+$5+$6+$7+$8}' /proc/stat; }
cpubusy() { # <before-file>: per-CPU busy % since the snapshot, all CPUs (namespaces share them)
	cpustat | paste -d' ' "$1" - | awk '{d = $6 - $3; printf "%s:%d ", substr($1, 4), d ? 100 * ($5 - $2) / d : 0} END {print ""}'
}
run_integrity() { # <server addr> <dur> <ring> <prefill>
	local addr=$1 port=7000 cap_a cap_b pid
	$A "$IT_BIN" -server -listen "$addr:$port" -conns "${IT_STREAMS:-8}" >$D/it-srv.log 2>&1 &
	local SP=$!; sleep 0.5
	$B ping -c 1 -w 5 -q 192.168.78.1 >/dev/null
	d0=$(drops); nreset; h0=$(hs); cpustat >$D/cpu0
	# Outer source ports in each direction, sampled for 3 s after the streams start.
	( sleep 2; exec $A timeout 3 tcpdump -n -i vA -s 64 -w - 'udp and src host 10.98.0.2 and dst port 51820' >$D/ba.pcap 2>/dev/null ) &
	cap_a=$!
	( sleep 2; exec $B timeout 3 tcpdump -n -i vB -s 64 -w - 'udp and src host 10.98.0.1 and dst port 51821' >$D/ab.pcap 2>/dev/null ) &
	cap_b=$!
	# A failed client can leave the server blocked in Accept. Never wait unboundedly for it.
	if ! $B "$IT_BIN" -connect "$addr:$port" -streams "${IT_STREAMS:-8}" -duration "$2" -ring "$3" -prefill "$4" \
		-progress 15s >$D/it-cli.log 2>&1 ||
		! grep -qx 'INTEGRITY: PASS' $D/it-cli.log || ! grep -Eq '^total: sent [1-9]' $D/it-cli.log ||
		! timeout 5 tail --pid="$SP" -s 0.1 -f /dev/null || ! wait "$SP"; then
		cat $D/it-cli.log $D/it-srv.log
		fail "integrity test failed"
		exit 1
	fi
	echo "   per-CPU busy %: $(cpubusy $D/cpu0)"
	for pid in "$cap_a" "$cap_b"; do wait "$pid" || [ "$?" = 124 ]; done
	grep -vE "^stream [0-9]+: " $D/it-cli.log | sed 's/^/   /'
	grep -E "^stream [0-9]+: " $D/it-cli.log | awk '{printf "%s%s", (NR > 1 ? ", " : "   inner 5-tuples (B -> A): "), $3} END {print ""}'
	grep -E "server:.*mss" $D/it-srv.log | awk '{print $NF == "err=<nil>" ? $5 : $5 " " $NF}' | sort | uniq -c | sed 's/^/   server side /'
	for f in ab ba; do
		echo "   outer source ports ${f/ab/A->B}: $(tcpdump -nnr $D/$f.pcap 2>/dev/null | awk '{n = split($3, p, "."); c[p[n]]++} END {for (k in c) printf "%s(%d) ", k, c[k]}')" | sed 's/ba:/B->A:/'
	done
	echo "   rx_dropped before: $d0 after: $(drops)"; nshow
	echo "   handshakes: t0=$h0 t1=$(hs)"
}

cores() { # <before-file>: busy CPUs (sum over all CPUs) since the snapshot
	cpustat | paste -d' ' "$1" - | awk '{b += $5 - $2; t += $6 - $3} END {printf "%.2f", t ? NR * b / t : 0}'
}
kmem() { awk '/^(Slab|VmallocUsed|Percpu):/ {s += $2} END {print s}' /proc/meminfo; } # kB
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN {printf "%.2f s", b - a}'; }
wait_all() {
	local pid
	for pid in "$@"; do wait "$pid"; done
}
rr() { # <connections>: netperf TCP_RR B->A, 10 s each, run in parallel
	local i pids=()
	for i in $(seq $1); do $B netperf -j -H 192.168.78.1 -t TCP_RR -l 10 -- -o THROUGHPUT,P50_LATENCY,P99_LATENCY >$D/rr$i 2>&1 & pids+=($!); done
	wait_all "${pids[@]}"
	tail -q -n 1 $D/rr* | awk -F, '{t += $1; p += $2; if ($3 > m) m = $3} END {printf "   %.0f transactions/s total, p50 %.0f us (mean of connections), worst p99 %.0f us\n", t, p / NR, m}'
	rm -f $D/rr*
}
pps() { # <streams>: unpaced 64-byte UDP B->A, 10 s
	start_iperf
	cpustat >$D/cpu0
	$B iperf3 -c 192.168.78.1 -u -b 0 -l 64 -P $1 -t 10 --json 2>&1 | python3 -c '
import json, sys
d = sys.stdin.read(); e = json.loads(d[d.index("{"):])["end"]
s = e.get("sum_sent") or e["sum"]; r = e.get("sum_received") or e["sum"]
print("   sent %.0f kpps, received %.0f kpps (lost %d)" % (s["packets"] / s["seconds"] / 1e3,
      (r["packets"] - r["lost_packets"]) / r["seconds"] / 1e3, r["lost_packets"]), end="")'
	wait "$IPERF_PID"
	echo ", $(cores $D/cpu0) CPUs busy"
}
peer_keys() { # <count>: private/public key pairs in $D/keys.priv and $D/keys.pub, generated once
	local have=0 i
	[ -f $D/keys.pub ] && have=$(wc -l <$D/keys.pub)
	for i in $(seq $((have + 1)) $1); do
		k=$($WG genkey); echo "$k" >>$D/keys.priv; echo "$k" | $WG pubkey >>$D/keys.pub
	done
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
	ports_seen "$B" vB 10.98.0.1 51821 -P 8 -t 4 -R; na=$port_count; echo "A->B outer source ports: $na"
	ports_seen "$A" vA 10.98.0.2 51820 -P 8 -t 4; nb=$port_count; echo "B->A outer source ports: $nb"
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
	[ -n "${PCAP:-}" ] && { stop_job "$CPID"; wait "$CPID"; }
	$B tc qdisc del dev vB root
	;;
dup)
	$B tc qdisc add dev vB root netem duplicate 50%; $A tc qdisc add dev vA root netem duplicate 50%
	out=$($B ping -c 40 -i 0.05 192.168.78.1)
	echo "$out" | tail -2 | head -1; n=$(awk '/DUP!/{n++} END{print n+0}' <<<"$out"); echo "DUP! replies: $n"
	[ "$n" = 0 ] || fail "duplicates passed the replay check"
	echo "-- TCP B->A 8 streams under duplication"; run_iperf -P 8 -t 5
	$B tc qdisc del dev vB root; $A tc qdisc del dev vA root
	;;
roam)
	echo "-- B moves 10.98.0.2 -> 10.98.0.3 during 8-stream B->A TCP and flood ping"
	start_iperf
	$B iperf3 -c 192.168.78.1 -P 8 -t 12 >$D/roam-iperf.log 2>&1 &
	IP=$!
	$B ping -f -q -w 12 192.168.78.1 >$D/roam-ping.log 2>&1 &
	PP=$!
	sleep 4
	# Older kernels (6.8) default new netns to promote_secondaries=0, where deleting .2 would also delete .3.
	$B sysctl -qw net.ipv4.conf.vB.promote_secondaries=1
	$B ip addr add 10.98.0.3/24 dev vB; $B ip addr del 10.98.0.2/24 dev vB
	wait_all "$IP" "$PP" "$IPERF_PID"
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
	start_iperf
	$B iperf3 -c 192.168.78.1 -t 135 -P 8 --bidir -b 20M 2>&1 | grep -E "SUM.*receiver"
	wait "$IPERF_PID"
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
	start_iperf
	$B iperf3 -c 192.168.78.1 -P 8 --bidir -t 15 >/dev/null 2>&1 &
	IP=$!
	for i in 1 2 3 4 5; do sleep 1; $A ip link set wg0 down; sleep 0.3; $A ip link set wg0 up; done
	wait_all "$IP" "$IPERF_PID"
	$B ping -c 1 -w 10 192.168.78.1 >/dev/null && echo "ping after down/up under load: ok" || fail "ping after down/up"
	start_iperf
	$B timeout 20 iperf3 -c 192.168.78.1 -P 8 --bidir -t 10 >/dev/null 2>&1 &
	IP=$!
	sleep 3; kill -0 "$IP"; $A ip link del wg0; echo "A wg0 deleted under load"
	# Deleting the interface deliberately breaks this connection.
	wait "$IP" || true
	stop_job "$IPERF_PID" 2>/dev/null || true
	wait "$IPERF_PID" 2>/dev/null || true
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
	# netem holds B's original segments in B's own qdisc, which a real link never does. An RTO shorter than the delay finds them
	# still queued, and Linux TCP can then abort with ETIMEDOUT within seconds (retrans_stamp cleared while icsk_retransmits
	# stays nonzero), so keep the minimum RTO above DELAY.
	echo "-- B: inner route rto_min ${RTO_MIN:-1000ms}"
	$B ip route replace 192.168.78.0/24 dev wg0 src 192.168.78.2 rto_min ${RTO_MIN:-1000ms}
	run_integrity 192.168.78.1 ${IT_DUR:-60s} ${IT_RING:-32M} ${IT_PREFILL:-3.2M}
	echo "   netem B: $($B tc -s qdisc show dev vB | grep -o 'Sent.*')"
	$B tc qdisc del dev vB root
	$B ip route replace 192.168.78.0/24 dev wg0 proto kernel scope link src 192.168.78.2
	;;
integrity-dup)
	echo "-- netem on both sides: 50% duplication"
	$B tc qdisc add dev vB root netem duplicate 50%; $A tc qdisc add dev vA root netem duplicate 50%
	run_integrity 192.168.78.1 ${IT_DUR:-60s} ${IT_RING:-32M} ${IT_PREFILL:-3.2M}
	echo "   netem B: $($B tc -s qdisc show dev vB | grep -o 'Sent.*')"; echo "   netem A: $($A tc -s qdisc show dev vA | grep -o 'Sent.*')"
	$B tc qdisc del dev vB root; $A tc qdisc del dev vA root
	;;
latency)
	$A netserver -D >/dev/null 2>&1 &
	NETPID=$!; sleep 0.3; kill -0 "$NETPID"
	$B ping -c 2 -q 192.168.78.1 >/dev/null
	echo "-- ping idle, 1000 x 2 ms"; $B ping -c 1000 -i 0.002 -q 192.168.78.1 | tail -1 | sed 's/^/   /'
	echo "-- TCP_RR, 1 connection"; rr 1
	echo "-- TCP_RR, 8 connections"; rr 8
	echo "-- ping during 8-stream TCP B->A"
	start_iperf
	$B iperf3 -c 192.168.78.1 -P 8 -t 12 >$D/lat-iperf.log 2>&1 &
	IP=$!; sleep 2
	$B ping -c 500 -i 0.01 -q 192.168.78.1 | tail -1 | sed 's/^/   /'
	wait_all "$IP" "$IPERF_PID"; grep -E "SUM.*receiver" $D/lat-iperf.log | sed 's/^/   /'
	echo "-- UDP 64 B unpaced, 1 stream"; pps 1
	echo "-- UDP 64 B unpaced, 8 streams"; pps 8
	stop_job "$NETPID"; wait "$NETPID" || [ "$?" = 143 ]
	;;
pps)
	for n in ${PPS_STREAMS:-1 8}; do echo "-- UDP 64 B unpaced, $n stream(s)"; pps $n; done
	;;
peers)
	ifconf() { printf '[Interface]\nPrivateKey = %s\nListenPort = 51830\n' "$KA"; }
	echo "-- idle peers on A's wg1 (no handshakes); kernel memory = Slab + VmallocUsed + Percpu, shared host so +-few MiB noise"
	for n in ${PEERS_N:-1000 5000}; do
		peer_keys $n
		{ ifconf; head -n $n $D/keys.pub | awk '{printf "[Peer]\nPublicKey = %s\nAllowedIPs = fd7b::%x/128\nEndpoint = 10.98.0.2:%d\n", $1, NR, 40000 + NR % 20000}'; } >$D/wg1.conf
		ifconf >$D/wg1-empty.conf
		m0=$(kmem); $A ip link add wg1 type wireguard; sleep 1; m1=$(kmem)
		t=$(now); $A $WG setconf wg1 $D/wg1.conf; ts=$(since $t); sleep 1; m2=$(kmem)
		t=$(now); $A $WG setconf wg1 $D/wg1-empty.conf; tr=$(since $t)
		$A $WG setconf wg1 $D/wg1.conf
		t=$(now); $A ip link del wg1; td=$(since $t); sleep 2; m3=$(kmem)
		echo "   $n peers: interface $(( (m1 - m0) / 1024 )) MiB, $(( (m2 - m1) / n )) KiB/peer; add $ts, remove all $tr," \
			"delete interface with peers $td; after delete $(( (m3 - m0) / 1024 )) MiB vs. before"
	done
	M=${PEERS_ACTIVE:-32}; peer_keys $M
	echo "-- $M active peers: A's wg1 <-> $M interfaces in B (one per peer, policy-routed by source address)"
	addr() { printf 'fd7a::%x' $(($1 + 1)); }
	# B's ports are kernel-picked: the local port range here can cover any fixed choice
	for i in $(seq $M); do
		sed -n "${i}p" $D/keys.priv >$D/kp
		$B ip link add wgp$i type wireguard
		$B $WG set wgp$i private-key $D/kp peer "$PA" endpoint 10.98.0.1:51830 allowed-ips fd7a::1/128
		$B ip addr add $(addr $i)/128 dev wgp$i nodad; $B ip link set wgp$i up
		$B ip -6 route add fd7a::1/128 dev wgp$i table $((100 + i)); $B ip -6 rule add from $(addr $i) table $((100 + i))
	done
	{ ifconf; for i in $(seq $M); do
		printf '[Peer]\nPublicKey = %s\nAllowedIPs = %s/128\nEndpoint = 10.98.0.2:%d\n' \
			"$(sed -n "${i}p" $D/keys.pub)" $(addr $i) $($B $WG show wgp$i listen-port)
	done; } >$D/wg1.conf
	$A ip link add wg1 type wireguard; $A $WG setconf wg1 $D/wg1.conf
	$A ip addr add fd7a::1/64 dev wg1 nodad; $A ip link set wg1 up
	rm -f $D/kp; sleep 1; m1=$(kmem); t=$(now)
	pids=()
	for i in $(seq $M); do $A ping -6 -c 1 -w 5 -q $(addr $i) >/dev/null & pids+=($!); done
	wait_all "${pids[@]}"; elapsed=$(since "$t")
	hs1=$($A $WG show wg1 latest-handshakes | awk '$2 > 0' | wc -l); sleep 1
	echo "   first ping to all peers (handshakes): $elapsed, $hs1/$M handshakes; memory $(( ($(kmem) - m1) / M )) KiB per peer (both ends)"
	[ "$hs1" = "$M" ] || fail "missing handshakes"
	pids=()
	for i in $(seq $M); do $A ping -6 -c 50 -i 0.02 -q $(addr $i) >$D/pp$i 2>&1 & pids+=($!); done
	wait_all "${pids[@]}"
	cat $D/pp* | awk -F'[/ ]' '/received/ {r += $4; s += $1} /^rtt/ {a += $8; n++; if ($9 > m) m = $9}
		END {printf "   ping all peers in parallel: %d/%d replies, mean avg %.3f ms, worst max %.3f ms\n", r, s, a / n, m}'
	rm -f $D/pp*
	for dir in "" -R; do
		servers=(); pids=()
		for i in $(seq $M); do $B iperf3 -s -1 -p $((5300 + i)) -B $(addr $i) >/dev/null & servers+=($!); done; sleep 1
		cpustat >$D/cpu0
		for i in $(seq $M); do $A iperf3 -6 -c $(addr $i) -p $((5300 + i)) -t 10 --connect-timeout 3000 $dir --json >$D/pi$i.json 2>&1 & pids+=($!); done
		wait_all "${pids[@]}" "${servers[@]}"
		c=$(cores $D/cpu0)
		python3 - $D/pi*.json <<'EOF'
import json, sys
bps, retr, bad = [], 0, 0
for f in sys.argv[1:]:
	try:
		d = json.load(open(f))
		if "error" in d: raise ValueError(d["error"])
		e = d["end"]
		bps.append(e["sum_received"]["bits_per_second"] / 1e9); retr += e["sum_sent"].get("retransmits", 0)
	except Exception:
		bad += 1
print("   %d TCP streams, one per peer: %.2f Gbit/s total, per peer min/max %.2f/%.2f, retransmits %d, failed %d"
      % (len(bps) + bad, sum(bps), min(bps or [0]), max(bps or [0]), retr, bad), end="")
sys.exit(int(bool(bad)))
EOF
		echo " ($([ -n "$dir" ] && echo "B->A" || echo "A->B")), $c CPUs busy"
		rm -f $D/pi*.json
	done
	for i in $(seq $M); do $B ip -6 rule del from $(addr $i) table $((100 + i)); $B ip link del wgp$i; done
	$A ip link del wg1
	;;
esac
done
echo "=== kernel warnings since load:"
dmesg | tail -n +$((DM0+1)) | grep -iE "BUG|WARNING|Oops|use-after|refcount|kfree|vfree|lockdep|circular|wireguard.*(error|fail)" || echo none
exit "$FAIL"
