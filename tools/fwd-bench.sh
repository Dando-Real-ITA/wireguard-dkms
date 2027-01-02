#!/bin/bash
# Forwarding benchmark on one host, modelled on toonk.io/wireguard-dpdk: pfG (pktgen) -> pfA (wg0 encrypt) => pfB (wg0 decrypt) -> pfS (sink).
# Run as root: fwd-bench.sh <ko|intree|loaded> [plain] [wg] [perf]
#   <ko> / intree: loaded for the run and unloaded after (refuses if wireguard is already loaded); loaded: use the loaded module as is.
#   plain: same path routed without WireGuard; wg: through the tunnel; perf: perf record -a during each wg case.
#   env: DUR=8 (seconds per case), BURST=1 (pktgen packets per BH section; >1 injects them as received on pfA's vGA, as a NIC poll does), ONLY=<regex on case labels>, PERFG=1 (call graphs + callers of CALLERS, default the lock slow paths), RX_SPREAD, UDP_GSO (rx_spread, udp_gso of the module),
#     RPS=<hex cpumask for the outer links>, PROF_CPUS=<list, e.g. 0-3> (perf: also the split on those CPUs alone), OUTER_HASH=1 (0: the outer packets keep the inner flow's hash across veth; needs clang), WG=wg
#   Remote: ssh host 'sudo bash -s loaded wg' < tools/fwd-bench.sh
# Generator and both gateways share the host's CPUs: results are a per-host figure for encrypt + decrypt + two forwards, not one gateway's capacity.
set -uo pipefail
KO=${1:-}; shift || true
case "$KO" in
	""|plain|wg|perf) echo "usage: $0 <ko|intree|loaded> [plain] [wg] [perf]"; exit 2;;
esac
MODES="${*:-plain wg}"
WG=${WG:-wg}
PROFILE=0; [[ " $MODES " == *" perf "* ]] && PROFILE=1
NS="pfG pfA pfB pfS"
D=/run/fwdbench; KD=/etc/wireguard
DUR=${DUR:-8}; BURST=${BURST:-1}
ONLY=${ONLY:-}; PERFG=${PERFG:-0}
for n in $NS; do ip netns list | grep -qw "$n" && { echo "netns $n exists; refusing"; exit 1; }; done
[ -e $KD/pfA.key ] && { echo "$KD/pfA.key exists; refusing"; exit 1; }
if [ "$KO" = loaded ]; then
	lsmod | grep -q '^wireguard ' || { echo "wireguard not loaded"; exit 1; }
else
	lsmod | grep -q '^wireguard ' && { echo "wireguard already loaded; refusing (use 'loaded')"; exit 1; }
	[ "$KO" = intree ] || [ -f "$KO" ] || { echo "$KO: not found"; exit 1; }
fi
PG_LOADED=0; lsmod | grep -q '^pktgen' && PG_LOADED=1
WG_LOADED=0; SPREAD_OLD=; GSO_OLD=
cleanup() {
	set +e
	for n in pfG pfA; do ip netns exec $n sh -c 'echo stop > /proc/net/pktgen/pgctrl' 2>/dev/null; done
	for p in $(jobs -pr); do kill $p 2>/dev/null; done; wait 2>/dev/null
	for n in $NS; do ip netns del $n 2>/dev/null; done
	rm -f $KD/pfA.key $KD/pfB.key $KD/pfB2.key; rm -rf $D
	sleep 1; ((PG_LOADED)) || rmmod pktgen 2>/dev/null
	[ -n "$SPREAD_OLD" ] && echo "$SPREAD_OLD" > /sys/module/wireguard/parameters/rx_spread
	[ -n "$GSO_OLD" ] && echo "$GSO_OLD" > /sys/module/wireguard/parameters/udp_gso
	# Devices of deleted netns are released asynchronously.
	if ((WG_LOADED)); then
		for i in $(seq 40); do rmmod wireguard 2>/dev/null && break; sleep 0.25; done
		lsmod | grep -q '^wireguard ' && echo "rmmod wireguard failed"
	fi
}
trap cleanup EXIT; trap 'exit 1' INT TERM
if [ "$KO" = intree ]; then
	modprobe wireguard $(tr , " " <<<"${WG_PARAMS:-}") || exit 1; WG_LOADED=1
elif [ "$KO" != loaded ]; then
	modprobe -a udp_tunnel ip6_udp_tunnel libcurve25519 && insmod "$KO" $(tr , " " <<<"${WG_PARAMS:-}") || exit 1; WG_LOADED=1
fi
if [ -n "${RX_SPREAD:-}" ]; then
	SPREAD_OLD=$(cat /sys/module/wireguard/parameters/rx_spread)
	echo "$RX_SPREAD" > /sys/module/wireguard/parameters/rx_spread || exit 1
fi
if [ -n "${UDP_GSO:-}" ]; then
	GSO_OLD=$(cat /sys/module/wireguard/parameters/udp_gso)
	echo "$UDP_GSO" > /sys/module/wireguard/parameters/udp_gso || exit 1
fi
mkdir -p $D; modprobe pktgen
G="ip netns exec pfG"; A="ip netns exec pfA"; B="ip netns exec pfB"; S="ip netns exec pfS"
for n in $NS; do ip netns add $n; ip netns exec $n ip link set lo up; ip netns exec $n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0; done
ip link add vG netns pfG type veth peer name vGA netns pfA
ip link add vAB netns pfA type veth peer name vBA netns pfB
ip link add vBS netns pfB type veth peer name vS netns pfS
$G ip addr add 10.200.1.2/24 dev vG; $A ip addr add 10.200.1.1/24 dev vGA
$A ip addr add 10.200.0.1/24 dev vAB; $B ip addr add 10.200.0.2/24 dev vBA
$B ip addr add 10.200.3.1/24 dev vBS; $S ip addr add 10.200.3.2/24 dev vS; $S ip addr add 10.200.3.130/24 dev vS
$G ip link set vG up; $A ip link set vGA up; $A ip link set vAB up; $B ip link set vBA up; $B ip link set vBS up; $S ip link set vS up
# RPS on the tunnel's outer links: steers each outer flow to a CPU of the mask, as RSS with fewer queues than CPUs plus RPS would.
if [ -n "${RPS:-}" ]; then
	$A sh -c "echo $RPS > /sys/class/net/vAB/queues/rx-0/rps_cpus" && $B sh -c "echo $RPS > /sys/class/net/vBA/queues/rx-0/rps_cpus" || exit 1
fi
# WireGuard keeps the inner flow's hash on the outer packet, and veth passes it on: the receiver would map each flow by
# its sender's inner hash, to the CPU that encrypted it. A NIC hashes the outer headers: drop the hash as packets leave.
OUTER_HASH=${OUTER_HASH:-1}
if ((OUTER_HASH)); then
	clang -O2 -g -target bpf -I/usr/include/$(uname -m)-linux-gnu -c "$(dirname "$0")/fwd-outer-hash.bpf.c" -o $D/outer-hash.o || exit 1
	for nd in pfA:vAB pfB:vBA; do
		ip netns exec ${nd%:*} tc qdisc add dev ${nd#*:} clsact &&
			ip netns exec ${nd%:*} tc filter add dev ${nd#*:} egress bpf da obj $D/outer-hash.o sec tc || exit 1
	done
fi
$G ip route add default via 10.200.1.1; $S ip route add default via 10.200.3.1
# New netns inherit IPv4 ip_forward from the host: G and S must not forward, or S bounces sink traffic back to B.
$G sysctl -qw net.ipv4.ip_forward=0; $S sysctl -qw net.ipv4.ip_forward=0
$A sysctl -qw net.ipv4.ip_forward=1; $B sysctl -qw net.ipv4.ip_forward=1
# Sink: pfS does not forward, so packets for 10.200.3.99 are counted on vS and dropped silently.
$B ip neigh replace 10.200.3.99 lladdr "$($S cat /sys/class/net/vS/address)" dev vBS nud permanent
$B ip neigh replace 10.200.3.199 lladdr "$($S cat /sys/class/net/vS/address)" dev vBS nud permanent
umask 077
# Key files under /etc/wireguard: Ubuntu's AppArmor profile for wg does not allow /tmp or /dev/stdin.
mkdir -p $KD
$WG genkey > $KD/pfA.key; $WG genkey > $KD/pfB.key; $WG genkey > $KD/pfB2.key
PA=$($WG pubkey < $KD/pfA.key); PB=$($WG pubkey < $KD/pfB.key); PB2=$($WG pubkey < $KD/pfB2.key)
$A ip link add wg0 type wireguard; $B ip link add wg0 type wireguard; $B ip link add wg1 type wireguard
# Two peers on pfA's wg0: the sink's upper half, 10.200.3.128/25, is behind a second peer, pfB's wg1.
$A $WG set wg0 private-key $KD/pfA.key listen-port 51900 peer "$PB" endpoint 10.200.0.2:51901 allowed-ips 192.168.200.2/32,10.200.3.0/25 \
	peer "$PB2" endpoint 10.200.0.2:51902 allowed-ips 10.200.3.128/25
$B $WG set wg0 private-key $KD/pfB.key listen-port 51901 peer "$PA" endpoint 10.200.0.1:51900 allowed-ips 192.168.200.1/32,10.200.1.0/24
$B $WG set wg1 private-key $KD/pfB2.key listen-port 51902 peer "$PA" endpoint 10.200.0.1:51900 allowed-ips 10.200.1.0/24
rm -f $KD/pfA.key $KD/pfB.key $KD/pfB2.key
$A ip addr add 192.168.200.1/24 dev wg0; $B ip addr add 192.168.200.2/24 dev wg0
$A ip link set wg0 up; $B ip link set wg0 up; $B ip link set wg1 up
# Replies from the upper half go back through the peer it is behind.
$B ip rule add from 10.200.3.128/25 lookup 100
GMAC=$($A cat /sys/class/net/vGA/address)
# pktgen cannot burst on veth (no IFF_TX_SKB_SHARING); with BURST>1 it injects frames as received on vGA instead,
# BURST per BH section, then forwards them there: the generator thread also runs pfA's forwarding, as with BURST=1.
if ((BURST > 1)); then PG=$A; PGDEV=vGA; else PG=$G; PGDEV=vG; fi
echo "host: $(lscpu | sed -n 's/^Model name: *//p'), $(nproc) CPUs, kernel $(uname -r), wireguard $(cat /sys/module/wireguard/version), src_ports $(cat /sys/module/wireguard/parameters/src_ports), rx_spread $(cat /sys/module/wireguard/parameters/rx_spread 2>/dev/null), pktgen burst $BURST, rps ${RPS:-none}, outer hash $OUTER_HASH"

route_mode() {
	if [ $1 = wg ]; then
		$A ip route replace 10.200.3.0/24 dev wg0; $B ip route replace 10.200.1.0/24 dev wg0; $B ip route replace 10.200.1.0/24 dev wg1 table 100
		$A ping -c 2 -W 1 -q 192.168.200.2 >/dev/null || { echo "wg tunnel down"; exit 1; }
	else
		$A ip route replace 10.200.3.0/24 via 10.200.0.2 dev vAB; $B ip route replace 10.200.1.0/24 via 10.200.0.1 dev vBA
		$B ip route replace 10.200.1.0/24 via 10.200.0.1 dev vBA table 100
	fi
	$G ping -c 2 -W 1 -q 10.200.3.2 >/dev/null && $G ping -c 2 -W 1 -q 10.200.3.130 >/dev/null || { echo "path down ($1)"; exit 1; }
}
cpustat() { awk '/^cpu[0-9]/ {print $1, $2+$3+$4+$7+$8, $2+$3+$4+$5+$6+$7+$8}' /proc/stat; }
cores() { cpustat | paste -d' ' "$1" - | awk '{b += $5 - $2; t += $6 - $3} END {printf "%.1f", t ? NR * b / t : 0}'; }
hot() { cpustat | paste -d' ' "$1" - | awk '{d = $6 - $3; printf "%d %s\n", d ? 100 * ($5 - $2) / d : 0, substr($1, 4)}' | sort -rn | head -6 | awk '{printf "%s:%s ", $2, $1}'; }
rxp() { $S cat /sys/class/net/vS/statistics/rx_packets; }
txg() { if ((BURST > 1)); then $PG sh -c 'cat /proc/net/pktgen/vGA@*' | awk '/pkts-sofar:/ {s += $2} END {print s + 0}'; else $G cat /sys/class/net/vG/statistics/tx_packets; fi; }
wgdrop() { local n d; for n in "A wg0" "B wg0" "B wg1"; do set -- $n; d=/sys/class/net/$2/statistics; ip netns exec pf$1 sh -c "echo $1${2#wg0} \$(cat $d/rx_dropped)/\$(cat $d/tx_dropped)"; done | paste -sd" "; }
pg() { $PG sh -c "echo '$2' > /proc/net/pktgen/$1" || echo "pktgen: '$2' -> $1 failed"; }

prof_start() { local f=${1// /_}; ((PROFILE)) && [ "$MODE" = wg ] && { perf record -a $( ((PERFG)) && echo -g) -o $D/perf.$f -- sleep $((DUR - 2)) >/dev/null 2>&1 & PPID_=$!; } || PPID_=; }
prof_end() { local f=${1// /_}; [ -n "$PPID_" ] && { wait $PPID_; perf report -i $D/perf.$f --no-children --sort cpu,sym --stdio -g none 2>/dev/null | grep -E '^ +[0-9]' > $D/rep.$f; analyse $D/rep.$f; ((PERFG)) && callers $D/perf.$f; }; }
callers() { # who calls CALLERS (default: the lock slow paths)
	for sym in ${CALLERS:-native_queued_spin_lock_slowpath queued_write_lock_slowpath queued_read_lock_slowpath}; do
		perf report -i $1 --no-children --stdio -G --percent-limit 0.5 --symbols $sym 2>/dev/null | grep -vE '^#|^$|^ *\|? *$' | head -45 | cut -c1-140 | sed 's/^/       /'
	done
}
analyse() {
	python3 - "$1" <<'EOF'
import os, re, sys
CATS = [
	("idle", r"^(intel_idle|acpi_idle|poll_idle|default_idle|cpu_idle|do_idle|mwait|native_safe_halt|pv_native_safe_halt|cpuidle_enter)"),
	("generator", r"pktgen|^ip_send_check"),
	("crypto", r"chacha|poly1305|blake2|curve25519|(en|de)crypt_packet"),
	("wg queue/order", r"^wg_|ptr_ring|counter_validate"),
	("veth", r"^veth_"),
	("ip/udp stack", r"^ip6?_|^__ip6?_|^udp|^__udp|fib|dst_|neigh|netif_|__netif|napi|gro|dev_queue|dev_hard|sch_|qdisc|validate_xmit|skb_tx_hash|xmit|^inet|rt_|nf_|^raw_"),
	("tcp+copy", r"tcp|copy|csum|memcpy|memmove|sock|syscall|^__sys|entry_SYSCALL|^__x64"),
	("skb alloc/free", r"kmem_cache|kmalloc|kfree|__alloc_skb|skb_release|consume_skb|skb_free|page_frag|slab|__slab|build_skb|^skb_|^__skb|alloc_pages|free_unref|rmqueue|page_pool"),
	("lock/atomic", r"spin_|_raw_|queued_spin|mutex|rwsem|cmpxchg|atomic"),
	("sched/irq", r"schedule|finish_task|enqueue_task|dequeue_task|try_to_wake|ttwu|irq|softirq|process_one_work|worker_thread|kthread|queue_work|smp_call|native_|apic|hrtimer|tick|rcu|update_|_nohz"),
]
def cat(s):
	for n, rx in CATS:
		if re.search(rx, s): return n
	return "other"
agg, syms = {}, {}
for line in open(sys.argv[1]):
	m = re.match(r"\s*([\d.]+)%\s+\d+\s+\[.\]\s+(\S+)", line)
	if not m: continue
	p, s = float(m.group(1)), m.group(2)
	agg[cat(s)] = agg.get(cat(s), 0) + p; syms[s] = syms.get(s, 0) + p
n = sum(v for k, v in agg.items() if k != "idle") or 1
print("     profile, share of busy samples: " + ", ".join("%s %.0f%%" % (k, 100 * v / n) for k, v in sorted(agg.items(), key=lambda kv: -kv[1]) if k != "idle" and v / n >= 0.01))
top = sorted(((p, s) for s, p in syms.items() if cat(s) != "idle"), reverse=True)[:14]
print("     top: " + ", ".join("%s %.1f%%" % (s, 100 * p / n) for p, s in top))
cpu = {}
for line in open(sys.argv[1]):
	m = re.match(r"\s*([\d.]+)%\s+(\d+)\s+\[.\]\s+(\S+)", line)
	if m and cat(m.group(3)) != "idle": cpu.setdefault(int(m.group(2)), {})[m.group(3)] = float(m.group(1))
sel = os.environ.get("PROF_CPUS", "")
if sel:
	want = set()
	for r in sel.split(","):
		a, _, b = r.partition("-"); want.update(range(int(a), int(b or a) + 1))
	part = {}
	for c in want & set(cpu):
		for s, p in cpu[c].items(): part[cat(s)] = part.get(cat(s), 0) + p
	t = sum(part.values()) or 1
	print("     cpus %s (%.1f%% of all samples, busy): " % (sel, t) + ", ".join("%s %.0f%%" % (k, 100 * v / t) for k, v in sorted(part.items(), key=lambda kv: -kv[1]) if v / t >= 0.01))
	wg = sorted(((p, s) for c in want & set(cpu) for s, p in cpu[c].items() if s.startswith(("wg_", "decrypt_packet", "chacha", "poly1305"))), reverse=True)
	agg_wg = {}
	for p, s in wg: agg_wg[s] = agg_wg.get(s, 0) + p
	print("       wg there: " + ", ".join("%s %.1f%%" % (s, 100 * p / t) for s, p in sorted(agg_wg.items(), key=lambda kv: -kv[1])[:8]))
for c in sorted(cpu, key=lambda c: -sum(cpu[c].values()))[:3]:
	t = sum(cpu[c].values())
	print("     cpu%d (%.1f%% of all samples): " % (c, t) + ", ".join("%s %.0f%%" % (s, 100 * p / t) for s, p in sorted(cpu[c].items(), key=lambda kv: -kv[1])[:9]))
EOF
}

# System-wide function-call IPIs (what wakes an idle channel NAPI) and context switches, for rates over a case.
ipis() { awk '$1 == "CAL:" { for (i = 2; i <= NF && $i ~ /^[0-9]+$/; ++i) s += $i } END { print s + 0 }' /proc/interrupts; }
ctxt() { awk '$1 == "ctxt" { print $2 }' /proc/stat; }
pkt() { # <label> <frame bytes> <threads> <flows per thread> [peers]: pktgen G -> S; with 2 peers, odd threads send to the second
	local label=$1 size=$2 thr=$3 flows=$4 peers=${5:-1} t r0 r1 g0 g1 d0 t0 t1 dst
	[ -n "$ONLY" ] && [[ ! $label =~ $ONLY ]] && return
	for t in $(seq 0 $(( $(nproc) - 1 ))); do pg kpktgend_$t rem_device_all; done
	for t in $(seq 0 $((thr - 1))); do
		pg kpktgend_$t "add_device $PGDEV@$t"; dst=10.200.3.99; ((peers > 1 && t % 2)) && dst=10.200.3.199
		for cmd in $( ((BURST > 1)) && echo "xmit_mode_netif_receive") "count 0" "clone_skb 0" "burst $BURST" "delay 0" "pkt_size $size" "dst $dst" "dst_mac $GMAC" \
			"src_min 10.200.1.2" "src_max 10.200.1.2" "udp_dst_min 9" "udp_dst_max 9" "udp_src_min $((1000 + t * flows))" "udp_src_max $((1000 + t * flows + flows - 1))"; do
			pg "$PGDEV@$t" "${cmd//_netif_receive/ netif_receive}"
		done
		[ "$flows" -gt 1 ] && pg "$PGDEV@$t" "flag UDPSRC_RND"
	done
	$PG sh -c 'echo start > /proc/net/pktgen/pgctrl' & local gp=$!
	sleep 2; d0=$(wgdrop); r0=$(rxp); g0=$(txg); cpustat > $D/c0; local i0=$(ipis) x0=$(ctxt); t0=$(date +%s.%N); prof_start "$label"
	sleep $((DUR - 2)); r1=$(rxp); g1=$(txg); t1=$(date +%s.%N); local i1=$(ipis) x1=$(ctxt)
	local busy=$(cores $D/c0) h=$(hot $D/c0)
	pg pgctrl stop; wait $gp 2>/dev/null
	awk -v l="$label" -v g0=$g0 -v g1=$g1 -v r0=$r0 -v r1=$r1 -v t0=$t0 -v t1=$t1 -v sz=$size -v c="$busy" -v h="$h" -v d0="$d0" -v d1="$(wgdrop)" \
		-v ipi=$((i1 - i0)) -v cs=$((x1 - x0)) 'BEGIN {
		dt = t1 - t0; pps = (r1 - r0) / dt; printf "%-26s sent %5.2f delivered %5.2f Mpps  %6.2f Gbit/s inner IP  | %s CPUs busy, hottest %s| wg rx/tx drop %s -> %s | IPI %.0fk/s ctxt %.0fk/s\n",
		l, (g1 - g0) / dt / 1e6, pps / 1e6, pps * (sz - 14) * 8 / 1e9, c, h, d0, d1, ipi / dt / 1e3, cs / dt / 1e3 }'
	prof_end "$label"
}
ofo() { $S nstat -saz TcpExtTCPOFOQueue | awk '$1 == "TcpExtTCPOFOQueue" { print $2 }'; }
tcp() { # <label> <streams per peer> [peers]: with 2 peers, a second iperf3 to the address behind the second peer
	[ -n "$ONLY" ] && [[ ! $1 =~ $ONLY ]] && return
	local peers=${3:-1} p dsts=(10.200.3.2 10.200.3.130) cps=()
	for ((p = 0; p < peers; ++p)); do $S iperf3 -s -1 -D -p $((5201 + p)) -I $D/ip$p.pid >/dev/null; done
	sleep 0.5; local o0=$(ofo); cpustat > $D/c0; local i0=$(ipis) x0=$(ctxt) t0=$(date +%s.%N); prof_start "$1"
	for ((p = 0; p < peers; ++p)); do $G iperf3 -c ${dsts[p]} -p $((5201 + p)) -P $2 -t $DUR -M 1368 --json > $D/ip$p.json 2>&1 & cps+=($!); done
	wait "${cps[@]}"
	local busy=$(cores $D/c0) h=$(hot $D/c0) i1=$(ipis) x1=$(ctxt) t1=$(date +%s.%N)
	# Receiver out-of-order segments: any increase means a flow was reordered somewhere on the path.
	local o1=$(ofo)
	python3 -c 'import json,sys
e=[json.load(open(f))["end"] for f in sys.argv[3:]]
print("%-26s %6.2f Gbit/s, retrans %d, OFO %s" % (sys.argv[1], sum(x["sum_received"]["bits_per_second"] for x in e)/1e9, sum(x["sum_sent"].get("retransmits",0) for x in e), sys.argv[2]), end="")' "$1" "$((o1 - o0))" $(seq -f "$D/ip%g.json" 0 $((peers - 1)))
	awk -v b="$busy" -v h="$h" -v ipi=$((i1 - i0)) -v cs=$((x1 - x0)) -v t0=$t0 -v t1=$t1 \
		'BEGIN { dt = t1 - t0; printf "  | %s CPUs busy, hottest %s| IPI %.0fk/s ctxt %.0fk/s\n", b, h, ipi / dt / 1e3, cs / dt / 1e3 }'
	prof_end "$1"
}

for MODE in $MODES; do
	[ "$MODE" = perf ] && continue
	route_mode $MODE
	echo "=== $MODE"
	pkt "$MODE 64B 1 flow 1 thr" 64 1 1
	pkt "$MODE 64B 1000 flows 4 thr" 64 4 250
	pkt "$MODE 64B 1000 flows 8 thr" 64 8 125
	pkt "$MODE 64B 1008 flows 12 thr" 64 12 84
	pkt "$MODE 64B 1008 flows 16 thr" 64 16 63
	pkt "$MODE 1434B 1 flow 1 thr" 1434 1 1
	pkt "$MODE 1434B 1000 flows 4 thr" 1434 4 250
	pkt "$MODE 64B 2 peers x8 flows" 64 2 8 2
	pkt "$MODE 1434B 2 peers x8 flows" 1434 2 8 2
	tcp "$MODE TCP P1" 1
	tcp "$MODE TCP P8" 8
	tcp "$MODE TCP 2 peers x P8" 8 2
done
