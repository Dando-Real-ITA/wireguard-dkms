#!/bin/bash
# Single-flow profile: where the CPUs that limit one TCP or UDP flow spend their time, on the sender and on the receiver.
# For each case, runs iperf3 through the test tunnel, samples both hosts with perf (no call graphs) and mpstat, and prints per host the busiest CPUs
# and, for the hottest CPU and for all CPUs, the share of samples per category. "outer xmit" (UDP/IP send of encrypted packets down to the NIC
# driver) is the per-packet cost that outer UDP GSO would amortize; "outer rx" is its receive-side counterpart (UDP GRO).
# usage: flow-profile.sh <ko|intree> [case...]    (normal user, uses sudo -A)
#   cases: tcp udp (this host sends), tcp-r udp-r (remote sends); default: tcp tcp-r udp udp-r
# env: BUSY_SPREAD_PCT (busy_spread_pct of the local module), T (20 s), P (1 stream), UDP_LEN (1300 B payload), UDP_RATE (iperf3 -b per stream; default keeps the total at UDP_WIRE_MBIT=9500 on the wire, 0 = unpaced), OUT (/tmp/flowprof), TOP (12 symbols per hot CPU)
. "$(dirname "$0")/lib.sh"
KO=${1:?usage: flow-profile.sh <ko|intree> [case...]}; shift
T=${T:-20}; [ "$T" -ge 14 ] || { echo "T must be >= 14 (the sample window ends 12 s into each run)" >&2; exit 1; }
P=${P:-1}; UDP_LEN=${UDP_LEN:-1300}; TOP=${TOP:-12}
UDP_RATE=${UDP_RATE:-$(udp_rate "$P" "$UDP_LEN")} || exit 1
OUT=${OUT:-/tmp/flowprof}; mkdir -p "$OUT"
STATS=/sys/module/wireguard/parameters/tx_stats

trap tunnel_down EXIT
tunnel_up "$KO" || exit 1
trap 'set +e; $RM "$SRV_STOP; sudo -n rm -f /tmp/wgtest-perf.data /tmp/wgtest-mp"; tunnel_down' EXIT
[ -e ${STATS}_enable ] && echo Y | sudo -A tee ${STATS}_enable >/dev/null
[ -n "${BUSY_SPREAD_PCT:-}" ] && echo "$BUSY_SPREAD_PCT" | sudo -A tee /sys/module/wireguard/parameters/busy_spread_pct >/dev/null
$RM "$SRV_START" || exit 1
echo "local $(cat /sys/module/wireguard/version) remote $($RM cat /sys/module/wireguard/version); P=$P T=${T}s"
for c in ${*:-tcp tcp-r udp udp-r}; do
	case $c in
	tcp) args=; dir="here -> remote" ;;
	tcp-r) args=-R; dir="remote -> here" ;;
	udp) args="-u -b $UDP_RATE -l $UDP_LEN"; dir="here -> remote" ;;
	udp-r) args="-u -b $UDP_RATE -l $UDP_LEN -R"; dir="remote -> here" ;;
	*) echo "unknown case $c" >&2; continue ;;
	esac
	echo "=== $c: $dir, P=$P, ${T}s"
	$X iperf3 -6 -c "$RWG" -t $T -P $P $args --json > $OUT/iperf.$c.json 2> $OUT/iperf.$c.err &
	IP=$!
	sleep 4
	cat $STATS > $OUT/txs.local.0 2>/dev/null
	$RM "cat $STATS 2>/dev/null" > $OUT/txs.remote.0
	mpstat -P ALL 8 1 > $OUT/mpstat.local.$c &
	MP=$!
	$RM "mpstat -P ALL 8 1 > /tmp/wgtest-mp & sudo -n perf record -a -o /tmp/wgtest-perf.data -- sleep 8 >/dev/null 2>&1; wait" &
	RP=$!
	sudo -A perf record -a -o $OUT/perf.$c.data -- sleep 8 >/dev/null 2>&1
	wait $RP $MP
	cat $STATS > $OUT/txs.local.1 2>/dev/null
	$RM "cat $STATS 2>/dev/null" > $OUT/txs.remote.1
	sudo -A perf report -i $OUT/perf.$c.data --no-children --sort cpu,sym --stdio -g none 2>/dev/null | grep -E '^ +[0-9]' > $OUT/perf.local.$c
	$RM "sudo -n perf report -i /tmp/wgtest-perf.data --no-children --sort cpu,sym --stdio -g none 2>/dev/null | grep -E '^ +[0-9]'; \
		sudo -n rm -f /tmp/wgtest-perf.data" > $OUT/perf.remote.$c
	$RM "cat /tmp/wgtest-mp" > $OUT/mpstat.remote.$c
	wait "$IP" || { cat "$OUT/iperf.$c.err" >&2; exit 1; }
	python3 - "$OUT" "$c" "$TOP" <<'EOF' || exit 1
import json, re, sys
out, case, top = sys.argv[1], sys.argv[2], int(sys.argv[3])
e = json.load(open(f"{out}/iperf.{case}.json"))["end"]
if case.startswith("udp"):
	s = e.get("sum_received") or e["sum"]
	lost = s["lost_percent"]
	print("   throughput %.2f Gbit/s received, %.2f%% lost" % (s["bits_per_second"] / 1e9, lost))
else:
	print("   throughput %.2f Gbit/s, sender retrans %s" % (e["sum_received"]["bits_per_second"] / 1e9, e["sum_sent"].get("retransmits")))

CATS = [
	("idle", r"^(intel_idle|acpi_idle|poll_idle|default_idle|cpu_idle|do_idle|mwait|native_safe_halt|pv_native_safe_halt|cpuidle_enter)"),
	("inner stack+copy", r"^_*tcp[46]?_"),
	("wg queue/order", r"^wg_(packet_rx|xmit)"),
	("crypto", r"chacha|poly1305|blake2|curve25519|(en|de)crypt_packet"),
	("outer xmit", r"wg_packet_create_data_done|wg_socket_send|^send[46]$|udp_tunnel|ip6?_(finish_)?output|ip6_xmit|ip_local_out|ip6?_local_out"
		r"|__ip6?_finish_output|neigh|dev_queue_xmit|dev_hard_start_xmit|sch_direct_xmit|__qdisc_run|validate_xmit|_xmit_frame|_xmit$|udp6?_send_skb"
		r"|udp_set_csum|udp6_set_csum|xmit_one|netdev_core_pick|skb_tx_hash|fib6?_|ip6?_route|dst_|ip6_dst"),
	("outer rx", r"wg_receive|udp6?_(queue_)?rcv|__udp6?_lib|udp_unicast|ip6?_rcv|ip6?_input|ip6?_protocol_deliver|ip6_sublist|__netif_receive|netif_receive"
		r"|napi_gro|gro_|_clean_rx|_rq_rx|_poll$|vmxnet3_rq|i40e_clean|build_skb|napi_build|page_pool|skb_free_head|kmem_cache"),
	("wg queue/order", r"^wg_(packet_)?(tx_worker|rx_|rx_poll|decrypt_worker|encrypt_worker|consume|queue|prev_queue|send_staged|xmit|stage|reserve)|ptr_ring"
		r"|wg_packet_rx|wg_packet_tx|wg_tx_job|wg_noise|wg_allowed|wg_timers|wg_peer|counter_validate|wg_index"),
	("inner stack+copy", r"^tcp_|^__tcp|^udp_sendmsg|^udpv6_sendmsg|copy_user|copy_to|copy_from|_copy_|csum|memcpy|memmove|skb_copy|^inet6?_|sock_|^__sys"
		r"|^do_syscall|entry_SYSCALL|^__x64_sys|syscall|ip6?_append|__ip6_make_skb|skb_segment|tcp6?_gso|__skb_datagram|skb_release|kfree_skb|__alloc_skb"
		r"|^napi_consume|consume_skb|__dev_kfree|skb_attempt|^skb_"),
	("lock/atomic", r"spin_|_raw_|queued_spin|mutex|rwsem|cmpxchg|atomic"),
	("sched/irq", r"schedule|__schedule|finish_task|enqueue_task|dequeue_task|try_to_wake|ttwu|irq|softirq|__do_softirq|handle_|process_one_work|worker_thread"
		r"|kthread|queue_work|__queue_work|smp_call|native_|apic|hrtimer|tick|cpuidle|rcu"),
]
def cat(sym):
	for name, rx in CATS:
		if re.search(rx, sym):
			return name
	return "other"

for host in ("local", "remote"):
	cpu, tot = {}, {}
	for line in open(f"{out}/perf.{host}.{case}"):
		m = re.match(r"\s*([\d.]+)%\s+(\d+)\s+\[(.)\]\s+(\S+)", line)
		if not m:
			continue
		pct, c, sym = float(m.group(1)), int(m.group(2)), m.group(4)
		cpu.setdefault(c, {})[sym] = cpu.get(c, {}).get(sym, 0) + pct
	busy = {}
	for line in open(f"{out}/mpstat.{host}.{case}"):
		f = line.split()
		if len(f) > 3 and f[1].isdigit():
			busy[int(f[1])] = 100 - float(f[-1])
	hot = sorted(busy, key=busy.get, reverse=True)
	print(f"   {host}: busiest CPUs (% busy) " + " ".join("%d:%.0f" % (c, busy[c]) for c in hot[:6])
	      + "; total %.2f CPUs busy" % (sum(busy.values()) / 100))
	def split(syms):
		agg = {}
		for s, p in syms.items():
			agg[cat(s)] = agg.get(cat(s), 0) + p
		n = sum(v for k, v in agg.items() if k != "idle") or 1
		return " ".join("%s %.0f%%" % (k, 100 * v / n) for k, v in sorted(agg.items(), key=lambda kv: -kv[1]) if k != "idle" and v / n >= 0.01)
	allsyms = {}
	for c in cpu:
		for s, p in cpu[c].items():
			allsyms[s] = allsyms.get(s, 0) + p
	print("     all CPUs, share of non-idle samples: " + split(allsyms))
	for c in [h for h in hot if h in cpu][:2]:
		print("     cpu%d (%.0f%% busy): %s" % (c, busy[c], split(cpu[c])))
		syms = sorted(((p, s) for s, p in cpu[c].items() if cat(s) != "idle"), reverse=True)[:top]
		n = sum(p for s, p in cpu[c].items() if cat(s) != "idle") or 1
		print("       " + ", ".join("%s %.0f%% [%s]" % (s, 100 * p / n, cat(s)) for p, s in syms))
	a = open(f"{out}/txs.{host}.0").read().split(); b = open(f"{out}/txs.{host}.1").read().split()
	if a and b:
		d = [int(y) - int(x) for x, y in zip(a[1:6:2], b[1:6:2])]
		print("     tx_stats over the sample: jobs %d bypassed %d held %d" % tuple(d))
EOF
	sleep 2
done
