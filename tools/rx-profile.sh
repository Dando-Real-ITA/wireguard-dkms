#!/bin/bash
# Profile both hosts while the remote sends TCP to this host through the test tunnel (iperf3 -R), one run per stream count.
# Reports throughput, vmxnet3/NIC per-queue counters, softnet, mpstat, nstat and ss on both ends, and a perf summary of the remote sender.
# usage: rx-profile.sh <ko|intree> [streams...]    (normal user, uses sudo -A; default streams: 1 4 8)
# env: T (20 s), OUT (/tmp/rxprof), PERF=1 local perf record (kept in $OUT/perf.<P>.data), RPERF=1 remote perf summary; set to empty to skip.
. "$(dirname "$0")/lib.sh"
KO=${1:?usage: rx-profile.sh <ko|intree> [streams...]}; shift
T=${T:-20}; [ "$T" -ge 14 ] || { echo "T must be >= 14 (the sample window ends 12 s into each run)" >&2; exit 1; }
OUT=${OUT:-/tmp/rxprof}; mkdir -p "$OUT"
IFACE=$LOCAL_IFACE
nicq() { ethtool -S "$IFACE" | awk '/Rx Queue#/{q=$3} /ucast pkts rx:/{p[q]=$4} /pkts rx OOB:/{o[q]=$4} /pkts rx err:/{e[q]=$4}
	END{for (i in p) print i, p[i], o[i], e[i]}' | sort -n; }
softnet() { awk '{printf "%d %d %d\n", strtonum("0x"$1), strtonum("0x"$2), strtonum("0x"$3)}' /proc/net/softnet_stat; }
snap() { # <tag>
	nicq > $OUT/nic.$1; softnet > $OUT/sn.$1; grep NET_RX /proc/softirqs > $OUT/si.$1
	grep -E "$IFACE" /proc/interrupts > $OUT/irq.$1
	$X cat /sys/class/net/wgtest0/statistics/rx_dropped > $OUT/wgd.$1
}
delta() {
	echo "   NIC rx queues (pkts, OOB drops, err):"
	paste -d' ' $OUT/nic.0 $OUT/nic.1 | awk '{printf "     q%s %9d %7d %5d\n", $1, $6-$2, $7-$3, $8-$4}'
	echo "   softnet per CPU (processed, dropped, time_squeeze), CPUs with traffic:"
	paste -d' ' $OUT/sn.0 $OUT/sn.1 | awk '{p=$4-$1; if (p>1000) printf "     cpu%-2d %9d %6d %6d\n", NR-1, p, $5-$2, $6-$3}'
	echo "   NET_RX softirqs per CPU: $(paste -d' ' <(sed -n 1p $OUT/si.1 | cut -d: -f2) <(sed -n 1p $OUT/si.0 | cut -d: -f2) |
		awk '{n=NF/2; for(i=1;i<=n;i++) printf "%d:%d ", i-1, $i-$(i+n)}')"
	echo "   wg rx_dropped: $(( $(cat $OUT/wgd.1) - $(cat $OUT/wgd.0) ))"
}
trap tunnel_down EXIT
tunnel_up "$KO" || exit 1
trap 'set +e; $RM "$SRV_STOP; sudo -n rm -f /tmp/wgtest-perf.data /tmp/wgtest-mp /tmp/wgtest-ns"; tunnel_down' EXIT
$RM "$SRV_START" || exit 1
echo "local $(cat /sys/module/wireguard/version) remote $($RM cat /sys/module/wireguard/version); $IFACE: $(ethtool -l $IFACE | awk '/Combined/{c=$2} END{print c}') queues"
for P in ${*:-1 4 8}; do
	echo "=== remote -> here, TCP P=$P, ${T}s"
	$X iperf3 -6 -c "$RWG" -t $T -P $P -R --json > $OUT/iperf.$P.json 2>&1 &
	IP=$!
	sleep 4
	NSTAT_HISTORY=$OUT/ns.root nstat -n; NSTAT_HISTORY=$OUT/ns.wg $X nstat -n
	$RM "NSTAT_HISTORY=/tmp/wgtest-ns nstat -n"
	snap 0
	mpstat -P ALL 8 1 > $OUT/mpstat.$P &
	MP=$!
	RPC=; [ -n "${RPERF-1}" ] && RPC="sudo -n perf record -a -g -o /tmp/wgtest-perf.data -- sleep 8 >/dev/null 2>&1;"
	$RM "mpstat -P ALL 8 1 > /tmp/wgtest-mp & $RPC wait" &
	RP=$!
	[ -n "${PERF-1}" ] && sudo -A perf record -a -g -o $OUT/perf.$P.data -- sleep 8 >/dev/null 2>&1
	wait $RP
	wait $MP; snap 1
	$X ss -tin "dport = :5201" | grep -oE "rtt:[^ ]+|rcv_space:[^ ]+|rcv_rtt:[^ ]+|rcv_wnd:[^ ]+|minrtt:[^ ]+" | paste -sd' ' | fold -w 200 > $OUT/ss.local.$P
	$RM "ss -tin 'sport = :5201' | grep -oE 'cwnd:[0-9]+|rtt:[^ ]+|retrans:[^ ]+|unacked:[0-9]+|delivery_rate [^ ]+|busy:[^ ]+|rwnd_limited:[^ ]+|sndbuf_limited:[^ ]+|pacing_rate [^ ]+' | paste -sd' '; \
		NSTAT_HISTORY=/tmp/wgtest-ns nstat | grep -E 'Retrans|Lost|SACK|Timeout|Spurious|Reorder'; rm -f /tmp/wgtest-ns" > $OUT/remote.$P
	$RM "awk '\$2 ~ /^[0-9]+\$/ && 100-\$NF > 10 {printf \"     cpu%-2s usr %5s sys %5s soft %5s idle %5s\\n\", \$2, \$3, \$5, \$8, \$NF}' /tmp/wgtest-mp; \
		[ -f /tmp/wgtest-perf.data ] || exit 0; \
		sudo -n perf report -i /tmp/wgtest-perf.data --no-children --sort comm,sym --stdio -g none 2>/dev/null | grep -E '^ +[0-9]' | head -30; \
		sudo -n perf report -i /tmp/wgtest-perf.data --no-children --sort cpu --stdio -g none 2>/dev/null | grep -E '^ +[0-9]' | head -8; \
		sudo -n rm -f /tmp/wgtest-perf.data" > $OUT/remote-prof.$P
	wait $IP
	python3 - $OUT/iperf.$P.json <<'EOF'
import json,sys
j=json.load(open(sys.argv[1])); e=j["end"]
print("   throughput %.2f Gbit/s, sender retrans %s" % (e["sum_received"]["bits_per_second"]/1e9, e["sum_sent"].get("retransmits")))
print("   per stream Gbit/s:", " ".join("%.2f" % (s["receiver"]["bits_per_second"]/1e9) for s in e["streams"]))
EOF
	delta
	echo "   mpstat (CPUs > 5% busy: usr sys soft idle):"
	awk '$2 ~ /^[0-9]+$/ && 100-$NF > 5 {printf "     cpu%-2s usr %5s sys %5s soft %5s idle %5s\n", $2, $3, $5, $8, $NF}' $OUT/mpstat.$P
	echo "   TCP here (wgtest ns): $(NSTAT_HISTORY=$OUT/ns.wg $X nstat | awk 'NR>1 && $1 ~ /OFO|Prune|Collapse|RcvQDrop|Backlog|DSACK|Retrans|Reorder|Delayed|QuickAck|TCPZeroWindow|RcvCoalesce/ {printf "%s=%s ", $1, $2}')"
	echo "   UDP/IP root ns: $(NSTAT_HISTORY=$OUT/ns.root nstat | awk 'NR>1 && $1 ~ /Udp6?(InErrors|RcvbufErrors|InDatagrams)|Ip6?InDiscards/ {printf "%s=%s ", $1, $2}')"
	echo "   ss here: $(cat $OUT/ss.local.$P | head -c 600)"
	echo "   remote ss: $(head -1 $OUT/remote.$P | head -c 900)"
	echo "   remote TCP: $(tail -n +2 $OUT/remote.$P | awk '{printf "%s=%s ", $1, $2}')"
	echo "   remote CPUs > 10% busy, perf top symbols, samples per CPU:"; sed 's/^/   /' $OUT/remote-prof.$P
	sleep 2
done
