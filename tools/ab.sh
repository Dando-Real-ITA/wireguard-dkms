#!/bin/bash
# A/B throughput against the remote test peer for several local modules (settings from tools/site.conf). Run as the normal user.
#   ab.sh <label>=<wireguard.ko|intree> ...
#   env: DIRS="-R ''" (default -R = remote->here), REPS=3, T=10 (seconds), P=4 (streams), EXTRA="" (extra iperf3 args, e.g. "-u -b 1G")
set -eo pipefail
. "$(dirname "$0")/lib.sh"
REPS=${REPS:-3}; T=${T:-10}; P=${P:-4}
cleanup() { set +e; $RM "$SRV_STOP"; tunnel_down; }
trap cleanup EXIT
$RM "$SRV_START"
for arg in "$@"; do
	label=${arg%%=*}; ko=${arg#*=}
	tunnel_up "$ko" || exit 1
	for dir in ${DIRS:--R}; do
		[ "$dir" = "''" ] && dir=
		for rep in $(seq "$REPS"); do
			d0=$($X cat /sys/class/net/wgtest0/statistics/rx_dropped)
			$X iperf3 -6 -c "$RWG" -t "$T" -P "$P" $dir ${EXTRA:-} --json 2>&1 |
				python3 "$TOOLS/iperf-summary.py" "$label ${dir:-fwd} #$rep" | tr -d '\n'
			echo "  rx_drop $(( $($X cat /sys/class/net/wgtest0/statistics/rx_dropped) - d0 ))"
			sleep 1
		done
	done
	tunnel_down
done
