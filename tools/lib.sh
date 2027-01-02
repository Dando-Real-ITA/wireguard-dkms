# Shared helpers for the remote-host test scripts. Source from a script in tools/.
TOOLS=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ -f "$TOOLS/site.conf" ] || { echo "missing $TOOLS/site.conf (copy site.conf.example and edit it)" >&2; exit 1; }
. "$TOOLS/site.conf"
if [ -n "${SSH_AUTH_SOCK:-}" ]; then export SSH_AUTH_SOCK; fi
SSH="ssh -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR"
RM="$SSH $REMOTE"                            # run a command on the remote host
LP="sudo -A env WG_PARAMS=${WG_PARAMS:-} $TOOLS/peer-local.sh" # local test peer; WG_PARAMS: module parameters at load, comma-separated
X="sudo -A ip netns exec wgtest"             # run inside the local test netns
RWG="$REMOTE_LL%wgtest0"                     # remote tunnel address, as seen from the local netns
SRV_PIDFILE="/tmp/wgtest-iperf3.$$.$RANDOM.pid"
SRV_START="iperf3 -s -D -I $SRV_PIDFILE && sleep 0.5 && test -s $SRV_PIDFILE"
SRV_STOP="if test -s $SRV_PIDFILE; then kill \$(cat $SRV_PIDFILE); rm -f $SRV_PIDFILE; fi"

# peer-remote.sh <cmd...> on the remote host, with site.conf prepended so it needs no files there.
remote_peer() { cat "$TOOLS/site.conf" "$TOOLS/peer-remote.sh" | $RM "sudo -n bash -s -- $*"; }

# An EXIT trap also runs when setup refused an existing test peer.
local_owned=0
remote_owned=0
tunnel_up() {
	local pa pl result
	pa=$($LP keygen) || return 1
	local_owned=1
	result=$(remote_peer setup "$pa") || { echo "$result" >&2; return 1; }
	remote_owned=1
	pl=$(sed -n 's/^pubkey: //p' <<<"$result")
	[ -n "$pl" ] || { echo "remote setup failed" >&2; return 1; }
	$LP setup "$1" "$pl" >/dev/null || return 1
	$X ping -6 -c 3 -i 0.3 -W 2 "$RWG" >/dev/null || return 1
	REMOTE_PUBKEY=$pl
}
tunnel_down() {
	local rc=0
	if ((remote_owned)); then
		remote_peer teardown >/dev/null || rc=1
		remote_owned=0
	fi
	if ((local_owned)); then
		$LP teardown >/dev/null || rc=1
		local_owned=0
	fi
	return "$rc"
}

# Per-stream iperf3 -b for UDP over the tunnel: <streams> [payload bytes] -> e.g. "1044M".
# iperf3 counts payload only; this keeps the total on the wire (inner IPv6/UDP, WireGuard padding + header + tag, outer IPv6/UDP,
# Ethernet incl. preamble and gap) at UDP_WIRE_MBIT (default 9500) so the sender's own 10 GbE queue does not overflow.
udp_rate() {
	local p=$1 len=${2:-1300} wire=${UDP_WIRE_MBIT:-9500} w
	if [[ ! $p =~ ^[1-9][0-9]*$ || ! $len =~ ^[1-9][0-9]*$ || ! $wire =~ ^[1-9][0-9]*$ ]]; then
		echo "streams, UDP_LEN and UDP_WIRE_MBIT must be positive integers" >&2
		return 1
	fi
	w=$(( (len + 48 + 15) / 16 * 16 + 32 + 48 + 38 ))
	local rate=$(( wire * len / w / p ))
	((rate > 0)) || { echo "per-stream rate below 1 Mbit/s; set UDP_RATE explicitly" >&2; return 1; }
	echo "${rate}M"
}
