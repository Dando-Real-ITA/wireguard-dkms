# Shared helpers for the remote-host test scripts. Source from a script in tools/.
TOOLS=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ -f "$TOOLS/site.conf" ] || { echo "missing $TOOLS/site.conf (copy site.conf.example and edit it)" >&2; exit 1; }
. "$TOOLS/site.conf"
if [ -n "${SSH_AUTH_SOCK:-}" ]; then export SSH_AUTH_SOCK; fi
SSH="ssh -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR"
RM="$SSH $REMOTE"                            # run a command on the remote host
LP="sudo -A $TOOLS/peer-local.sh"            # local test peer
X="sudo -A ip netns exec wgtest"             # run inside the local test netns
RWG="$REMOTE_LL%wgtest0"                     # remote tunnel address, as seen from the local netns
SRV_START='iperf3 -s -D -I /tmp/wgtest-iperf3.pid; sleep 0.5'
SRV_STOP='[ -f /tmp/wgtest-iperf3.pid ] && kill $(cat /tmp/wgtest-iperf3.pid) 2>/dev/null; rm -f /tmp/wgtest-iperf3.pid'

# peer-remote.sh <cmd...> on the remote host, with site.conf prepended so it needs no files there.
remote_peer() { cat "$TOOLS/site.conf" "$TOOLS/peer-remote.sh" | $RM "sudo -n bash -s -- $*"; }

# Bring up the local <-> remote test tunnel with module <ko|intree> on this host.
tunnel_up() {
	local pa pl
	pa=$($LP keygen)
	pl=$(remote_peer setup "$pa" | sed -n 's/^pubkey: //p')
	[ -n "$pl" ] || { echo "remote setup failed" >&2; return 1; }
	$LP setup "$1" "$pl" >/dev/null
	$X ping -6 -c 3 -i 0.3 -W 2 "$RWG" >/dev/null
	REMOTE_PUBKEY=$pl
}
tunnel_down() { remote_peer teardown >/dev/null; $LP teardown >/dev/null; }
