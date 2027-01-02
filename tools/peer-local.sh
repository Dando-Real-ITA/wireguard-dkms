#!/bin/bash
# Local test peer: loads the module under test, wgtest0 in netns "wgtest" (its UDP socket stays in the main namespace,
# so the tunnel runs over the real NIC). Main-namespace routes are untouched. Run as root; settings from tools/site.conf.
#
#   peer-local.sh keygen                                make key in $RUN, print pubkey
#   peer-local.sh setup <wireguard.ko|intree> <remote-pubkey>
#   peer-local.sh test                                  ping the remote tunnel (and VIA_REMOTE_HOST through it)
#   peer-local.sh iperf                                 iperf3 to VIA_REMOTE_HOST through the remote (server must run there)
#   peer-local.sh teardown                              remove netns, unload test module + deps
set -eu
. "$(cd "$(dirname "$0")" && pwd)/site.conf"
WG=${WG:-wg}
PORT=$TEST_PORT
NS=wgtest
IF=wgtest0
RUN=/run/wgtest-local
LL=$LOCAL_LL/64
IP=${LOCAL_ROUTED_IP:-}
PEER_LL=$REMOTE_LL
PEER_EP="[$REMOTE_UNDERLAY]:$PORT"
VIA=${VIA_REMOTE_HOST:-}
X="ip netns exec $NS"

teardown() {
	[ -d "$RUN" ] || return 0
	if [ -f "$RUN/netns" ]; then
		ip netns del "$NS"
		rm -f "$RUN/netns"
		sleep 1
	fi
	if [ -f "$RUN/loaded" ]; then
		rmmod wireguard
		rm -f "$RUN/loaded"
	fi
	if [ -f "$RUN/deps" ]; then
		while read -r m; do
			if [ -d "/sys/module/$m" ]; then rmmod "$m"; fi
		done < "$RUN/deps"
	fi
	rm -f "$RUN/key" "$RUN/deps"
	rmdir "$RUN"
	echo "removed; netns: $(ip netns list | grep -cw "$NS"); wireguard loaded: $(lsmod | grep -c '^wireguard ')"
}

case "${1:-}" in
keygen)
	mkdir -m 700 "$RUN"
	trap teardown ERR
	(umask 077; $WG genkey > "$RUN/key")
	$WG pubkey < "$RUN/key"
	trap - ERR
	;;
setup)
	[ $# -eq 3 ] || { echo "usage: $0 setup <wireguard.ko> <lumen1-pubkey>"; exit 2; }
	[ -f "$RUN/key" ] || { echo "run keygen first"; exit 1; }
	lsmod | grep -q '^wireguard ' && { echo "wireguard already loaded; refusing"; exit 1; }
	ip netns list | grep -qw "$NS" && { echo "netns $NS exists; refusing"; exit 1; }
	trap 'echo "setup failed; cleaning up"; teardown' ERR
	for m in libcurve25519 ip6_udp_tunnel udp_tunnel; do
		lsmod | grep -q "^$m " || echo "$m" >> "$RUN/deps"; done
	if [ "$2" = intree ]; then modprobe wireguard $(tr , " " <<<"${WG_PARAMS:-}"); else
		modprobe -a udp_tunnel ip6_udp_tunnel libcurve25519; insmod "$2" $(tr , " " <<<"${WG_PARAMS:-}"); fi
	touch "$RUN/loaded"
	dmesg | grep 'WireGuard .* loaded' | tail -1
	ip netns add "$NS"
	touch "$RUN/netns"
	ip link add "$IF" type wireguard
	trap 'ip link del "$IF"; teardown' ERR
	$WG set "$IF" private-key "$RUN/key" listen-port "$PORT" \
		peer "$3" endpoint "$PEER_EP" allowed-ips "$PEER_LL/128"
	ip link set "$IF" netns "$NS"
	trap 'echo "setup failed; cleaning up"; teardown' ERR
	ip -n "$NS" link set lo up
	ip -n "$NS" addr add "$LL" dev "$IF"
	ip -n "$NS" link set "$IF" up
	if [ -n "$IP" ]; then
		ip -n "$NS" addr add "$IP/128" dev "$IF"
		# netns-only default via the tunnel: also the return path for connections the remote side initiates
		ip -n "$NS" -6 route add default via "$PEER_LL" dev "$IF" src "$IP"
	fi
	trap - ERR
	;;
test)
	echo "-- ping remote tunnel link-local (handshake)"
	$X ping -6 -c 3 -i 0.3 -W 2 "$PEER_LL%$IF" | tail -2
	if [ -n "$VIA" ] && [ -n "$IP" ]; then
		echo "-- ping $VIA through the remote (src $IP)"
		for i in $(seq 30); do $X ping -6 -c 1 -W 1 "$VIA" >/dev/null 2>&1 && break; sleep 1; done
		$X ping -6 -c 10 -i 0.3 -W 2 "$VIA" | tail -3
		echo "-- tracepath"; $X tracepath -6 -n -m 6 "$VIA" 2>&1 | tail -6
	fi
	echo "-- wg"; $X $WG show "$IF" | grep -E 'endpoint|handshake|transfer'
	;;
iperf)
	[ -n "$VIA" ] && [ -n "$IP" ] || { echo "VIA_REMOTE_HOST and LOCAL_ROUTED_IP must be set"; exit 1; }
	for a in "" "-R"; do
		echo "-- TCP 4 streams ${a:-this host->$VIA} ${a:+$VIA->this host} 10s"
		$X iperf3 -6 -c "$VIA" -t 10 -P 4 $a 2>&1 | grep -E "SUM.*(sender|receiver)|error"
	done
	echo "-- wg"; $X $WG show "$IF" | grep -E 'allowed|transfer'
	;;
teardown)
	teardown
	;;
*)
	sed -n 2,10p "$0"; exit 2
	;;
esac
