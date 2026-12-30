#!/bin/bash
# Isolated WireGuard test link between two remote hosts, using whatever module each has loaded. Run on both hosts as root,
# e.g. piped over ssh: ssh host 'sudo -n bash -s -- keygen' < pair-peer.sh
# wgtest0 lives in netns "wgpair" (tunnel fd00:77::/64); its UDP socket stays in the main namespace.
# Never touches existing wg interfaces, modules, routes or firewall.
#
#   pair-peer.sh keygen                                          make key, print pubkey
#   pair-peer.sh setup <1|2> <peer-pubkey> <peer-endpoint-ip>    this host becomes fd00:77::<1|2>
#   pair-peer.sh teardown
set -eu
PORT=${PORT:-5184}
NS=wgpair
IF=wgtest0
KEY=/etc/wireguard/wgpair.key

teardown() {
	set +e
	ip netns del "$NS" 2>/dev/null
	rm -f "$KEY"
	echo "removed; netns: $(ip netns list | grep -cw "$NS"); port $PORT: $(ss -Huln "sport = :$PORT" | grep -c .)"
}

case "${1:-}" in
keygen)
	[ -e "$KEY" ] && { echo "$KEY exists; refusing"; exit 1; }
	(umask 077; wg genkey > "$KEY")
	wg pubkey < "$KEY"
	;;
setup)
	[ $# -eq 4 ] && [[ $2 =~ ^[12]$ ]] || { echo "usage: pair-peer.sh setup <1|2> <peer-pubkey> <peer-endpoint-ip>"; exit 2; }
	peer_ip=$4
	ss -Huln "sport = :$PORT" | grep -q . && { echo "port $PORT busy; refusing"; exit 1; }
	ip netns list | grep -qw "$NS" && { echo "netns $NS exists; refusing"; exit 1; }
	ip netns add "$NS"
	trap 'echo "setup failed"; teardown' ERR
	ip link add "$IF" type wireguard
	trap 'ip link del "$IF"; teardown' ERR
	wg set "$IF" private-key "$KEY" listen-port "$PORT" \
		peer "$3" endpoint "[$peer_ip]:$PORT" allowed-ips fd00:77::/64
	ip link set "$IF" netns "$NS"
	trap 'echo "setup failed"; teardown' ERR
	ip -n "$NS" link set lo up
	ip -n "$NS" addr add "fd00:77::$2/64" dev "$IF" nodad
	ip -n "$NS" link set "$IF" up
	trap - ERR
	echo "module $(cat /sys/module/wireguard/version) src_ports=$(cat /sys/module/wireguard/parameters/src_ports 2>/dev/null || echo n/a)"
	;;
teardown)
	teardown
	;;
*)
	echo "usage: pair-peer.sh keygen|setup <1|2> <peer-pubkey> <peer-endpoint-ip>|teardown"; exit 2
	;;
esac
