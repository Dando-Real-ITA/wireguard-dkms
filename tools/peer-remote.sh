#!/bin/bash
# Test-only WireGuard peer on the remote host, in its main namespace, using whatever wireguard module is loaded there.
# Never touches existing wg interfaces, the loaded module, routing daemon config, firewall, or files other than $KEY.
# Runs on the remote as root with tools/site.conf prepended on stdin (see remote_peer in lib.sh):
#   cat site.conf peer-remote.sh | ssh host 'sudo -n bash -s -- <cmd>'
# The key lives in /etc/wireguard because AppArmor's "wg" profile (Ubuntu) only lets wg read that path.
#
#   peer-remote.sh preflight              read-only checks
#   peer-remote.sh setup <peer-pubkey>    create wgtest0 (+ a /128 route to LOCAL_ROUTED_IP if set)
#   peer-remote.sh status                 show wgtest0, its routes, babel announcement
#   peer-remote.sh teardown               remove everything setup created
set -eu
: "${TEST_PORT:?} ${REMOTE_LL:?} ${LOCAL_LL:?} ${LOCAL_UNDERLAY:?}"
PORT=$TEST_PORT
IF=wgtest0
KEY=/etc/wireguard/wgtest0.key
LL=$REMOTE_LL/64
PEER_LL=$LOCAL_LL
PEER_IP=${LOCAL_ROUTED_IP:-}
PEER_EP="[$LOCAL_UNDERLAY]:$PORT"
BABEL_SOCK=${BABEL_SOCK:-}

port_in_use() { ss -Huln "sport = :$PORT" | grep -q .; }
route_exists() { [ -n "$PEER_IP" ] && ip -6 route show "$PEER_IP/128" | grep -q .; }
babel_dump() { [ -n "$PEER_IP" ] && [ -S "$BABEL_SOCK" ] && command -v socat >/dev/null &&
	echo dump | timeout 3 socat - "UNIX-CONNECT:$BABEL_SOCK" 2>/dev/null | grep -i "${PEER_IP}" || true; }

teardown() {
	ip link del "$IF" 2>/dev/null || true	# also removes its routes; babeld retracts
	rm -f "$KEY"
	echo "removed; port $PORT in use: $(port_in_use && echo YES || echo no);" \
		"route $PEER_IP: $(route_exists && echo PRESENT || echo none);" \
		"key: $([ -e "$KEY" ] && echo PRESENT || echo none)"
}

case "${1:-}" in
preflight)
	echo "kernel: $(uname -r) module: $(cat /sys/module/wireguard/version 2>/dev/null)"
	echo "wg interfaces: $(wg show interfaces)"
	echo "port $PORT in use: $(port_in_use && echo YES || echo no)"
	echo "link $IF exists: $(ip link show "$IF" >/dev/null 2>&1 && echo YES || echo no)"
	echo "route $PEER_IP/128 exists: $(route_exists && echo YES || echo no)"
	echo "key $KEY exists: $([ -e "$KEY" ] && echo YES || echo no); /etc/wireguard: $([ -d /etc/wireguard ] && echo present || echo MISSING)"
	echo "v6 forwarding: $(sysctl -n net.ipv6.conf.all.forwarding)"
	;;
setup)
	[ $# -eq 2 ] || { echo "usage: $0 setup <peer-pubkey>"; exit 2; }
	port_in_use && { echo "port $PORT busy; refusing"; exit 1; }
	ip link show "$IF" >/dev/null 2>&1 && { echo "$IF exists; refusing"; exit 1; }
	route_exists && { echo "route for $PEER_IP exists; refusing"; exit 1; }
	[ -e "$KEY" ] && { echo "$KEY exists; refusing"; exit 1; }
	[ -d /etc/wireguard ] || { echo "/etc/wireguard missing; refusing"; exit 1; }
	ip link add "$IF" type wireguard
	trap 'ip link del "$IF"' ERR
	(umask 077; set -C; wg genkey > "$KEY")
	trap 'echo "setup failed; cleaning up"; teardown' ERR
	wg set "$IF" private-key "$KEY" listen-port "$PORT" \
		peer "$2" endpoint "$PEER_EP" allowed-ips "$PEER_LL/128${PEER_IP:+,$PEER_IP/128}"
	ip addr add "$LL" dev "$IF"
	ip link set "$IF" up
	[ -z "$PEER_IP" ] || ip -6 route add "$PEER_IP/128" via "$PEER_LL" dev "$IF" proto static
	trap - ERR
	echo "pubkey: $(wg pubkey < "$KEY")"
	;;
status)
	wg show "$IF"
	ip -6 route show dev "$IF"
	echo "babel: $(babel_dump | head -3)"
	;;
teardown)
	teardown
	;;
*)
	echo "usage: peer-remote.sh preflight|setup <peer-pubkey>|status|teardown"; exit 2
	;;
esac
