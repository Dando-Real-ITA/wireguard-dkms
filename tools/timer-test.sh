#!/bin/bash
# Timer checks against the remote test peer (both ends should run this module); settings from tools/site.conf.
# Watches outer UDP on LOCAL_IFACE by WireGuard message size: 32 = keepalive, 148 = initiation, 92 = response.
#   T1 one-way here->remote: the remote (receiver) must send a keepalive every ~10 s; here must not start a handshake.
#   T2 one-way with all UDP from the remote dropped here: here must initiate after ~15 s, then retransmit every ~5 s.
#   T3 persistent keepalive 3 s, idle: keepalives every ~3 s; then interface down/up: they must resume.
# Env: KO (wireguard.ko path or intree, default intree). Run as the normal user; needs socat on the remote.
. "$(dirname "$0")/lib.sh"
WG=${WG:-wg}; KO=${KO:-intree}; CAP=/tmp/timer-test.pcap; NFT=wgtimertest_$$
SINK='sudo -n setsid timeout 180 socat -u UDP6-RECV:9999,so-bindtodevice=wgtest0 /dev/null >/dev/null 2>&1 < /dev/null & echo $! > /tmp/wgtest-sink.pid'
SINK_STOP='[ -f /tmp/wgtest-sink.pid ] && sudo -n kill $(cat /tmp/wgtest-sink.pid) 2>/dev/null; sudo -n rm -f /tmp/wgtest-sink.pid'
cleanup() {
	set +e
	echo "=== teardown"
	[ -n "${TP:-}" ] && sudo -A kill "$TP" 2>/dev/null
	sudo -A nft delete table inet $NFT 2>/dev/null
	$RM "$SINK_STOP"; tunnel_down
	sudo -A rm -f $CAP
}
trap tunnel_down EXIT
set -e
mark() { echo "$(date +%s.%N) MARK $*" | tee -a /tmp/timer-test.marks; }
send() { # seconds: 50 pkt/s of 200 B one-way to the remote's sink
	$X python3 -c "
import socket,time,sys
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); a=socket.getaddrinfo('$RWG',9999,socket.AF_INET6)[0][4]
end=time.time()+$1
while time.time()<end: s.sendto(b'x'*200,a); time.sleep(0.02)"
}
rm -f /tmp/timer-test.marks
tunnel_up "$KO"; PL=$REMOTE_PUBKEY
trap cleanup EXIT
$RM "$SINK"
sudo -A tcpdump -i "$LOCAL_IFACE" -n -tt -U -w $CAP "udp and host $REMOTE_UNDERLAY" 2>/dev/null & TP=$!
sleep 2
mark T1 start; send 35; mark T1 end
sleep 3
sudo -A nft -f - <<EOF
table inet $NFT {
	chain c {
		type filter hook prerouting priority -300
		ip6 saddr $REMOTE_UNDERLAY meta l4proto udp drop
	}
}
EOF
mark T2 start; send 27; mark T2 end
sudo -A nft delete table inet $NFT
$X ping -6 -c 3 -i 0.5 -W 2 "$RWG" | grep "packet loss"; mark T2 recovered
sleep 2
$X $WG set wgtest0 peer "$PL" persistent-keepalive 3
mark T3 start; sleep 16
sudo -A ip -n wgtest link set wgtest0 down; sleep 1; sudo -A ip -n wgtest link set wgtest0 up
sudo -A ip -n wgtest addr replace "$LOCAL_LL/64" dev wgtest0
if [ -n "${LOCAL_ROUTED_IP:-}" ]; then
	sudo -A ip -n wgtest addr replace "$LOCAL_ROUTED_IP/128" dev wgtest0
	sudo -A ip -n wgtest -6 route replace default via "$REMOTE_LL" dev wgtest0 src "$LOCAL_ROUTED_IP"
fi
mark T3 downup; sleep 16; mark T3 end
$X ping -6 -c 3 -i 0.5 -W 2 "$RWG" | grep "packet loss"
sudo -A kill $TP; wait $TP 2>/dev/null || true; TP=
sudo -A tcpdump -n -tt -r $CAP 2>/dev/null > /tmp/timer-test.txt
REMOTE_UNDERLAY=$REMOTE_UNDERLAY python3 - <<'EOF'
import os
import re
marks=[(float(l.split()[0]),' '.join(l.split()[2:])) for l in open('/tmp/timer-test.marks')]
names={32:'keepalive',148:'INIT',92:'resp',64:'cookie'}
L1=os.environ['REMOTE_UNDERLAY']
ev=[]; data={}
for l in open('/tmp/timer-test.txt'):
    m=re.match(r'([\d.]+) IP6 (\S+)\.(\d+) > (\S+)\.(\d+): UDP, length (\d+)',l)
    if not m: continue
    t,src,sp,dst,dp,n=float(m[1]),m[2],m[3],m[4],m[5],int(m[6])
    who='remote' if src==L1 else 'here'
    if n in names: ev.append((t,f'{who:6} {names[n]:9} {sp}->{dp}'))
    else: data[who]=data.get(who,0)+1
for t,s in marks: ev.append((t,'---- '+s))
ev.sort(); t0=ev[0][0]; last={}
for t,s in ev:
    k=s[:16]; gap=f'(+{t-last[k]:.2f}s)' if k in last and not s.startswith('----') else ''
    if not s.startswith('----'): last[k]=t
    print(f'{t-t0:8.2f}  {s} {gap}')
print('data packets:',data)
EOF
rm -f /tmp/timer-test.txt /tmp/timer-test.marks
