# wireguard-dkms

This repository contains the out-of-tree WireGuard kernel module source and
the metadata required to install it through DKMS.

## Changes From Stock WireGuard

The wire format and handshake are unchanged. The netlink extensions are additive: the stock `wg` tool configures this module, and stock kernel and wireguard-go peers interoperate.

- Routing: IPv4/IPv6 transmit peer lookup follows the route's gateway/nexthop, and an optional per-peer `allowedroutes` receive policy filters decrypted
  packets ([Routing Behavior](#routing-behavior), [Allowedroutes](#allowedroutes)). Failed rule-list replacements retain the previous policy.
- Multicore throughput for a single peer: stock Linux WireGuard already parallelizes crypto, but has one ordered TX worker and one RX NAPI instance per peer.
  - [Per-flow UDP source ports](#per-flow-udp-source-ports): each inner flow hashes to a stable outer source port, so RSS and ECMP can spread a peer's
    traffic over queues and paths. Multiple flows can share a port.
  - [TX channels](#tx-channels): one per CPU and interface. Each inner flow hashes to a fixed CPU, as RSS maps flows to queues; that CPU's channel
    NAPI encrypts and sends the flow's packets in softirq, with no per-peer TX worker, lock, crypt ring or reorder queue. Forwarding CPUs batch packets
    per target channel and wake an idle channel with one IPI.
  - [RX channels](#rx-channels): one per CPU and interface. Each outer flow hashes to a fixed CPU over all online CPUs, whichever CPU the NIC delivered
    it to; that CPU's channel NAPI runs the data path (keypair lookup, decryption, replay check, delivery) in softirq, each step over a batch of up to
    64 packets, with no worker, crypt ring or per-peer reorder queue. The receiving CPU only runs the IP and UDP layers, checks the WireGuard header
    (dropping junk and queueing handshakes itself), hashes and hands data packets over, so NICs with fewer
    RSS queues than CPUs, or that hash UDP by addresses only, still use every CPU for WireGuard: the channel hash is the module's own, of the outer
    addresses and ports.
  - Outer UDP GSO (`udp_gso`): a TX channel sends a run of same-size encrypted packets of one flow as one UDP GSO packet (up to 64 KB), so the
    route, netfilter, qdisc and driver run once per run instead of per packet. By default only towards a route whose device segments UDP in
    hardware (USO): segmenting in software costs the sending CPU more than it saves (see [TX Channels](#tx-channels)). Outer UDP GRO (`udp_gro`,
    on by default) lets the receiving NIC's GRO merge an outer flow's packets, so IP and UDP receive run once per merged packet.
  - [Larger replay window](#replay-window-memory): 131,008 packets instead of 8,128, to tolerate more reordering from parallel decryption and multipath.
  - [Larger, packet-counted queues](#queue-limits-and-memory) instead of the stock 1,024-packet per-peer queues, which overflowed silently under load.
  - [Timer coalescing](#timer-coalescing): per-packet timer updates batched to at most one every 250 ms per peer.
  - No shared atomic operations for references per packet: peer and keypair reference counts are per-CPU (`percpu_ref`) instead of one shared `kref`,
    the transmit route lookup and the per-peer queue handoff take no peer reference (RCU protects them), and the TX and RX channel polls release
    references once per batch. On one 32-CPU host (`tools/fwd-bench.sh`), forwarding 64 B packets across 1,000 flows rose 9–28% at 4–16
    generator threads (8 threads: 0.92 → 1.09 Mpps, 16 threads: 1.05 → 1.31 Mpps); single-flow rates and TCP did not change beyond noise.
    Removing 5,000 peers takes slightly longer (about 0.5 s instead of 0.4 s; deleting the interface about 51 s instead of 50 s).
  - Forwarding on one 16-CPU host (`tools/fwd-bench.sh`, pktgen 64-packet bursts on 4 of its CPUs at 4 threads, outer hash recomputed as a NIC would),
    TX and RX channels vs the fork before them (per-peer TX shards, per-CPU crypt rings, decryption spread over CPUs):
    - 64 B over 1,000 flows at 8 / 12 / 16 generator threads: 1.65 / 1.38 / 1.24 → 1.99 / 2.25 / 2.35 Mpps, with B dropping 0.39M instead of 5.1M
      packets; with 4 receiving CPUs (RPS over 4 of 16, like a 4-queue NIC) 1.63 / 1.52 / 1.42 → 1.68 / 1.82 / 0.7–1.9 Mpps. One 64 B flow: 0.40
      both. At 16 threads with 4 receiving CPUs, runs are bimodal (0.7–1.9 Mpps over 5 runs): when the generator outpaces them, the 4 receiving CPUs,
      shared with generator threads, livelock.
    - TCP, 2 peers × 8 streams 14.2 → 15.6 Gbit/s; 8 streams 11.2 → 9.5–12.2 Gbit/s (noisy).
    - Costs, as one flow is encrypted by one CPU and decrypted by one CPU: single-stream TCP 4.66 → 2.89–3.24 Gbit/s, one 1434 B flow
      4.41 → 3.34–3.49 Gbit/s. With only 8 flows per peer, flows collide on CPUs by hash: 2 peers × 8 flows 1.02 → 0.86 Mpps (64 B) and
      9.3 → 7.8 Gbit/s (1434 B). Channels ignore load, so CPUs also busy with other work (here the generator's) keep their share of flows.
    - RX channels hashed over all CPUs vs the previous design (decrypt on the receiving CPU, move flows off CPUs above `busy_spread_pct`): one 64 B
      flow 0.21 → 0.40 Mpps; 64 B over 1,000 flows at 16 threads 2.21 → 2.35 Mpps with 0.39M instead of 17.9M drops, and with 4 receiving CPUs
      0.35 → 0.7–1.9 Mpps with 6.4M instead of 45M drops in the first run; 2 peers × 8 TCP streams 18.1k → 2.1k retransmits. At 4 threads, where the 4 generator CPUs
      now keep their share of decryption, 64 B over 1,000 flows fell 2.15 → 1.48 Mpps and 1434 B 19.6 → 13.8 Gbit/s.
    - Keypair lookup and header checks moved from the receiving CPU to the channel's CPU too: with 4 receiving CPUs, the lookup (1.3–2.4% of
      their time) left them, as they spend most of it in the IP/UDP stack; throughput unchanged within noise. Junk UDP and handshakes now cost a
      handoff as well. Staging 1,024 instead of 64 packets per handoff changed neither rates, IPIs nor context switches (about 50–200 packets per IPI already).
    - Header checks and handshake queueing moved back to the receiving CPU (stateless, so junk and handshakes no longer cost a handoff), and the
      poll now runs lookups, decryptions and deliveries as separate passes over its batch, also for packets mapped to the receiving CPU, which were
      decrypted one by one inside the NIC's softirq before. TX encrypts each 64-packet nonce chunk whole before sending it. On this host (shared VM, no
      PMU counters): 64 B over 1,008 flows, 16 threads 2.21–2.38 → 2.29–2.92 Mpps over 6–7 paired runs (mean +10%, overlapping); other cases unchanged.
    - Tried and removed: steering local TCP so that a flow's ACKs are processed, and the segments they release encrypted, on one CPU (TX mapped a
      local TCP socket's packets by the inner flow's symmetric hash; RX delivered decrypted TCP addressed to this host on the CPU that hash maps to).
      Order is kept either way: a flow's senders (the app thread and the CPU processing its ACKs) all append to its one channel, each hand-off a GSO
      packet of about 47 segments, about 650 packets per sender before another takes over. Steering only added the ACK work to the encrypting CPU,
      already the limit: against lumen1, one stream sent from here 3.94–4.00 → 3.33–3.46 Gbit/s (3 paired runs), 8 streams link-bound unchanged
      with ~20% more receive CPU; forwarded traffic unaffected.
  - Outer UDP GSO and GRO (16-vCPU VMware VM, vmxnet3 without USO, ↔ 32-CPU host over 10 GbE; iperf3 over the tunnel, 20 s):
    - GSO forced on (`udp_gso=2`) vs off, sent from the VM: one TCP stream 3.76–3.82 vs 3.71–3.97 Gbit/s, one 1300 B UDP stream 3.87–3.93 vs
      4.21–4.25 Gbit/s. The sends per packet fell about 8× (0.64M instead of 5.3M per run between two netns), but the kernel then segments in
      software after the qdisc, on the same encrypting CPU: `skb_segment`, one skb allocation per segment and driver work outweighed the saved
      route and qdisc passes. Hence the default (`udp_gso=1`) uses GSO only where the outgoing device has hardware USO (the i40e host does;
      not yet measured there). Between two netns over veth, which pass GSO packets through, one 64 B UDP stream went from 176–239 to 578 kpps.
    - Under `tc netem` reordering or delay, a GSO packet is delayed as a whole, up to 45 messages at a time, so reorder tests show many more TCP
      retransmits (2.6M instead of 111k in `integrity-reorder`); this is the emulation acting per skb, not reordering within a flow.
    - GRO (`udp_gro=1`) receiving from the host on the VM (vmxnet3 GRO on): the UDP layer ran 45k instead of 1.57M times per 6 s (about 35 packets
      per merged one), but throughput did not change: one stream TCP 2.93 → 2.91, UDP 2.98 → 2.83 Gbit/s; 8 streams TCP 8.20–8.65 → 8.35–8.56,
      UDP 7.06–7.96 → 7.56–7.91 Gbit/s. The receiving CPU spends the saving on re-splitting the merged packets (`skb_segment`, allocations,
      copies) and on the UDP checksum that GRO verifies. The kernel splits them before handing them to a tunnel socket (`udp_unexpected_gso()`),
      so they cannot be passed whole to the channel CPU. On by default, pending measurement on 10 GbE+ hosts (i40e) with NIC GRO on;
      it has no effect where the NIC's GRO is off.
  - Packets already behind the replay window are dropped before decryption instead of after. The window only moves forward, so they would be
    rejected anyway; decrypting them first let an overloaded CPU that fell a window behind spend all its time on packets it then rejected.
  - Tried and rejected: sending from whichever CPU finished encryption, and delivering from the CPU that decrypted inline. Both were faster on 64 B
    (+17%, +19%), but a flow then left from two CPUs and the next hop's per-CPU queues reordered it (single-stream TCP: 27k–63k out-of-order segments
    per 6 s instead of under 300, and −35% with inline delivery). Also rejected: moving flows off CPUs above a busy threshold (`busy_spread_pct`), on
    TX and RX. A flow can only move once none of its packets is undelivered, which a saturated flow rarely is; moving it anyway reordered TCP, and
    holding it until delivered collapsed forwarding at 12–16 threads. The `busy_spread_pct` and `cpu_busy` parameters have been removed.

1.2.8 on both ends: 16-vCPU VMware VM ↔ 32-CPU host (i40e) over 10 GbE, through a router VM on the same ESXi host, tunnel MTU 1420, iperf3 over IPv6,
10 s runs, received Gbit/s. UDP is paced to 9.5 Gbit/s total on the wire (8.35 Gbit/s payload) so the sender's own NIC queue does not overflow:

| Test                     | VM → host                         | host → VM                                    |
|--------------------------|-----------------------------------|----------------------------------------------|
| TCP, 1 stream            | 4.27–4.28, 0 retr                 | 2.45–3.00, 0 retr                            |
| TCP, 4 streams           | 5.6–8.7, 0 retr (flow hashing)    | 6.8–7.2, 0.2k–6k retr                        |
| TCP, 8 streams           | 7.9–8.7, 0 retr                   | 7.7–8.6, 14k–250k retr                       |
| TCP, 16 streams          | 8.5, 0–173 retr                   | 8.2, ~450k retr                              |
| UDP 1300 B, 1 stream     | 4.2, 1–3% lost (sender CPU-bound) | 3.0–3.1, 0% lost                             |
| UDP 1300 B, 8 streams    | 7.6–8.3, 0.4–8% lost              | 8.1–8.3, 0.3–2.8% lost                       |
| TCP integrity, 8 streams | 44.4 GB echoed and verified, 60 s | 46.0 GB echoed and verified, 60 s            |

host → VM TCP retransmits and UDP loss matched the VM's virtual NIC receive errors (`pkts rx err`) within 0.5% where measured, not tunnel drops; WireGuard
interfaces dropped nothing in the TCP runs. With 4 streams, throughput depends on how the flows hash onto the receiver's RSS queues. Routed integrity
through the host to a third machine also passed (see [Routing Behavior](#routing-behavior)); with the two runs above, 145.9 GB were verified in four 60 s runs.
A separate local experiment with unordered TX and RX gave no throughput gain and about 9× the reverse TCP retransmits; the experimental
`tx_hol_timeout_us` and `rx_unordered` options have been removed, so remove them from module load configurations before upgrading.

Earlier measurements on one peer over a 10 GbE link (16-vCPU VMware VM ↔ 32-CPU host, both running 1.2.5, tunnel MTU 1420, iperf3 over IPv6, 10 s runs).
"Before" is the fork without the multicore changes:

| Test                      | Direction | Before                         | Now                                          |
|---------------------------|-----------|--------------------------------|----------------------------------------------|
| TCP, 4 streams            | VM → host | 4.4–4.6 Gbit/s, 150k–175k retr | 8.1–8.4 Gbit/s, 0 retr                       |
| TCP, 4 streams            | host → VM | 1.8 Gbit/s, 185k retr          | 6.7–8.6 Gbit/s, 0 retr                       |
| TCP, 8 / 16 streams       | both      | —                              | 8.5–8.7 Gbit/s (line rate)                   |
| TCP, 1 stream             | VM → host | —                              | 2.9–3.6 Gbit/s                               |
| TCP, 1 stream             | host → VM | —                              | 2.5–2.6 Gbit/s                               |
| UDP 1300 B, 1 stream      | VM → host | —                              | 4.1 Gbit/s received                          |
| UDP 1300 B, 8 streams     | VM → host | —                              | 9.3 sent, 6.0–8.3 Gbit/s received            |
| UDP 1300 B, 8 streams     | host → VM | —                              | 5.8–6.4 Gbit/s, limited by 1.2.5 TX lock     |

8.7 Gbit/s is the most TCP can carry through the tunnel on 10 GbE at MTU 1420; plain TCP without the tunnel reaches 9.3 Gbit/s on the same link. The
host → VM retransmits at 8+ streams (13k–63k per 10 s) match receive errors on one queue of the VM's virtual NIC (unchanged with 4,096-entry rings), not
the tunnel. A single stream is bound by its in-order path: one flow is sent from one CPU and received on one CPU at a time.

Kernel ↔ kernel on one 16-vCPU host (two netns over veth, `tools/kk-test.sh latency peers`), against the distribution's stock module:

| Test                                              | Stock 1.0.0                   | This module                   |
|---------------------------------------------------|-------------------------------|-------------------------------|
| Idle ping RTT avg                                 | 0.197 ms                      | 0.131 ms                      |
| TCP_RR, 1 / 8 connections                         | 4,686 / 39,031 trans/s        | 8,001 / 54,476 trans/s        |
| Ping during 8-stream TCP (avg)                    | 5.5 ms at 1.4 Gbit/s          | 4.1 ms at 10.7 Gbit/s         |
| UDP 64 B received, 1 / 8 streams                  | 146 / 163 kpps                | 351 / 863 kpps                |
| 32 peers × 1 TCP stream, A→B / B→A                | 14.3 / 13.3 Gbit/s, 24k retr  | 17.6 / 16.4 Gbit/s, 114 retr  |
| Memory per interface (crypto rings)               | ≈ 0                           | 32 MiB                        |
| Memory per idle peer (1,000 / 5,000 peers)        | 29–38 KiB                     | 37–39 KiB                     |

Adding and removing peers takes the same time in both (5,000 peers: 0.7 s add, 0.6 s remove).

## DKMS install

Requires Linux 7.0 or later: the sources follow the in-tree driver of 7.0 and its kernel APIs. Linux 6.8.x (Ubuntu 24.04 LTS) is also supported for testing:
`compat.h`, force-included only below 7.0, maps the few renamed allocation, timer, workqueue and BLAKE2s APIs, and a handful of `#if` blocks in `device.c` and
`socket.c` cover changed signatures. Other kernels below 7.0 (6.9–6.19 and older) stop with `#error`. `dkms.conf` sets `BUILD_EXCLUSIVE_KERNEL` to 6.8.x or 7.0+,
so DKMS skips other kernels instead of failing the build.

Install the prerequisites for your distribution first:

```sh
sudo apt update
sudo apt install dkms build-essential linux-headers-$(uname -r)
```

This installs:

- `dkms`
- `build-essential`
- `linux-headers-$(uname -r)`

Then register and build the module from this source tree:

```sh
sudo dkms add .
sudo dkms build wireguard/<version>
sudo dkms install wireguard/<version>
```

`<version>` is the version printed by `sudo dkms add .` (and `dkms status`). It comes from [version.h](version.h); in a git checkout, `git describe` is appended,
for example `1.2.2.git.v1.2.1.15.gabcdef0`.

Or do it in one step:

```sh
sudo dkms install .
```

Useful follow-up commands:

```sh
dkms status
modinfo wireguard
sudo modprobe wireguard
```

## Routing Behavior

Current phase:

- Outbound peer selection still uses AllowedIPs, but IPv4 and IPv6 transmit lookup now try the route's gateway or nexthop first and fall back to the packet destination when no peer matches the routed nexthop.
- Inbound packet processing can now apply an ordered per-peer `allowedroutes` policy after decryption.

This phase is intended to allow routed IPv6 traffic through when the kernel has already resolved a gateway or nexthop that belongs to a peer. If the route was chosen from ECMP or a nexthop group, WireGuard follows the concrete member already selected for that packet instead of trying to reason about the whole group.

Tested on 1.2.8: a VM whose only AllowedIPs entry is the remote peer's link-local address reaches a third host behind that peer through a static route
via the link-local gateway, with the return route announced by babeld and no `allowedroutes` rules (allow-all). Tracepath shows PMTU 1420 and 8-stream
TCP integrity passed in both directions (25.4 GB at 3.3 Gbit/s and 30.1 GB at 3.9 Gbit/s, 60 s each). The forwarded leg beyond the peer was the limit;
it also retransmits without the tunnel.

## Allowedroutes

`allowedroutes` is a receive-only policy mechanism.

- `allowedips` still controls transmit peer selection.
- `allowedroutes` evaluates decrypted packets against ordered `(source CIDR, destination CIDR, action)` rules on the receiving peer.
- The first matching rule wins.
- Supported actions are `allow` and `deny`.
- If a peer has no configured `allowedroutes`, receive behavior defaults to allow-all.
- A peer's `REPLACE_ALLOWEDROUTES` operation publishes the ordered rules in one netlink message together, including an intentional empty list.
  A failed replacement keeps the old list. Separate messages and incremental changes are not a single transaction.
- ICMP and ICMPv6 errors (Destination Unreachable, Packet Too Big, Time Exceeded, Parameter Problem) come from routers on the inner path, whose addresses
  rules for the workloads usually do not cover. When no rule matches such an error, it is accepted if it is addressed to the source of the packet it
  quotes and the rules would accept a reply in the quoted packet's flow (quoted destination → quoted source), so path MTU discovery keeps working. A rule
  that matches the error's own addresses still decides first.

The new receive policy is additive from a netlink perspective. Existing standard clients that only configure ordinary WireGuard interfaces remain compatible with this module, but they will not configure `allowedroutes` until userspace support is added.

## Planned Allowedroutes Follow-Up

The next phase is to add userspace support for `allowedroutes`.

- `wireguard-tools` needs syntax and netlink marshalling support for ordered rules with source, destination, and action.
- `systemd-networkd` needs parser, netlink, and documentation support for the new peer attribute.
- `netplan` needs schema, parser, renderer, and documentation support for the new rule model.

See [ROUTES.md](ROUTES.md) for the cross-project implementation roadmap.

## Notes

The DKMS package version is derived from [version.h](version.h).

## Replay Window Memory

The receive replay window holds 131,008 packet counters on 64-bit systems and
131,040 on 32-bit systems. Its bitmap uses 16 KiB per keypair, or up to 48 KiB
per peer while previous, current, and next keypairs coexist. Keypair allocation
uses `kvzalloc` to avoid requiring one large contiguous physical allocation.

## Per-Flow UDP Source Ports

The module sends each inner data flow from one stable UDP source port, selected
from a pool of 64 ports by default. This works for both IPv4 and IPv6 outer
endpoints. When IPv6 is enabled, each pool entry uses the same port number for
its IPv4 and IPv6 sockets. Varying the source port lets the receiving NIC's RSS
and network ECMP spread a single peer's flows across queues and paths while
preserving per-flow ordering. Handshakes, cookies, and keepalives use the
configured listen port; data packets continue to target the peer's endpoint
port. The outer source IP remains selected by the normal route and endpoint
logic. The wire format is unchanged, so stock peers remain interoperable; this
parameter controls only this module's outbound data.

Stock WireGuard updates a peer's endpoint port from every authenticated packet,
so it would send its single in-order stream to whichever of our ports it heard
from last, and the receiver would see it reordered across RSS queues. Peers
running this module keep the configured endpoint port. When a peer's data
arrives on a port other than the listen port, the module therefore treats that
peer as roaming and sends all its data from the listen port. Multi-port sending
is enabled again when userspace sets the peer's endpoint, or at the next session
key (about every 2 minutes) once no data has arrived on an extra port for 10
minutes. If the peer is still stock, it roams to an extra port once more and the
fallback triggers again after a short reordering episode.

Set the module parameter at load time to adjust or disable the pool:

```sh
sudo modprobe wireguard src_ports=1
```

`src_ports` accepts powers of two from 1 to 64 and defaults to 64. A value of 1
restores single-source-port behavior. The parameter is read-only after module
load. Additional source ports are kernel-assigned ephemeral ports, so
firewall/conntrack policy and NAT devices must allow their associated flows.

A Linux router between the peers can put these flows on an nftables software
flowtable (`flow add @ft` for UDP to or from the WireGuard port). In a test on a
7.0 kernel router, about 98% of forwarded tunnel packets took the fast path;
throughput did not change because the router was not the bottleneck.

For RSS to spread traffic by source port, the receiving NIC must include UDP
ports in its hash. Use `-n` to inspect and `-N` to configure the hash, if the NIC
and driver support it. Choose `udp4` or `udp6` based on the **outer** endpoint
address family, not the IP version inside the tunnel. Replace `eth0` with the
interface that receives the encrypted UDP traffic:

```sh
ethtool -n eth0 rx-flow-hash udp4
ethtool -n eth0 rx-flow-hash udp6

sudo ethtool -N eth0 rx-flow-hash udp4 sdfn
sudo ethtool -N eth0 rx-flow-hash udp6 sdfn
```

`sdfn` selects the source and destination IP addresses and both UDP ports.
Some drivers default to addresses only: ixgbe on Ubuntu 24.04 (6.8) hashed udp6 by `sd`, so a whole peer landed on one RX queue. Between that host (ixgbe 10G,
module built through `compat.h`) and a 7.0 i40e peer at MTU 1420, switching to `sdfn` raised 16-stream TCP toward the ixgbe host from 3.6–3.8 to 8.5 Gbit/s,
cut 8-stream UDP loss at 9.5 Gbit/s offered from 55% to 0.03–2.5% (NIC `rx_missed_errors`, not WireGuard drops), and raised the 8-stream integrity run from
1.7 to 6.5 Gbit/s. All integrity runs, 125 GB in total across both directions and both hash settings, verified without errors.
IPv6 data packets also carry an outer flow label derived from the inner flow
hash.

Authenticated handshakes update the peer endpoint port. Authenticated data can
update a roaming peer's source IP, but does not change the endpoint port when
the IP is unchanged. Therefore, a same-IP NAT port rebind is learned at the
next handshake rather than from data packets.

## RX Channels

Each interface has one receive channel per CPU:

- The CPU that receives an outer packet (picked by the NIC's RSS, or RPS) runs only the IP and UDP layers. In WireGuard's UDP receive hook it maps a
  hash of the packet's outer addresses and ports (jhash, with a random seed) to one online CPU, as RSS with one queue per CPU would, and hands the
  packet over as received. It does not use `skb->hash`: `skb_get_hash()` reuses any hash flagged L4 or software, so it may be a driver's address-only
  hash misreported as L4, or the inner packet's hash that WireGuard keeps on the outer one, inherited by a receiver over veth or loopback.
- The receiving CPU first checks the WireGuard header, which is stateless and in the cache lines the UDP layer just read: it drops junk and queues
  handshakes to their workers, as stock WireGuard does, so neither costs a handoff.
- The data packet's channel runs the rest of the receive path in its NAPI, in softirq: keypair lookup and references, the early drop of packets already
  behind the replay window, decryption, replay check, endpoint update and delivery. A poll takes up to 64 packets and runs each step over all of
  them before the next (all lookups, then all decryptions, then replay checks and delivery), so each step's code stays in the instruction cache. The channel NAPIs belong to a
  dummy device and are not threaded, so they run on the CPU that scheduled them. No ring, worker or per-peer reorder queue is used. A NIC with 4 RSS
  queues thus spends 4 CPUs on the network stack only, and all CPUs on WireGuard.
- A data packet mapped to the receiving CPU is queued to its own channel as is, and batched with the others by the same poll. Others are staged on the receiving CPU without atomics or
  references and handed over at 64 packets, or when the receiving CPU's own channel NAPI runs at the end of its softirq round: one list splice, one count and at most
  one wakeup per target channel. Waking takes the target NAPI's scheduled state first, so only an idle channel costs an IPI.
- An inner flow arrives in one outer flow (this module sends it from one source port), which is received on one CPU and mapped to one channel, so it is
  decrypted and delivered in order. Only an RSS or RPS change, or a CPU going online or offline, remaps flows, as with RPS.
- Channels do not follow load: moving a flow needs none of its packets undelivered, which a saturated flow rarely is. A CPU busy with other work keeps
  its share of flows. `rx_spread=0` processes packets on the receiving CPU instead, for NICs whose RSS already spreads flows over all CPUs (it saves
  the handoff).
- A stock peer sends from one outer port, so it is one outer flow, and one CPU decrypts it, as with stock WireGuard's single NAPI per peer.
- The replay window stays a single window per keypair: the outer UDP port that selects a CPU is not authenticated, so per-CPU windows would allow
  replays. Each channel poll validates its packets in batches per keypair under the window's lock. The bitmap is exact in any validation order, so
  channels validate concurrently; a packet that other CPUs leave more than a full window behind is rejected as too old, as if it had arrived that late.
- A channel holds up to 4,096 packets received on its own CPU and 4,096 handed over by others; beyond that, packets are dropped before processing and
  counted in `rx_dropped`. 32 CPUs' worth of channels equals the replay window; more CPUs add capacity, not per-flow depth.
- `tools/fwd-bench.sh` clears the hash WireGuard copies from the inner packet to the outer one (`OUTER_HASH=1`, a tc BPF program on the outer veths);
  over veth, RPS and the stock receive path would otherwise place each flow on the CPU that encrypted it, as no NIC does. The channel choice does not
  depend on it.

## TX Channels

Stock WireGuard sends each peer's packets through one serial worker, after encryption on any CPU. This module sends through one TX channel per CPU and
interface, mirroring [RX Channels](#rx-channels):

- `wg_xmit()` runs on the CPU that produced the packet: for forwarded traffic, the CPU the NIC's RSS (or RPS) picked; for local traffic, the sending
  thread's CPU. It looks up the peer there (the route may only be valid in that context, and ICMP errors need it), then maps the inner flow hash to one
  online CPU. That CPU's channel NAPI segments GSO packets, encrypts and sends them, run to completion. The NAPIs belong to the same dummy device as
  the RX channels and are not threaded.
- A flow is always sent from the same CPU, through the same per-CPU queues further on (a veth backlog, a NIC TX queue), so it stays in order; only a CPU
  going online or offline remaps flows. One flow is encrypted by one CPU, and many flows by all of them.
- Forwarded packets are staged on the producing CPU without atomics and handed over when its own channel's NAPI runs, at the end of the softirq round:
  one list splice, one count and at most one wakeup per target channel. Local traffic is queued at once, since a local flow is produced on the sender's
  CPU and the CPUs its ACKs arrive on, in turns that staging could reorder; GSO batches it anyway. Only an idle channel costs an IPI, as on receive.
- Nonces are reserved from the session's counter with one atomic operation per 64 packets, right before encrypting them. Since every CPU does the
  same, a packet's nonce trails the newest reserved one by at most about 64 per CPU sending to that peer, well inside a stock receiver's 8,128-packet
  replay window, so there is no stale-packet check. There is no per-peer TX lock. Each such chunk is encrypted whole, then sent, so the cipher and
  the UDP/IP send path do not take turns in the instruction cache.
- Each peer stages up to 1,024 packets while no session key is available; the oldest are dropped first. While any are staged, every CPU stages that
  peer's new packets behind them, and one CPU at a time sends them once a key arrives, so each flow keeps its order.
- A channel accepts up to 4,096 queued packets (GSO segments counted); beyond that, packets are dropped and counted in `tx_dropped`.
- With outer UDP GSO on (`udp_gso`), a channel sends each run of consecutive encrypted packets with the same flow hash, DS field and socket owner,
  none longer than the first and none a keepalive, as one UDP GSO packet of up to 64 KB: the messages are copied into per-CPU 32 KB pages, reused
  once the NIC has released them, behind one IP/UDP header. The device then cuts it into the same UDP datagrams, with the same source port, as
  sending them one by one. `udp_gso=1` (default) does so only if the last data packet to that peer went out through a device with hardware UDP
  segmentation (`NETIF_F_GSO_UDP_L4`: most 10 GbE+ NICs, and veth, which passes GSO packets through); 2 always, 0 never.

## Queue Limits and Memory

| Queue | Limit | Notes |
|-------|-------|-------|
| TX staging | 1,024 packets per peer | Oldest dropped first |
| TX channel | 4,096 packets per CPU, GSO segments counted | Dropped at transmit, counted in `tx_dropped` |
| RX channel | 4,096 packets received on its CPU, plus 4,096 handed over by other CPUs | Dropped before processing, counted in `rx_dropped` |

Queue limits count packets, not bytes; skb memory is allocated only as packets are queued.

## Module Parameters

| Parameter | Default | Meaning |
|-----------|---------|---------|
| `src_ports` | 64 | Outer UDP source ports per peer; see [Per-Flow UDP Source Ports](#per-flow-udp-source-ports). |
| `rx_spread` | Y | Process each outer flow on the CPU its hash maps to; N processes it on the CPU that received it (see [RX Channels](#rx-channels)). |
| `udp_gso` | 1 | Outer UDP GSO on TX: 0 never, 1 towards devices with hardware UDP segmentation, 2 always (see [TX Channels](#tx-channels)). |
| `udp_gro` | Y | Let GRO merge received outer packets (needs the NIC's GRO on), from the next packet received. See [Changes From Stock WireGuard](#changes-from-stock-wireguard). |

Runtime-writable parameters are under `/sys/module/wireguard/parameters/`. Channel counts follow the CPU count and are not configurable.

## Interoperability With Stock Peers

The wire format and handshake are unchanged, and the stock `wg` tool configures this module. Stock peers interoperate with these notes:

- A stock peer sends from one UDP port, so one CPU at a time decrypts its traffic here (see [RX Channels](#rx-channels)); TX channels toward it
  still spread its inner flows over CPUs.
- Data from this module's extra source ports would make a stock peer follow the last port it heard from and reorder flows. The fallback described in the
  source-port section detects such peers and sends all their data from the listen port.
- Limits are sized for receivers running this module (131,008-packet replay window). A stock receiver's 8,128-packet window can drop packets under heavy
  multi-flow reordering, which TCP recovers from by retransmitting.

## Timer Coalescing

Stock WireGuard calls `mod_timer()`/`timer_delete()` on several peer timers for every packet sent or received. This module instead records the packet time and an
event bit without locking, and applies all pending timer updates for a peer in one batch, at most once every 250 ms (`TIMER_COALESCE_MS`).

- Deadlines are computed from the time of the newest packet in the batch, not from when the batch runs, so a timer is armed at most 250 ms later than in stock
  WireGuard.
- A pending keepalive or new-handshake timer is never pushed back, as in stock. Under one-way traffic the sender still starts a recovery handshake after 15 s
  without a reply, and the receiver still sends a keepalive 10 s after the first unanswered data packet.
- Cancellations can be applied up to 250 ms late, so every expiry callback rechecks the recorded timestamps before sending and skips keepalives or handshakes that
  newer traffic has made unnecessary.
- Persistent keepalive is measured from the last authenticated packet sent or received. If it expires before a pending batch is applied, the callback re-arms
  it to the correct deadline instead of sending.

## Testing

Test scripts (kernel <-> kernel and kernel <-> wireguard-go matrices, remote-peer throughput and timer tests, a same-host forwarding/Mpps benchmark, and a
TCP data-integrity harness) are in [tools/](tools/README.md).
