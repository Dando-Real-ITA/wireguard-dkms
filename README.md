# wireguard-dkms

This repository contains the out-of-tree WireGuard kernel module source and
the metadata required to install it through DKMS.

## Changes From Stock WireGuard

The wire format, handshake and netlink API are unchanged: the stock `wg` tool configures this module, and stock kernel and wireguard-go peers interoperate.

- Routing: IPv4/IPv6 transmit peer lookup follows the route's gateway/nexthop, and an optional per-peer `allowedroutes` receive policy filters decrypted
  packets ([Routing Behavior](#routing-behavior), [Allowedroutes](#allowedroutes)).
- Multicore throughput for a single peer; stock WireGuard decrypts a peer's traffic arriving on one RSS queue and sends it through one serial worker:
  - [Per-flow UDP source ports](#per-flow-udp-source-ports): each inner flow uses its own outer source port, so the receiver's RSS and ECMP spread one peer's
    traffic over queues and paths, with per-flow order kept.
  - [Flow-sharded RX](#flow-sharded-rx): up to 16 RX NAPI shards per peer; one flow cannot hold back another, and replay checks are batched.
  - [Flow-sharded TX](#flow-sharded-tx): up to 16 TX shards per peer, with encryption spread over CPUs by load; no per-peer TX lock, only a per-shard one
    for nonce and order assignment. Order is kept per inner flow, not per shard: a packet still being encrypted holds back only its own flow.
  - Per-CPU crypto rings that keep work on awake CPUs instead of waking a different CPU per packet.
  - [Larger replay window](#replay-window-memory): 131,008 packets instead of 8,128, so parallel decryption and multipath reordering are not dropped as
    replays.
  - [Larger, packet-counted queues](#queue-limits-and-memory) instead of the stock 1,024-packet per-peer queues, which overflowed silently under load.
  - [Timer coalescing](#timer-coalescing): per-packet timer updates batched to at most one every 250 ms per peer.

Measured on one peer over a 10 GbE link (16-vCPU VMware VM ↔ 32-CPU host, both running 1.2.5, tunnel MTU 1420, iperf3 over IPv6, 10 s runs).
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
the tunnel. A single stream is bound by its in-order path: one flow always maps to one TX shard and one RX shard.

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

Requires Linux 7.0 or later: the sources follow the in-tree driver of 7.0 and use its kernel APIs without compatibility shims. `dkms.conf` sets
`BUILD_EXCLUSIVE_KERNEL_MIN`, so DKMS skips older kernels instead of failing the build.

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

## Allowedroutes

`allowedroutes` is a receive-only policy mechanism.

- `allowedips` still controls transmit peer selection.
- `allowedroutes` evaluates decrypted packets against ordered `(source CIDR, destination CIDR, action)` rules on the receiving peer.
- The first matching rule wins.
- Supported actions are `allow` and `deny`.
- If a peer has no configured `allowedroutes`, receive behavior defaults to allow-all.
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
IPv6 data packets also carry an outer flow label derived from the inner flow
hash.

Authenticated handshakes update the peer endpoint port. Authenticated data can
update a roaming peer's source IP, but does not change the endpoint port when
the IP is unchanged. Therefore, a same-IP NAT port rebind is learned at the
next handshake rather than from data packets.

## Flow-sharded RX

Each peer starts with one RX NAPI queue. When it sees a second distinct outer
flow hash, the module prepares up to 16 RX shards (bounded by the online CPU
count) in the background. Traffic stays on the original queue until it drains,
so packets from a flow are not split during activation. Once active, the outer
skb hash selects the shard; stock peers that send from one outer port continue
to use one shard.

Within a shard, a decrypted packet may pass an undecrypted packet from another
flow, but not an earlier packet with the same outer flow hash. Shards validate
against the stock replay bitmap concurrently; it is exact in any order, so a
fresh packet is never held back or dropped because of an older pending one. A
packet that other shards leave more than a full window behind is rejected as
too old, exactly as if it had arrived that late, and counted in `rx_dropped`.
Ready packets using the same keypair are replay-checked in bounded groups, so
normal batches amortize replay-counter lock acquisition across packets while
retaining individual accept/reject decisions.

Decryption prefers the CPU that received the packet while its crypto ring keeps emptying. A ring that keeps emptying does not show that the CPU has
time to spare: a NAPI CPU can be 95% busy and still keep up. So when a CPU's busy time reaches `busy_spread_pct`, it hands off one more eighth of its
own jobs every 2 ms, and takes them back as its busy time drops 15 points below the threshold.

Each active RX shard queues at most 16,384 decrypted-or-pending packets; a full shard drops (counted in `rx_dropped`) while other shards keep accepting.
The replay bitmap stays a single window per keypair: the outer UDP port that selects a shard is not authenticated, so per-shard windows would allow replays.

## Flow-sharded TX

Stock WireGuard sends each peer's packets through one serial worker. This module splits a peer's transmit path into TX shards, so different inner flows are
encrypted and sent in parallel while each flow keeps its order.

- The shard count is the largest power of two not above min(16, online CPUs) at peer creation. The inner flow hash selects the shard.
- Each shard picks encryption CPUs with its own cursor, which starts at the shard's CPU and moves on only when the current CPU falls behind. Light load
  stays on a few busy CPUs instead of waking idle ones (deep C-state exits cost up to about 100 µs each); heavy load still fans out to more CPUs.
  The sending CPU is not preferred: it is often the application's thread, and encrypting there takes CPU time from the sender.
- When the cursor moves on, it skips CPUs whose busy time is at or above `busy_spread_pct` (sampled every 2 ms from the kernel's idle accounting), if
  an unsaturated CPU exists; the same applies on RX. A CPU whose ring keeps emptying is not left just for being busy: on TX that busy time is mostly
  its own encryption, and leaving early spread jobs over idle CPUs and cost up to 20% at 8 streams.
- Each shard's in-order send worker runs on a fixed CPU, spread across shards and peers. It is not moved off busy CPUs: a moved worker kept landing
  on CPUs running encryption and waited about 1 ms for its turn, which cost about 40% at 8 streams.
- There is no per-peer TX lock. Each shard has its own lock around taking its staged packets, reserving their nonces (one atomic per batch on the
  session's counter) and queueing them for in-order sending; handing jobs to encryption workers happens after it is released. Senders of different
  shards never wait on each other, and nonces stay ascending within each shard.
- Order is kept per inner flow, not per shard. Several flows can share a shard; while the oldest job of a shard is still being encrypted, the shard's
  sender looks up to 64 jobs further and sends the encrypted ones whose flows no earlier unsent job shares. Each job carries a 32-bit mask of its
  flows' hashes; a collision only makes a job wait as before, never reorders a flow.
- Experimental, off by default: `tx_hol_timeout_us` gives up per-flow order. Other flows are already not held back (previous point), so the timeout only
  affects the stalled job's own flow: once the job has been encrypting for longer than this, that flow's later packets go out first and it follows when
  done. Nothing is dropped, but the flow is reordered; TCP tolerates that up to about a quarter of the RTT (RACK), while other protocols may not.
  Normal queueing under load already waits several milliseconds (see `tx_stats`), so values below tens of milliseconds reorder ordinary traffic, not
  just stalls; 20000 is a stalled-vCPU safeguard. The timeout is checked in whole jiffies (rounded down) to avoid a clock read per packet, so any
  value below one jiffy (1000 µs at HZ=1000) sends in encryption-completion order; that is how 1 is used with `rx_unordered` for the unordered variant.
- Each shard stages up to 1,024 packets while no session key is available; the oldest are dropped first.
- A packet whose nonce is more than 120,000 behind the newest reserved nonce when its shard sends it is dropped, since a receiver running this module
  would reject it as outside the replay window. A stalled shard (e.g. its CPU preempted) therefore loses only its own stale packets; other shards keep
  sending.

## Queue Limits and Memory

| Queue | Limit | Notes |
|-------|-------|-------|
| TX staging | 1,024 packets per TX shard | Oldest dropped first |
| TX crypto/send | 65,536 packets per peer, shared by its TX shards | Counted per packet; released when the shard dequeues |
| TX nonce distance | 120,000 per peer | Older packets are dropped at send; keeps nonces within the receiver's replay window |
| RX per shard | 16,384 packets per active shard | Up to 262,144 per peer at 16 shards (roughly 590 MiB of skbs in the worst case) |
| Device crypto rings | 2,097,152 slots per direction, split across online CPUs | About 16 MiB of pointers per direction per interface on 64-bit, allocated at creation |

Queue limits count packets, not bytes; skb memory is allocated only as packets are queued.

## Module Parameters

| Parameter | Default | Meaning |
|-----------|---------|---------|
| `src_ports` | 64 | Outer UDP source ports per peer; see [Per-Flow UDP Source Ports](#per-flow-udp-source-ports). |
| `tx_hol_timeout_us` | 0 | Experimental, breaks per-flow order: microseconds after which a TX job still encrypting stops holding back its own flow's later packets; 0 keeps per-flow order. See [Flow-sharded TX](#flow-sharded-tx). |
| `rx_unordered` | N | Experimental: RX delivers each packet as soon as it is decrypted instead of in per-flow order. With `tx_hol_timeout_us=1` this removes ordering in both directions; locally it gave no throughput gain and about 9× the TCP retransmits. |
| `busy_spread_pct` | 90 | CPU busy % at which RX hands off part of the receiving CPU's decryption, and crypto cursors moving on skip that CPU; 0 uses queue depth only. |
| `cpu_busy` | read-only | Last sampled busy % per online CPU, as used by `busy_spread_pct`. |
| `tx_stats_enable` | N | Count TX shard jobs, cross-flow bypasses, held jobs, timeout skips and the enqueue-to-send wait. Costs a clock read per job at enqueue. |
| `tx_stats` | read-only | `jobs N bypassed N held N skipped N wait_us_log2 <21 counts>`; bucket i counts waits below 2^i µs. The send side reads the clock at most once per jiffy, so waits are approximate below 1 ms. |

Runtime-writable parameters are under `/sys/module/wireguard/parameters/`. Shard counts follow the online CPU count and are not configurable.

## Interoperability With Stock Peers

The wire format, handshake, and netlink API are unchanged, and the stock `wg` tool configures this module. Stock peers interoperate with these notes:

- A stock peer sends from one UDP port, so its traffic uses a single RX shard here; transmit sharding toward it still applies.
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

Test scripts (kernel <-> kernel and kernel <-> wireguard-go matrices, remote-peer throughput and timer tests, and a TCP data-integrity harness) are in
[tools/](tools/README.md).
