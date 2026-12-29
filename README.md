# wireguard-dkms

This repository contains the out-of-tree WireGuard kernel module source and
the metadata required to install it through DKMS.

## Changes From Stock WireGuard

The wire format, handshake and netlink API are unchanged: the stock `wg` tool configures this module, and stock kernel and wireguard-go peers interoperate.

- Routing: IPv6 transmit peer lookup follows the route's gateway/nexthop, and an optional per-peer `allowedroutes` receive policy filters decrypted
  packets ([Routing Behavior](#routing-behavior), [Allowedroutes](#allowedroutes)).
- Multicore throughput for a single peer; stock WireGuard decrypts a peer's traffic arriving on one RSS queue and sends it through one serial worker:
  - [Per-flow UDP source ports](#per-flow-udp-source-ports): each inner flow uses its own outer source port, so the receiver's RSS and ECMP spread one peer's
    traffic over queues and paths, with per-flow order kept.
  - [Flow-sharded RX](#flow-sharded-rx): up to 16 RX NAPI shards per peer; one flow cannot hold back another, and replay checks are batched.
  - [Flow-sharded TX](#flow-sharded-tx): up to 16 TX shards per peer, with encryption spread over CPUs by load and only nonce/order assignment under the
    peer's lock.
  - Per-CPU crypto rings that keep work on awake CPUs instead of waking a different CPU per packet.
  - [Larger replay window](#replay-window-memory): 131,008 packets instead of 8,128, so parallel decryption and multipath reordering are not dropped as
    replays.
  - [Larger, packet-counted queues](#queue-limits-and-memory) instead of the stock 1,024-packet per-peer queues, which overflowed silently under load.
  - [Timer coalescing](#timer-coalescing): per-packet timer updates batched to at most one every 250 ms per peer.

Measured on one peer over a 10 GbE link (16-vCPU VMware VM ↔ 32-CPU host, tunnel MTU 1420, iperf3 TCP over IPv6, 10 s runs). "Before" is the fork without
the multicore changes:

| Direction             | Streams | Before                         | Now                     |
|-----------------------|---------|--------------------------------|-------------------------|
| VM → host             | 4       | 4.4–4.6 Gbit/s, 150k–175k retr | 8.0–8.1 Gbit/s, 0 retr  |
| host → VM             | 4       | 1.8 Gbit/s, 185k retr          | 7.3–7.7 Gbit/s          |
| both                  | 8 / 16  | —                              | 8.7 Gbit/s (line rate)  |
| both                  | 1       | —                              | 2.9–3.2 Gbit/s          |

8.7 Gbit/s is the most TCP can carry through the tunnel on 10 GbE at MTU 1420; plain TCP without the tunnel reaches 9.3 Gbit/s on the same link. The
remaining host → VM retransmits at 8+ streams come from receive-ring overruns of the VM's NIC, not from the tunnel. A single stream is bound by its
in-order path: one flow always maps to one TX shard and one RX shard.

## DKMS install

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

- Outbound peer selection still uses AllowedIPs, but IPv6 transmit lookup now tries the route's gateway or nexthop first and falls back to the packet destination when no peer matches the routed nexthop.
- Inbound packet processing can now apply an ordered per-peer `allowedroutes` policy after decryption.

This phase is intended to allow routed IPv6 traffic through when the kernel has already resolved a gateway or nexthop that belongs to a peer. If the route was chosen from ECMP or a nexthop group, WireGuard follows the concrete member already selected for that packet instead of trying to reason about the whole group.

## Allowedroutes

`allowedroutes` is a receive-only policy mechanism.

- `allowedips` still controls transmit peer selection.
- `allowedroutes` evaluates decrypted packets against ordered `(source CIDR, destination CIDR, action)` rules on the receiving peer.
- The first matching rule wins.
- Supported actions are `allow` and `deny`.
- If a peer has no configured `allowedroutes`, receive behavior defaults to allow-all.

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
peer as roaming and sends all its data from the listen port, for the lifetime
of the peer.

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

Each active RX shard queues at most 16,384 decrypted-or-pending packets; a full shard drops (counted in `rx_dropped`) while other shards keep accepting.
The replay bitmap stays a single window per keypair: the outer UDP port that selects a shard is not authenticated, so per-shard windows would allow replays.

## Flow-sharded TX

Stock WireGuard sends each peer's packets through one serial worker. This module splits a peer's transmit path into TX shards, so different inner flows are
encrypted and sent in parallel while each flow keeps its order.

- The shard count is the largest power of two not above min(16, online CPUs) at peer creation. The inner flow hash selects the shard.
- Each shard picks encryption CPUs with its own cursor, which starts at the shard's CPU and moves on only when the current CPU falls behind. Light load
  stays on a few busy CPUs instead of waking idle ones (deep C-state exits cost up to about 100 µs each); heavy load still fans out to more CPUs.
  The sending CPU is not preferred: it is often the application's thread, and encrypting there takes CPU time from the sender.
- Only nonce and order assignment run under the peer's TX lock; handing jobs to encryption workers happens after it is released, so concurrent senders
  to one peer do not serialize on worker wakeups.
- Each shard stages up to 1,024 packets while no session key is available; the oldest are dropped first.
- Nonces are reserved in one contiguous range per staged batch. A peer keeps at most 120,000 packets between its oldest unsent and newest assigned nonce,
  so shards running at different speeds cannot push a receiver running this module outside its replay window.

## Queue Limits and Memory

| Queue | Limit | Notes |
|-------|-------|-------|
| TX staging | 1,024 packets per TX shard | Oldest dropped first |
| TX crypto/send | 65,536 packets per peer, shared by its TX shards | Counted per packet; released when the shard dequeues |
| TX in-flight nonces | 120,000 per peer | Keeps nonce spread within the receiver's replay window |
| RX per shard | 16,384 packets per active shard | Up to 262,144 per peer at 16 shards (roughly 590 MiB of skbs in the worst case) |
| Device crypto rings | 2,097,152 slots per direction, split across online CPUs | About 16 MiB of pointers per direction per interface on 64-bit, allocated at creation |

Queue limits count packets, not bytes; skb memory is allocated only as packets are queued.

## Module Parameters

`src_ports` (default 64) is the only module parameter; see the source-port section above. Shard counts follow the online CPU count and are not configurable.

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
