# Test tools

Scripts used to validate this module: functional matrices on one host (network namespaces + veth), and throughput / timer / integrity tests against a
remote test peer over a real network. None of them are needed to build or install the module.

All scripts that load a module refuse to run if `wireguard` is already loaded, and unload it again on exit. `<ko>` is either a path to a built
`wireguard.ko` (its dependencies `udp_tunnel ip6_udp_tunnel libcurve25519` are loaded with `modprobe`) or `intree`, which runs `modprobe wireguard`
(the installed DKMS module, or the distribution one).

## Setup

```sh
cp tools/site.conf.example tools/site.conf    # gitignored; edit for your hosts and tool paths
(cd tools/integrity && go build -o wg-integrity)
```

`site.conf` is plain shell. `WG` / `WGGO` point to the stock `wg` tool and `wireguard-go` (default: from `PATH`). The remote settings are only needed by
the remote tests.

Requirements: `iproute2`, `iperf3`, `tcpdump`, `python3`, `ping`; `tc` (netem) for the reorder/dup stages; `netperf` for the latency stage; `nft` and `socat` for `timer-test.sh`;
Go ≥ 1.22 for the integrity harness.

## Single host, no network needed (run as root)

| Script | What it tests |
|---|---|
| `kk-test.sh <ko> <stage...>` | Kernel ↔ kernel, both peers running `<ko>` in netns `wgA`/`wgB`. Stages: `basic ports multiflow reorder dup roam rekey churn lifecycle integrity integrity6 integrity-reorder integrity-dup latency pps peers`. See the header for env options (`IT_*`, `DYNDBG`, `PCAP`, `DELAY`, `PEERS_N`, `PEERS_ACTIVE`, `PPS_STREAMS`, `BUSY_SPREAD_PCT`, `RTO_MIN`; `TX_STATS=1` prints `tx_stats` after each stage). |
| `interop.sh <ko> <stage...>` | Kernel ↔ unmodified `wireguard-go`. Stages: `basic ports rebind reorder dup rekey churn`. |
| `fwd-bench.sh <ko\|intree\|loaded> [plain] [wg] [perf]` | Forwarding packet rate, as in the toonk.io WireGuard DPDK article: pktgen in netns `pfG` → `pfA` (encrypt) → `pfB` (decrypt) → sink `pfS`, with 64 B and 1434 B frames at 1–16 generator threads, then iperf3 TCP P1/P8 on the same path. `plain` routes the same path without WireGuard. Reports sent/delivered Mpps, CPUs busy, hottest CPUs and wg drops; `perf` adds a profile split (crypto, wg queueing, stack, locks, scheduling) per case. `loaded` uses the loaded module as is (for remote runs: `ssh host 'sudo bash -s loaded wg perf' < tools/fwd-bench.sh`). Env `DUR`, `ONLY` (regex on case labels), `PERFG=1`, `BUSY_SPREAD_PCT`. Needs `pktgen`, `perf` for profiles. |

Both scripts refuse existing test namespaces and stop only their own test processes. A nonzero exit means setup, a test or cleanup failed.
Throughput and loss are measurements, not pass/fail thresholds. Both peers share the host's CPUs, so these numbers are not a physical-link benchmark.

Example: `sudo tools/kk-test.sh intree basic multiflow integrity`

## Remote test peer

The remote host runs the module to test as its loaded `wireguard` and needs passwordless `sudo`, `wg` and `iperf3`. `peer-remote.sh` is piped over ssh
with `site.conf` prepended, so nothing is installed there. It creates `wgtest0` on `TEST_PORT` in the remote's main namespace and a key at
`/etc/wireguard/wgtest0.key`, refuses to run if any of them already exist, and never touches other interfaces. Locally, `peer-local.sh` loads `<ko>`
and puts `wgtest0` in netns `wgtest`; its UDP socket stays in the main namespace, so traffic uses the real NIC.

| Script | What it does |
|---|---|
| `peer-remote.sh preflight\|setup\|status\|teardown` | Remote side of the test tunnel (normally driven through `lib.sh`). |
| `peer-local.sh keygen\|setup\|test\|iperf\|teardown` | Local side of the test tunnel. Run as root. |
| `ab.sh <label>=<ko> ...` | iperf3 A/B of several local modules against the remote (`DIRS`, `REPS`, `T`, `P`, `EXTRA`). Normal user (uses `sudo -A`). |
| `rx-profile.sh <ko> [streams...]` | Remote → local TCP (`iperf3 -R`) per stream count, with local NIC per-queue/softnet/softirq counters, mpstat, nstat and `ss` on both ends, local `perf record -a -g` (kept in `OUT`) and a remote perf summary. `T` ≥ 14, `PERF=` / `RPERF=` skip perf. Normal user. |
| `flow-profile.sh <ko> [tcp tcp-r udp udp-r]` | Single-flow limit: one iperf3 stream each way (`-r`: remote → local), with `perf record -a` and mpstat on both ends. Splits samples into crypto, outer xmit/rx, WireGuard queueing, inner stack, locks, scheduling and idle, for all CPUs and the two busiest. Env `T`, `P`, `UDP_LEN`, `UDP_RATE` (default: total capped at `UDP_WIRE_MBIT`=9500 Mbit/s on the wire, see `udp_rate` in `lib.sh`), `OUT`, `TOP`, `BUSY_SPREAD_PCT` (local module). Normal user. |
| `timer-test.sh` | Keepalive / handshake-retry / persistent-keepalive timing, read from a capture of outer packets on `LOCAL_IFACE`. |
| `pair-peer.sh keygen\|setup\|teardown` | Test link between two remote hosts (netns `wgpair`, `fd00:77::/64`), run on each over ssh. |
| `iperf-summary.py <label>` | One-line summary of an `iperf3 --json` result on stdin. |
| `lib.sh` | Shared helpers: `remote_peer`, `tunnel_up <ko>`, `tunnel_down`, `$X` (run in the local netns), `$RWG` (remote tunnel address). |

To check the remote first: `. tools/lib.sh; remote_peer preflight`

## Integrity harness (`integrity/`)

`wg-integrity` is a full-duplex TCP echo test. The client keeps a ring buffer (default 1 GiB) of deterministic data per stream, prefills 100 MiB, sends
as fast as possible in 1300-byte writes, and checks every byte the server echoes back; matched data is released from the ring. Data is AES-128-CTR
keystream keyed by seed and stream id, so a mismatch reports which stream and offset the received bytes actually came from.

```sh
wg-integrity -server -listen '[addr]:7000' -conns 8
wg-integrity -connect '[addr]:7000' -streams 8 -duration 60s    # exits non-zero and prints "INTEGRITY: FAIL" on any mismatch
```

Run `wg-integrity -h` for all flags. `-corrupt N` on the server flips one byte at offset N, to check that the client detects it.
