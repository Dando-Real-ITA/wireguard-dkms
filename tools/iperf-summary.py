#!/usr/bin/env python3
# Summarize one iperf3 --json result: label, Gbit/s sent/received, retransmits, CPU host/remote.
import json, sys

label = sys.argv[1]
raw = sys.stdin.read()
try:
    # iperf3 may print warnings (e.g. UDP block size > TCP MSS) before the JSON.
    d = json.loads(raw[raw.index("{"):])
except ValueError:
    sys.exit(f"{label:<34} invalid json")
if "error" in d:
    sys.exit(f"{label:<34} error: {d['error']}")
e = d["end"]
if d["start"]["test_start"]["protocol"] == "UDP":
    s = e.get("sum_sent")
    r = e.get("sum_received") or e["sum"]
    sent = f"{s['bits_per_second']/1e9:5.2f}" if s else "  n/a"
    c = e.get("cpu_utilization_percent", {})
    print(f"{label:<34} sent {sent}  recv {r['bits_per_second']/1e9:5.2f} Gbit/s  "
          f"lost {r.get('lost_packets', 0):>8}/{r.get('packets', 0):<8} ({r.get('lost_percent', 0):5.2f}%)  "
          f"cpu local {c.get('host_total', 0):5.1f}% remote {c.get('remote_total', 0):5.1f}%")
    sys.exit()
s, r, c = e["sum_sent"], e["sum_received"], e.get("cpu_utilization_percent", {})
print(f"{label:<34} sent {s['bits_per_second']/1e9:5.2f}  recv {r['bits_per_second']/1e9:5.2f} Gbit/s  "
      f"retr {s.get('retransmits', 0):>7}  cpu local {c.get('host_total', 0):5.1f}% remote {c.get('remote_total', 0):5.1f}%")
