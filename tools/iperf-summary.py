#!/usr/bin/env python3
# Summarize one iperf3 --json result: label, Gbit/s sent/received, retransmits, CPU host/remote.
import json, sys

label = sys.argv[1]
raw = sys.stdin.read()
try:
    # iperf3 may print warnings (e.g. UDP block size > TCP MSS) before the JSON.
    d = json.loads(raw[raw.index("{"):])
except ValueError:
    print(f"{label:<34} invalid json"); sys.exit()
if "error" in d:
    print(f"{label:<34} error: {d['error']}"); sys.exit()
e = d["end"]
if d["start"]["test_start"]["protocol"] == "UDP":
    s = e.get("sum_sent", e.get("sum", {})); r = e.get("sum_received", e.get("sum", {}))
    c = e.get("cpu_utilization_percent", {})
    print(f"{label:<34} sent {s.get('bits_per_second', 0)/1e9:5.2f}  recv {r.get('bits_per_second', 0)/1e9:5.2f} Gbit/s  "
          f"lost {r.get('lost_packets', 0):>8}/{r.get('packets', 0):<8} ({r.get('lost_percent', 0):5.2f}%)  "
          f"cpu local {c.get('host_total', 0):5.1f}% remote {c.get('remote_total', 0):5.1f}%")
    sys.exit()
s, r, c = e["sum_sent"], e["sum_received"], e.get("cpu_utilization_percent", {})
print(f"{label:<34} sent {s['bits_per_second']/1e9:5.2f}  recv {r['bits_per_second']/1e9:5.2f} Gbit/s  "
      f"retr {s.get('retransmits', 0):>7}  cpu local {c.get('host_total', 0):5.1f}% remote {c.get('remote_total', 0):5.1f}%")
