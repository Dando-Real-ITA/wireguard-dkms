// SPDX-License-Identifier: GPL-2.0
/* tc egress on fwd-bench's outer veths: drops the hash WireGuard carries over
 * from the inner packet, so the receiver (and RPS) hash the outer UDP 4-tuple,
 * as a NIC's RSS does.
 */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>

SEC("tc")
int outer_hash(struct __sk_buff *skb)
{
	bpf_set_hash_invalid(skb);
	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
