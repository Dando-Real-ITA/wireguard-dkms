// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Gaspare Iengo <gaspare@katapy.com>. All Rights Reserved.
 */

#ifdef DEBUG

#include <linux/skbuff.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>

static __init struct wg_peer *init_allowedroutes_peer(void)
{
	struct wg_peer *peer = kzalloc(sizeof(*peer), GFP_KERNEL);

	if (!peer)
		return NULL;
	INIT_LIST_HEAD(&peer->allowedroutes_list);
	return peer;
}

static __init struct sk_buff *init_skb4(__be32 saddr, __be32 daddr)
{
	struct sk_buff *skb = alloc_skb(sizeof(struct iphdr), GFP_KERNEL);
	struct iphdr *hdr;

	if (!skb)
		return NULL;
	skb->protocol = htons(ETH_P_IP);
	skb_reset_network_header(skb);
	hdr = skb_put_zero(skb, sizeof(*hdr));
	hdr->saddr = saddr;
	hdr->daddr = daddr;
	return skb;
}

static __init struct sk_buff *init_skb6(const struct in6_addr *saddr,
					const struct in6_addr *daddr)
{
	struct sk_buff *skb = alloc_skb(sizeof(struct ipv6hdr), GFP_KERNEL);
	struct ipv6hdr *hdr;

	if (!skb)
		return NULL;
	skb->protocol = htons(ETH_P_IPV6);
	skb_reset_network_header(skb);
	hdr = skb_put_zero(skb, sizeof(*hdr));
	hdr->saddr = *saddr;
	hdr->daddr = *daddr;
	return skb;
}

static __init struct sk_buff *init_icmp4(__be32 saddr, __be32 daddr, u8 type,
					  __be32 quoted_saddr, __be32 quoted_daddr)
{
	struct sk_buff *skb = init_skb4(saddr, daddr);
	struct icmphdr *icmp;
	struct iphdr *quoted;

	if (!skb)
		return NULL;
	if (pskb_expand_head(skb, 0, sizeof(*icmp) + sizeof(*quoted), GFP_KERNEL)) {
		kfree_skb(skb);
		return NULL;
	}
	ip_hdr(skb)->version = 4;
	ip_hdr(skb)->ihl = 5;
	ip_hdr(skb)->protocol = IPPROTO_ICMP;
	icmp = skb_put_zero(skb, sizeof(*icmp));
	icmp->type = type;
	quoted = skb_put_zero(skb, sizeof(*quoted));
	quoted->version = 4;
	quoted->ihl = 5;
	quoted->saddr = quoted_saddr;
	quoted->daddr = quoted_daddr;
	return skb;
}

static __init struct sk_buff *init_icmp6(const struct in6_addr *saddr,
					  const struct in6_addr *daddr, u8 type,
					  const struct in6_addr *quoted_saddr,
					  const struct in6_addr *quoted_daddr)
{
	struct sk_buff *skb = init_skb6(saddr, daddr);
	struct icmp6hdr *icmp;
	struct ipv6hdr *quoted;

	if (!skb)
		return NULL;
	if (pskb_expand_head(skb, 0, sizeof(*icmp) + sizeof(*quoted), GFP_KERNEL)) {
		kfree_skb(skb);
		return NULL;
	}
	ipv6_hdr(skb)->version = 6;
	ipv6_hdr(skb)->nexthdr = IPPROTO_ICMPV6;
	icmp = skb_put_zero(skb, sizeof(*icmp));
	icmp->icmp6_type = type;
	quoted = skb_put_zero(skb, sizeof(*quoted));
	quoted->version = 6;
	quoted->saddr = *quoted_saddr;
	quoted->daddr = *quoted_daddr;
	return skb;
}

static __init bool expect_check(struct wg_peer *peer, struct sk_buff *skb,
				bool expected, const char *name)
{
	bool ok = skb && wg_allowedroutes_check(peer, skb) == expected;

	if (!ok)
		pr_err("allowedroutes self-test %s: FAIL\n", name);
	kfree_skb(skb);
	return ok;
}

static __init bool replacement_test(struct allowedroutes *table, struct wg_peer *peer,
				    struct sk_buff *skb, struct mutex *lock)
{
	const struct in_addr any = { };
	const struct in_addr src = { .s_addr = ip_hdr(skb)->saddr };
	const struct in_addr dst = { .s_addr = ip_hdr(skb)->daddr };
	struct allowedroute *first;
	LIST_HEAD(staged);
	bool old_allowed;

	if (wg_allowedroutes_insert_v4(table, peer, &any, 32, &any, 32,
				       WG_ALLOWEDROUTE_ACTION_DENY, lock) ||
	    wg_allowedroutes_insert_v4(table, peer, &src, 32, &dst, 32,
				       WG_ALLOWEDROUTE_ACTION_ALLOW, lock) ||
	    wg_allowedroutes_stage(&staged, AF_INET, &any, 0, &any, 0,
				   WG_ALLOWEDROUTE_ACTION_ALLOW, false) ||
	    wg_allowedroutes_stage(&staged, AF_INET, &src, 32, &dst, 32,
				   WG_ALLOWEDROUTE_ACTION_DENY, false) ||
	    wg_allowedroutes_stage(&staged, AF_INET, &any, 0, &any, 0,
				   WG_ALLOWEDROUTE_ACTION_ALLOW, true) ||
	    wg_allowedroutes_stage(&staged, AF_INET, &any, 0, &any, 0,
				   WG_ALLOWEDROUTE_ACTION_ALLOW, false)) {
		wg_allowedroutes_discard(&staged);
		return false;
	}

	/* A reader already on the old chain must still reach its second rule. */
	rcu_read_lock_bh();
	first = list_first_or_null_rcu(&peer->allowedroutes_list,
				       struct allowedroute, peer_list);
	wg_allowedroutes_replace(table, peer, &staged, lock);
	old_allowed = first && check_rules(peer, first, skb);
	rcu_read_unlock_bh();
	if (!old_allowed || wg_allowedroutes_check(peer, skb))
		return false;

	wg_allowedroutes_replace(table, peer, &staged, lock);
	return wg_allowedroutes_check(peer, skb);
}

/* Local host L sent to remote workload R behind the peer; router X on the
 * inner path returns an error. Only the R -> L direction is allowed.
 */
static __init bool wg_allowedroutes_icmp_selftest(struct allowedroutes *table,
						  struct wg_peer *peer,
						  struct mutex *lock)
{
	__be32 l4 = htonl(0x0a000001), r4 = htonl(0xc0a80001);
	__be32 x4 = htonl(0xac100001), z4 = htonl(0xc0a90001);
	struct in_addr r4_net = { .s_addr = htonl(0xc0a80000) };
	struct in_addr l4_net = { .s_addr = htonl(0x0a000000) };
	struct in6_addr l6 = { }, r6 = { }, x6 = { }, z6 = { };
	struct in6_addr r6_net, l6_net;

	l6.s6_addr32[0] = htonl(0x20010db8);
	l6.s6_addr32[3] = htonl(1);
	r6.s6_addr32[0] = htonl(0x20010db9);
	r6.s6_addr32[3] = htonl(1);
	x6.s6_addr32[0] = htonl(0x20010dba);
	x6.s6_addr32[3] = htonl(1);
	z6.s6_addr32[0] = htonl(0x20010dbb);
	z6.s6_addr32[3] = htonl(1);
	r6_net = r6;
	r6_net.s6_addr32[3] = 0;
	l6_net = l6;
	l6_net.s6_addr32[3] = 0;

	if (wg_allowedroutes_insert_v4(table, peer, &r4_net, 24, &l4_net, 24,
				       WG_ALLOWEDROUTE_ACTION_ALLOW, lock) ||
	    wg_allowedroutes_insert_v6(table, peer, &r6_net, 64, &l6_net, 64,
				       WG_ALLOWEDROUTE_ACTION_ALLOW, lock)) {
		pr_err("allowedroutes self-test insert icmp rules: FAIL\n");
		return false;
	}
	return expect_check(peer, init_icmp4(x4, l4, ICMP_DEST_UNREACH, l4, r4),
			    true, "icmp4 error of allowed flow") &&
	       expect_check(peer, init_icmp4(x4, l4, ICMP_DEST_UNREACH, l4, z4),
			    false, "icmp4 error of other flow") &&
	       expect_check(peer, init_icmp4(x4, l4, ICMP_ECHO, l4, r4),
			    false, "icmp4 echo") &&
	       expect_check(peer, init_icmp4(x4, z4, ICMP_TIME_EXCEEDED, l4, r4),
			    false, "icmp4 quoted source mismatch") &&
	       expect_check(peer, init_icmp6(&x6, &l6, ICMPV6_PKT_TOOBIG, &l6, &r6),
			    true, "icmp6 packet too big of allowed flow") &&
	       expect_check(peer, init_icmp6(&x6, &l6, ICMPV6_PKT_TOOBIG, &l6, &z6),
			    false, "icmp6 error of other flow") &&
	       expect_check(peer, init_icmp6(&x6, &l6, ICMPV6_ECHO_REQUEST, &l6, &r6),
			    false, "icmp6 echo") &&
	       expect_check(peer, init_icmp6(&x6, &z6, ICMPV6_DEST_UNREACH, &l6, &r6),
			    false, "icmp6 quoted source mismatch");
}

bool __init wg_allowedroutes_selftest(void)
{
	struct allowedroutes table;
	struct wg_peer *peer = init_allowedroutes_peer();
	struct sk_buff *skb4 = NULL, *skb6 = NULL;
	DEFINE_MUTEX(lock);
	struct in_addr src4 = { .s_addr = htonl(0x0a000001) };
	struct in_addr dst4 = { .s_addr = htonl(0xc0a80001) };
	struct in_addr src4_subnet = { .s_addr = htonl(0x0a000000) };
	struct in_addr dst4_subnet = { .s_addr = htonl(0xc0a80000) };
	struct in6_addr src6 = IN6ADDR_LOOPBACK_INIT;
	struct in6_addr dst6 = IN6ADDR_LOOPBACK_INIT;
	struct in6_addr src6_subnet = IN6ADDR_LOOPBACK_INIT;
	struct in6_addr dst6_subnet = IN6ADDR_LOOPBACK_INIT;
	struct allowedroute *first_rule;
	u8 action, src_cidr, dst_cidr, src_buf[16], dst_buf[16];
	int src_family, dst_family;
	bool success = false;

	if (!peer) {
		pr_err("allowedroutes self-test malloc: FAIL\n");
		return false;
	}

	wg_allowedroutes_init(&table);
	mutex_init(&lock);
	mutex_lock(&lock);

	skb4 = init_skb4(src4.s_addr, dst4.s_addr);
	if (!skb4)
		goto out;
	if (!wg_allowedroutes_check(peer, skb4)) {
		pr_err("allowedroutes self-test default allow ipv4: FAIL\n");
		goto out;
	}

	if (wg_allowedroutes_insert_v4(&table, peer, &src4_subnet, 24,
				      &dst4_subnet, 24,
				      WG_ALLOWEDROUTE_ACTION_DENY, &lock)) {
		pr_err("allowedroutes self-test insert deny ipv4: FAIL\n");
		goto out;
	}
	if (wg_allowedroutes_check(peer, skb4)) {
		pr_err("allowedroutes self-test deny ipv4: FAIL\n");
		goto out;
	}

	if (wg_allowedroutes_insert_v4(&table, peer, &src4, 32, &dst4, 32,
				      WG_ALLOWEDROUTE_ACTION_ALLOW, &lock)) {
		pr_err("allowedroutes self-test insert allow ipv4: FAIL\n");
		goto out;
	}
	if (wg_allowedroutes_check(peer, skb4)) {
		pr_err("allowedroutes self-test first match order ipv4: FAIL\n");
		goto out;
	}

	first_rule = list_first_entry(&peer->allowedroutes_list,
				      struct allowedroute, peer_list);
		if (wg_allowedroutes_read_rule(first_rule, src_buf, &src_cidr,
					      &src_family, dst_buf, &dst_cidr,
					      &dst_family, &action) ||
		    action != WG_ALLOWEDROUTE_ACTION_DENY ||
		    src_family != AF_INET || dst_family != AF_INET ||
		    src_cidr != 24 || dst_cidr != 24) {
		pr_err("allowedroutes self-test read first rule ipv4: FAIL\n");
		goto out;
	}

	if (wg_allowedroutes_remove_v4(&table, peer, &src4_subnet, 24,
				      &dst4_subnet, 24,
				      WG_ALLOWEDROUTE_ACTION_DENY, &lock)) {
		pr_err("allowedroutes self-test remove deny ipv4: FAIL\n");
		goto out;
	}
	if (!wg_allowedroutes_check(peer, skb4)) {
		pr_err("allowedroutes self-test allow after remove ipv4: FAIL\n");
		goto out;
	}

	if (wg_allowedroutes_remove_v4(&table, peer, &src4, 32, &dst4, 32,
				      WG_ALLOWEDROUTE_ACTION_ALLOW, &lock)) {
		pr_err("allowedroutes self-test remove allow ipv4: FAIL\n");
		goto out;
	}
	if (!wg_allowedroutes_check(peer, skb4)) {
		pr_err("allowedroutes self-test default allow after empty ipv4: FAIL\n");
		goto out;
	}

	src6.in6_u.u6_addr32[0] = htonl(0x20010db8);
	src6.in6_u.u6_addr32[3] = htonl(1);
	dst6.in6_u.u6_addr32[0] = htonl(0x20010db9);
	dst6.in6_u.u6_addr32[3] = htonl(1);
	src6_subnet = src6;
	src6_subnet.in6_u.u6_addr32[3] = 0;
	dst6_subnet = dst6;
	dst6_subnet.in6_u.u6_addr32[3] = 0;

	skb6 = init_skb6(&src6, &dst6);
	if (!skb6)
		goto out;
	if (!wg_allowedroutes_check(peer, skb6)) {
		pr_err("allowedroutes self-test default allow ipv6: FAIL\n");
		goto out;
	}
	if (wg_allowedroutes_insert_v6(&table, peer, &src6_subnet, 64,
				      &dst6_subnet, 64,
				      WG_ALLOWEDROUTE_ACTION_ALLOW, &lock)) {
		pr_err("allowedroutes self-test insert allow ipv6: FAIL\n");
		goto out;
	}
	if (!wg_allowedroutes_check(peer, skb6)) {
		pr_err("allowedroutes self-test allow ipv6: FAIL\n");
		goto out;
	}

	wg_allowedroutes_remove_by_peer(&table, peer, &lock);
	if (!wg_allowedroutes_check(peer, skb4) || !wg_allowedroutes_check(peer, skb6)) {
		pr_err("allowedroutes self-test remove_by_peer default allow: FAIL\n");
		goto out;
	}

	if (wg_allowedroutes_insert_v4(&table, peer, &src4, 33, &dst4, 32,
				      WG_ALLOWEDROUTE_ACTION_ALLOW, &lock) != -EINVAL) {
		pr_err("allowedroutes self-test invalid cidr: FAIL\n");
		goto out;
	}
	if (wg_allowedroutes_insert_v4(&table, peer, &src4, 32, &dst4, 32,
				      0, &lock) != -EINVAL) {
		pr_err("allowedroutes self-test invalid action: FAIL\n");
		goto out;
	}

	if (!replacement_test(&table, peer, skb4, &lock)) {
		pr_err("allowedroutes self-test replacement: FAIL\n");
		goto out;
	}
	if (!wg_allowedroutes_netlink_selftest(peer)) {
		pr_err("allowedroutes self-test netlink replacement/dump: FAIL\n");
		goto out;
	}
	if (!wg_allowedroutes_icmp_selftest(&table, peer, &lock))
		goto out;

	success = true;
	pr_info("allowedroutes self-tests: pass\n");

out:
	dev_kfree_skb(skb4);
	dev_kfree_skb(skb6);
	wg_allowedroutes_remove_by_peer(&table, peer, &lock);
	wg_allowedroutes_free(&table);
	mutex_unlock(&lock);
	kfree(peer);
	return success;
}

#endif