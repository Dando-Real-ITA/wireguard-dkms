// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Gaspare Iengo <gaspare@katapy.com>. All Rights Reserved.
 */

#include "allowedroutes.h"
#include "peer.h"

#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <net/ip.h>
#include <net/ipv6.h>

static struct kmem_cache *allowedroute_cache;

static bool valid_action(u8 action)
{
	return action == WG_ALLOWEDROUTE_ACTION_ALLOW ||
	       action == WG_ALLOWEDROUTE_ACTION_DENY;
}

static bool prefix_match(const u8 *addr, const u8 *prefix, u8 cidr, u8 size)
{
	u8 bytes = cidr / 8U;
	u8 rem = cidr % 8U;

	if (bytes > size)
		return false;
	if (bytes && memcmp(addr, prefix, bytes))
		return false;
	if (!rem || bytes == size)
		return true;
	return (addr[bytes] & (~0U << (8U - rem))) ==
	       (prefix[bytes] & (~0U << (8U - rem)));
}

static bool allowedroute_match(const struct allowedroute *rule, int family,
			       const u8 *src, const u8 *dst, u8 size)
{
	return rule->src_family == family && rule->dst_family == family &&
	       prefix_match(src, rule->src, rule->src_cidr, size) &&
	       prefix_match(dst, rule->dst, rule->dst_cidr, size);
}

static int add(struct allowedroutes *table, struct list_head *rules,
	       int family, const void *src, u8 src_cidr, const void *dst,
	       u8 dst_cidr, u8 action)
{
	struct allowedroute *rule;
	u8 size;

	if (!rules || !valid_action(action))
		return -EINVAL;
	if (family == AF_INET) {
		if (src_cidr > 32 || dst_cidr > 32)
			return -EINVAL;
		size = sizeof(struct in_addr);
	} else if (family == AF_INET6) {
		if (src_cidr > 128 || dst_cidr > 128)
			return -EINVAL;
		size = sizeof(struct in6_addr);
	} else {
		return -EINVAL;
	}

	rule = kmem_cache_zalloc(allowedroute_cache, GFP_KERNEL);
	if (!rule)
		return -ENOMEM;
	INIT_LIST_HEAD(&rule->peer_list);
	rule->src_family = family;
	rule->dst_family = family;
	rule->src_cidr = src_cidr;
	rule->dst_cidr = dst_cidr;
	rule->action = action;
	memcpy(rule->src, src, size);
	memcpy(rule->dst, dst, size);
	list_add_tail_rcu(&rule->peer_list, rules);
	if (table)
		++table->seq;
	return 0;
}

static int remove(struct allowedroutes *table, struct list_head *rules,
		  int family, const void *src, u8 src_cidr, const void *dst,
		  u8 dst_cidr, u8 action)
{
	struct allowedroute *rule;
	u8 size;

	if (!rules || !valid_action(action))
		return -EINVAL;
	if (family == AF_INET) {
		if (src_cidr > 32 || dst_cidr > 32)
			return -EINVAL;
		size = sizeof(struct in_addr);
	} else if (family == AF_INET6) {
		if (src_cidr > 128 || dst_cidr > 128)
			return -EINVAL;
		size = sizeof(struct in6_addr);
	} else {
		return -EINVAL;
	}

	list_for_each_entry(rule, rules, peer_list) {
		if (rule->src_family != family || rule->dst_family != family ||
		    rule->src_cidr != src_cidr || rule->dst_cidr != dst_cidr ||
		    rule->action != action)
			continue;
		if (memcmp(rule->src, src, size) || memcmp(rule->dst, dst, size))
			continue;
		if (table) {
			list_del_rcu(&rule->peer_list);
			kfree_rcu(rule, rcu);
			++table->seq;
		} else {
			list_del(&rule->peer_list);
			kmem_cache_free(allowedroute_cache, rule);
		}
		break;
	}
	return 0;
}

void wg_allowedroutes_init(struct allowedroutes *table)
{
	table->seq = 1;
}

void wg_allowedroutes_free(struct allowedroutes *table)
{
	++table->seq;
}

int wg_allowedroutes_insert_v4(struct allowedroutes *table, struct wg_peer *peer,
				       const struct in_addr *src, u8 src_cidr,
				       const struct in_addr *dst, u8 dst_cidr,
				       u8 action, struct mutex *lock)
{
	lockdep_assert_held(lock);
	return add(table, peer ? &peer->allowedroutes_list : NULL, AF_INET,
		   src, src_cidr, dst, dst_cidr, action);
}

int wg_allowedroutes_insert_v6(struct allowedroutes *table, struct wg_peer *peer,
				       const struct in6_addr *src, u8 src_cidr,
				       const struct in6_addr *dst, u8 dst_cidr,
				       u8 action, struct mutex *lock)
{
	lockdep_assert_held(lock);
	return add(table, peer ? &peer->allowedroutes_list : NULL, AF_INET6,
		   src, src_cidr, dst, dst_cidr, action);
}

int wg_allowedroutes_remove_v4(struct allowedroutes *table, struct wg_peer *peer,
				       const struct in_addr *src, u8 src_cidr,
				       const struct in_addr *dst, u8 dst_cidr,
				       u8 action, struct mutex *lock)
{
	lockdep_assert_held(lock);
	return remove(table, peer ? &peer->allowedroutes_list : NULL, AF_INET,
		      src, src_cidr, dst, dst_cidr, action);
}

int wg_allowedroutes_remove_v6(struct allowedroutes *table, struct wg_peer *peer,
				       const struct in6_addr *src, u8 src_cidr,
				       const struct in6_addr *dst, u8 dst_cidr,
				       u8 action, struct mutex *lock)
{
	lockdep_assert_held(lock);
	return remove(table, peer ? &peer->allowedroutes_list : NULL, AF_INET6,
		      src, src_cidr, dst, dst_cidr, action);
}

int wg_allowedroutes_stage(struct list_head *staged, int family,
			   const void *src, u8 src_cidr, const void *dst,
			   u8 dst_cidr, u8 action, bool delete)
{
	/* Private lists have no readers or live table generation. */
	if (delete)
		return remove(NULL, staged, family, src, src_cidr, dst, dst_cidr, action);
	return add(NULL, staged, family, src, src_cidr, dst, dst_cidr, action);
}

void wg_allowedroutes_discard(struct list_head *staged)
{
	struct allowedroute *rule, *tmp;

	list_for_each_entry_safe(rule, tmp, staged, peer_list) {
		list_del(&rule->peer_list);
		kmem_cache_free(allowedroute_cache, rule);
	}
}

void wg_allowedroutes_replace(struct allowedroutes *table, struct wg_peer *peer,
			      struct list_head *staged, struct mutex *lock)
{
	struct list_head *head = &peer->allowedroutes_list;
	struct list_head *old, *first = head;

	lockdep_assert_held(lock);
	old = head->next;
	/* Readers only follow next. Both chains terminate at the permanent
	 * peer head; never redirect an old reader through the staging head.
	 */
	if (!list_empty(staged)) {
		first = staged->next;
		first->prev = head;
		staged->prev->next = head;
		head->prev = staged->prev;
		INIT_LIST_HEAD(staged);
	} else if (old != head) {
		head->prev = head;
	} else {
		return;
	}
	rcu_assign_pointer(list_next_rcu(head), first);
	++table->seq;

	while (old != head) {
		struct allowedroute *rule = list_entry(old, struct allowedroute, peer_list);

		old = old->next;
		kfree_rcu(rule, rcu);
	}
}

void wg_allowedroutes_remove_by_peer(struct allowedroutes *table,
				     struct wg_peer *peer, struct mutex *lock)
{
	LIST_HEAD(empty);

	wg_allowedroutes_replace(table, peer, &empty, lock);
}

/* Returns -1 when no rule matches, otherwise the first matching rule's
 * decision (1 allow, 0 deny).
 */
static int allowedroutes_decide(struct wg_peer *peer, struct allowedroute *rule,
				int family, const u8 *src, const u8 *dst, u8 size)
{
	list_for_each_entry_from_rcu(rule, &peer->allowedroutes_list, peer_list) {
		if (allowedroute_match(rule, family, src, dst, size))
			return rule->action == WG_ALLOWEDROUTE_ACTION_ALLOW;
	}
	return -1;
}

/* For an ICMP or ICMPv6 error, finds the offset of the quoted packet's IP
 * header. Routers along the inner path send these (Packet Too Big,
 * Destination Unreachable, Time Exceeded, Parameter Problem) from their own
 * address, which rules written for the workload's addresses do not cover.
 */
static int allowedroutes_icmp_error_quote(struct sk_buff *skb, int family)
{
	int offset = skb_network_offset(skb);
	u8 type, *typep;

	if (family == AF_INET) {
		const struct iphdr *iph = ip_hdr(skb);

		if (iph->protocol != IPPROTO_ICMP ||
		    (iph->frag_off & htons(IP_OFFSET)) || iph->ihl < 5)
			return -1;
		offset += iph->ihl * 4;
		typep = skb_header_pointer(skb, offset, sizeof(type), &type);
		if (!typep || (*typep != ICMP_DEST_UNREACH &&
			       *typep != ICMP_TIME_EXCEEDED &&
			       *typep != ICMP_PARAMETERPROB))
			return -1;
	} else {
		u8 nexthdr = ipv6_hdr(skb)->nexthdr;
		__be16 frag_off;

		offset = ipv6_skip_exthdr(skb, offset + sizeof(struct ipv6hdr),
					  &nexthdr, &frag_off);
		if (offset < 0 || nexthdr != IPPROTO_ICMPV6 || frag_off)
			return -1;
		typep = skb_header_pointer(skb, offset, sizeof(type), &type);
		if (!typep || (*typep & ICMPV6_INFOMSG_MASK))
			return -1;
	}
	/* Type, code, checksum and 4 bytes of type-specific data. */
	return offset + 8;
}

static bool check_rules(struct wg_peer *peer, struct allowedroute *first,
			struct sk_buff *skb)
{
	union {
		struct iphdr v4;
		struct ipv6hdr v6;
	} quoted_buf, *quoted;
	const u8 *src, *dst, *qsrc, *qdst;
	int family, decision, offset;
	u8 size;

	if (skb->protocol == htons(ETH_P_IP)) {
		family = AF_INET;
		src = (const u8 *)&ip_hdr(skb)->saddr;
		dst = (const u8 *)&ip_hdr(skb)->daddr;
		size = sizeof(struct in_addr);
	} else if (skb->protocol == htons(ETH_P_IPV6)) {
		family = AF_INET6;
		src = (const u8 *)&ipv6_hdr(skb)->saddr;
		dst = (const u8 *)&ipv6_hdr(skb)->daddr;
		size = sizeof(struct in6_addr);
	} else {
		return false;
	}

	decision = allowedroutes_decide(peer, first, family, src, dst, size);
	if (decision >= 0)
		return decision;

	/* No rule covers the error itself: accept it if it reports on a packet
	 * we sent (quoted source is the error's destination) and the rules
	 * would accept a reply within that packet's flow.
	 */
	offset = allowedroutes_icmp_error_quote(skb, family);
	if (offset < 0)
		return false;
	quoted = skb_header_pointer(skb, offset, family == AF_INET ?
				    sizeof(struct iphdr) : sizeof(struct ipv6hdr),
				    &quoted_buf);
	if (!quoted)
		return false;
	if (family == AF_INET) {
		if (quoted->v4.version != 4)
			return false;
		qsrc = (const u8 *)&quoted->v4.saddr;
		qdst = (const u8 *)&quoted->v4.daddr;
	} else {
		if (quoted->v6.version != 6)
			return false;
		qsrc = (const u8 *)&quoted->v6.saddr;
		qdst = (const u8 *)&quoted->v6.daddr;
	}
	if (memcmp(qsrc, dst, size))
		return false;
	return allowedroutes_decide(peer, first, family, qdst, qsrc, size) == 1;
}

bool wg_allowedroutes_check(struct wg_peer *peer, struct sk_buff *skb)
{
	struct allowedroute *first;
	bool allowed;

	if (list_empty(&peer->allowedroutes_list))
		return true;

	/* Use the same chain for the outer packet and any quoted flow. */
	rcu_read_lock_bh();
	first = list_first_or_null_rcu(&peer->allowedroutes_list,
				       struct allowedroute, peer_list);
	allowed = !first || check_rules(peer, first, skb);
	rcu_read_unlock_bh();
	return allowed;
}

int wg_allowedroutes_read_rule(struct allowedroute *rule, u8 src[16], u8 *src_cidr,
			       int *src_family, u8 dst[16], u8 *dst_cidr,
			       int *dst_family, u8 *action)
{
	u8 src_size;
	u8 dst_size;

	if (rule->src_family == AF_INET)
		src_size = sizeof(struct in_addr);
	else if (rule->src_family == AF_INET6)
		src_size = sizeof(struct in6_addr);
	else
		return -EINVAL;

	if (rule->dst_family == AF_INET)
		dst_size = sizeof(struct in_addr);
	else if (rule->dst_family == AF_INET6)
		dst_size = sizeof(struct in6_addr);
	else
		return -EINVAL;

	memcpy(src, rule->src, src_size);
	memcpy(dst, rule->dst, dst_size);
	*src_cidr = rule->src_cidr;
	*dst_cidr = rule->dst_cidr;
	*src_family = rule->src_family;
	*dst_family = rule->dst_family;
	*action = rule->action;
	return 0;
}

int __init wg_allowedroutes_slab_init(void)
{
	allowedroute_cache = KMEM_CACHE(allowedroute, 0);
	return allowedroute_cache ? 0 : -ENOMEM;
}

void wg_allowedroutes_slab_uninit(void)
{
	rcu_barrier();
	kmem_cache_destroy(allowedroute_cache);
}

#include "selftest/allowedroutes.c"