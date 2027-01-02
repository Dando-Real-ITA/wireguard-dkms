// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include "device.h"
#include "peer.h"
#include "socket.h"
#include "queueing.h"
#include "messages.h"

#include <linux/ctype.h>
#include <linux/net.h>
#include <linux/if_vlan.h>
#include <linux/if_ether.h>
#include <linux/inetdevice.h>
#include <linux/log2.h>
#include <linux/module.h>
#include <linux/version.h>
#include <net/udp_tunnel.h>
#include <net/ipv6.h>
#include <generated/utsrelease.h>

#ifndef UTS_UBUNTU_RELEASE_ABI
#define UTS_UBUNTU_RELEASE_ABI 0
#endif

static unsigned int src_ports = WG_MAX_SRC_PORTS;

static int set_src_ports(const char *val, const struct kernel_param *kp)
{
	unsigned int count;
	int ret = kstrtouint(val, 0, &count);

	if (ret)
		return ret;
	if (!count || count > WG_MAX_SRC_PORTS || !is_power_of_2(count))
		return -EINVAL;
	*(unsigned int *)kp->arg = count;
	return 0;
}

static const struct kernel_param_ops src_ports_ops = {
	.set = set_src_ports,
	.get = param_get_uint
};
module_param_cb(src_ports, &src_ports_ops, &src_ports, 0444);
MODULE_PARM_DESC(src_ports,
		 "Number of per-flow UDP source ports (power of two, 1..64; default 64)");

unsigned int wg_socket_src_port_count(void)
{
	return READ_ONCE(src_ports);
}

static struct dst_cache *peer_endpoint_cache(struct wg_peer *peer,
					     struct wg_endpoint_state *state,
					     unsigned int port_index)
{
	struct dst_cache *cache, *new_cache;
	int ret = -ENOMEM;

	if (port_index >= state->cache_count)
		return NULL;
	cache = READ_ONCE(state->caches[port_index]);
	if (cache)
		return cache;

	new_cache = kzalloc(sizeof(*new_cache), GFP_ATOMIC);
	if (!new_cache)
		goto err;
	ret = dst_cache_init(new_cache, GFP_ATOMIC);
	if (ret) {
		kfree(new_cache);
		goto err;
	}

	spin_lock_bh(&state->cache_lock);
	cache = state->caches[port_index];
	if (!cache) {
		WRITE_ONCE(state->caches[port_index], new_cache);
		cache = new_cache;
		new_cache = NULL;
	}
	spin_unlock_bh(&state->cache_lock);
	if (new_cache) {
		dst_cache_destroy(new_cache);
		kfree(new_cache);
	}
	return cache;
err:
	net_dbg_ratelimited("%s: Unable to initialize route cache for source port bucket %u, error %d\n",
			    peer->device->dev->name, port_index, ret);
	return NULL;
}

static int send4(struct wg_device *wg, struct wg_endpoint_state *state,
		 struct sk_buff *skb,
		 struct endpoint *endpoint, u8 ds, struct sock *sock,
		 struct dst_cache *cache, bool *uso)
{
	struct flowi4 fl = {
		.saddr = endpoint->src4.s_addr,
		.daddr = endpoint->addr4.sin_addr.s_addr,
		.fl4_dport = endpoint->addr4.sin_port,
		.flowi4_mark = wg->fwmark,
		.flowi4_proto = IPPROTO_UDP
	};
	struct rtable *rt = NULL;
	int ret = 0;

	skb_mark_not_on_list(skb);
	skb->dev = wg->dev;
	skb->mark = wg->fwmark;

	if (unlikely(!sock)) {
		ret = -ENONET;
		goto err;
	}

	fl.fl4_sport = inet_sk(sock)->inet_sport;

	if (cache)
		rt = dst_cache_get_ip4(cache, &fl.saddr);

	if (!rt) {
		security_sk_classify_flow(sock, flowi4_to_flowi_common(&fl));
		if (unlikely(!inet_confirm_addr(sock_net(sock), NULL, 0,
						fl.saddr, RT_SCOPE_HOST))) {
			endpoint->src4.s_addr = 0;
			endpoint->src_if4 = 0;
			if (state)
				atomic_set(&state->src4_disabled, 1);
			fl.saddr = 0;
			if (cache)
				dst_cache_reset(cache);
		}
		rt = ip_route_output_flow(sock_net(sock), &fl, sock);
		if (unlikely(endpoint->src_if4 && ((IS_ERR(rt) &&
			     PTR_ERR(rt) == -EINVAL) || (!IS_ERR(rt) &&
			     rt->dst.dev->ifindex != endpoint->src_if4)))) {
			endpoint->src4.s_addr = 0;
			endpoint->src_if4 = 0;
			if (state)
				atomic_set(&state->src4_disabled, 1);
			fl.saddr = 0;
			if (cache)
				dst_cache_reset(cache);
			if (!IS_ERR(rt))
				ip_rt_put(rt);
			rt = ip_route_output_flow(sock_net(sock), &fl, sock);
		}
		if (IS_ERR(rt)) {
			ret = PTR_ERR(rt);
			net_dbg_ratelimited("%s: No route to %pISpfsc, error %d\n",
					    wg->dev->name, &endpoint->addr, ret);
			goto err;
		}
		if (cache)
			dst_cache_set_ip4(cache, &rt->dst, fl.saddr);
	}

	skb->ignore_df = 1;
	*uso = rt->dst.dev->features & NETIF_F_GSO_UDP_L4;
	udp_tunnel_xmit_skb(rt, sock, skb, fl.saddr, fl.daddr, ds,
			    ip4_dst_hoplimit(&rt->dst), 0, fl.fl4_sport,
			    fl.fl4_dport, false, false
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
			    , 0
#endif
			    );
	goto out;

err:
	kfree_skb(skb);
out:
	return ret;
}

static int send6(struct wg_device *wg, struct wg_endpoint_state *state,
		 struct sk_buff *skb,
		 struct endpoint *endpoint, u8 ds, struct sock *sock,
		 struct dst_cache *cache, bool is_data, bool *uso)
{
#if IS_ENABLED(CONFIG_IPV6)
	struct flowi6 fl = {
		.saddr = endpoint->src6,
		.daddr = endpoint->addr6.sin6_addr,
		.fl6_dport = endpoint->addr6.sin6_port,
		.flowi6_mark = wg->fwmark,
		.flowi6_oif = endpoint->addr6.sin6_scope_id,
		.flowi6_proto = IPPROTO_UDP
		/* TODO: addr->sin6_flowinfo */
	};
	__be32 flowlabel = 0;
	struct dst_entry *dst = NULL;
	int ret = 0;

	skb_mark_not_on_list(skb);
	skb->dev = wg->dev;
	skb->mark = wg->fwmark;

	if (unlikely(!sock)) {
		ret = -ENONET;
		goto err;
	}

	fl.fl6_sport = inet_sk(sock)->inet_sport;
	if (is_data)
		flowlabel = (__force __be32)rol32(skb_get_hash(skb), 16) &
			    IPV6_FLOWLABEL_MASK;

	if (cache)
		dst = dst_cache_get_ip6(cache, &fl.saddr);

	if (!dst) {
		security_sk_classify_flow(sock, flowi6_to_flowi_common(&fl));
		if (unlikely(!ipv6_addr_any(&fl.saddr) &&
			     !ipv6_chk_addr(sock_net(sock), &fl.saddr, NULL, 0))) {
			endpoint->src6 = fl.saddr = in6addr_any;
			if (state)
				atomic_set(&state->src6_disabled, 1);
			if (cache)
				dst_cache_reset(cache);
		}
		dst = ip6_dst_lookup_flow(sock_net(sock), sock, &fl, NULL);
		if (IS_ERR(dst)) {
			ret = PTR_ERR(dst);
			net_dbg_ratelimited("%s: No route to %pISpfsc, error %d\n",
					    wg->dev->name, &endpoint->addr, ret);
			goto err;
		}
		if (cache)
			dst_cache_set_ip6(cache, dst, &fl.saddr);
	}

	skb->ignore_df = 1;
	*uso = dst->dev->features & NETIF_F_GSO_UDP_L4;
	udp_tunnel6_xmit_skb(dst, sock, skb, skb->dev, &fl.saddr, &fl.daddr, ds,
			     ip6_dst_hoplimit(dst), flowlabel, fl.fl6_sport,
			     fl.fl6_dport, false
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
			     , 0
#endif
			     );
	goto out;

err:
	kfree_skb(skb);
out:
	return ret;
#else
	kfree_skb(skb);
	return -EAFNOSUPPORT;
#endif
}

int wg_socket_send_skb_to_peer(struct wg_peer *peer, struct sk_buff *skb, u8 ds,
			       bool is_data)
{
	struct wg_device *wg = peer->device;
	struct wg_socket_pool *pool;
	struct wg_endpoint_state *state;
	struct endpoint endpoint;
	struct dst_cache *cache;
	unsigned int port_index;
	struct sock *sock;
	int ret = -EAFNOSUPPORT;
	bool uso = false;

	rcu_read_lock_bh();
	pool = rcu_dereference_bh(wg->socket_pool);
	if (unlikely(!pool)) {
		ret = -ENONET;
		dev_kfree_skb(skb);
		goto out;
	}
	state = rcu_dereference_bh(peer->endpoint_state);
	if (unlikely(!state)) {
		dev_kfree_skb(skb);
		goto out;
	}
	endpoint = state->endpoint;
	if (endpoint.addr.sa_family == AF_INET &&
	    atomic_read(&state->src4_disabled)) {
		endpoint.src4.s_addr = 0;
		endpoint.src_if4 = 0;
	} else if (endpoint.addr.sa_family == AF_INET6 &&
		   atomic_read(&state->src6_disabled)) {
		endpoint.src6 = in6addr_any;
	}
	port_index = is_data && !READ_ONCE(peer->tx_single_port) ?
		     skb_get_hash(skb) & (pool->count - 1) : 0;
	cache = peer_endpoint_cache(peer, state, port_index);
	if (endpoint.addr.sa_family == AF_INET) {
		sock = pool->sock4[port_index];
		ret = send4(wg, state, skb, &endpoint, ds, sock, cache, &uso);
	} else if (endpoint.addr.sa_family == AF_INET6) {
		sock = pool->sock6[port_index];
		ret = send6(wg, state, skb, &endpoint, ds, sock, cache, is_data,
			    &uso);
	} else {
		dev_kfree_skb(skb);
	}
	if (is_data && !ret && uso != READ_ONCE(peer->tx_uso))
		WRITE_ONCE(peer->tx_uso, uso);
out:
	rcu_read_unlock_bh();

	return ret;
}

int wg_socket_send_buffer_to_peer(struct wg_peer *peer, void *buffer,
				  size_t len, u8 ds)
{
	struct sk_buff *skb = alloc_skb(len + SKB_HEADER_LEN, GFP_ATOMIC);
	int ret;

	if (unlikely(!skb))
		return -ENOMEM;

	skb_reserve(skb, SKB_HEADER_LEN);
	skb_set_inner_network_header(skb, 0);
	skb_put_data(skb, buffer, len);
	ret = wg_socket_send_skb_to_peer(peer, skb, ds, false);
	if (likely(!ret))
		atomic64_add(len, &peer->control_tx_bytes);
	return ret;
}

int wg_socket_send_buffer_as_reply_to_skb(struct wg_device *wg,
					  struct sk_buff *in_skb, void *buffer,
					  size_t len)
{
	int ret = 0;
	struct sk_buff *skb;
	struct endpoint endpoint;
	struct wg_socket_pool *pool;
	bool uso;

	if (unlikely(!in_skb))
		return -EINVAL;
	ret = wg_socket_endpoint_from_skb(&endpoint, in_skb);
	if (unlikely(ret < 0))
		return ret;

	skb = alloc_skb(len + SKB_HEADER_LEN, GFP_ATOMIC);
	if (unlikely(!skb))
		return -ENOMEM;
	skb_reserve(skb, SKB_HEADER_LEN);
	skb_set_inner_network_header(skb, 0);
	skb_put_data(skb, buffer, len);

	rcu_read_lock_bh();
	pool = rcu_dereference_bh(wg->socket_pool);
	if (endpoint.addr.sa_family == AF_INET)
		ret = send4(wg, NULL, skb, &endpoint, 0,
			    pool ? pool->sock4[0] : NULL, NULL, &uso);
	else if (endpoint.addr.sa_family == AF_INET6)
		ret = send6(wg, NULL, skb, &endpoint, 0,
			    pool ? pool->sock6[0] : NULL, NULL, false, &uso);
	/* No other possibilities if the endpoint is valid, which it is,
	 * as we checked above.
	 */
	rcu_read_unlock_bh();

	return ret;
}

int wg_socket_endpoint_from_skb(struct endpoint *endpoint,
				const struct sk_buff *skb)
{
	memset(endpoint, 0, sizeof(*endpoint));
	if (skb->protocol == htons(ETH_P_IP)) {
		endpoint->addr4.sin_family = AF_INET;
		endpoint->addr4.sin_port = udp_hdr(skb)->source;
		endpoint->addr4.sin_addr.s_addr = ip_hdr(skb)->saddr;
		endpoint->src4.s_addr = ip_hdr(skb)->daddr;
		endpoint->src_if4 = skb->skb_iif;
	} else if (IS_ENABLED(CONFIG_IPV6) && skb->protocol == htons(ETH_P_IPV6)) {
		endpoint->addr6.sin6_family = AF_INET6;
		endpoint->addr6.sin6_port = udp_hdr(skb)->source;
		endpoint->addr6.sin6_addr = ipv6_hdr(skb)->saddr;
		endpoint->addr6.sin6_scope_id = ipv6_iface_scope_id(
			&ipv6_hdr(skb)->saddr, skb->skb_iif);
		endpoint->src6 = ipv6_hdr(skb)->daddr;
	} else {
		return -EINVAL;
	}
	return 0;
}

static bool endpoint_eq(const struct endpoint *a, const struct endpoint *b)
{
	return (a->addr.sa_family == AF_INET && b->addr.sa_family == AF_INET &&
		a->addr4.sin_port == b->addr4.sin_port &&
		a->addr4.sin_addr.s_addr == b->addr4.sin_addr.s_addr &&
		a->src4.s_addr == b->src4.s_addr && a->src_if4 == b->src_if4) ||
	       (a->addr.sa_family == AF_INET6 &&
		b->addr.sa_family == AF_INET6 &&
		a->addr6.sin6_port == b->addr6.sin6_port &&
		ipv6_addr_equal(&a->addr6.sin6_addr, &b->addr6.sin6_addr) &&
		a->addr6.sin6_scope_id == b->addr6.sin6_scope_id &&
		ipv6_addr_equal(&a->src6, &b->src6)) ||
	       unlikely(!a->addr.sa_family && !b->addr.sa_family);
}

static bool endpoint_same_ip(const struct endpoint *a, const struct endpoint *b)
{
	return (a->addr.sa_family == AF_INET && b->addr.sa_family == AF_INET &&
		a->addr4.sin_addr.s_addr == b->addr4.sin_addr.s_addr) ||
	       (a->addr.sa_family == AF_INET6 &&
		b->addr.sa_family == AF_INET6 &&
		ipv6_addr_equal(&a->addr6.sin6_addr, &b->addr6.sin6_addr) &&
		a->addr6.sin6_scope_id == b->addr6.sin6_scope_id);
}

static bool endpoint_data_eq(const struct endpoint *a, const struct endpoint *b)
{
	if (endpoint_same_ip(a, b)) {
		if (a->addr.sa_family == AF_INET)
			return a->src4.s_addr == b->src4.s_addr &&
			       a->src_if4 == b->src_if4;
		return ipv6_addr_equal(&a->src6, &b->src6);
	}
	return unlikely(!a->addr.sa_family && !b->addr.sa_family);
}

static struct wg_endpoint_state *
endpoint_state_alloc(struct wg_peer *peer, const struct endpoint *endpoint)
{
	struct wg_endpoint_state *state = kzalloc(sizeof(*state), GFP_ATOMIC);

	if (!state)
		return NULL;
	state->caches = kcalloc(peer->endpoint_cache_count,
				sizeof(*state->caches), GFP_ATOMIC);
	if (!state->caches) {
		kfree(state);
		return NULL;
	}
	state->cache_count = peer->endpoint_cache_count;
	state->endpoint = *endpoint;
	spin_lock_init(&state->cache_lock);
	atomic_set(&state->src4_disabled, 0);
	atomic_set(&state->src6_disabled, 0);
	return state;
}

void wg_socket_endpoint_state_free(struct wg_endpoint_state *state)
{
	unsigned int i;

	if (!state)
		return;
	for (i = 0; i < state->cache_count; ++i) {
		if (!state->caches[i])
			continue;
		dst_cache_destroy(state->caches[i]);
		kfree(state->caches[i]);
	}
	kfree(state->caches);
	kfree(state);
}

static void endpoint_state_free_rcu(struct rcu_head *rcu)
{
	struct wg_endpoint_state *state =
		container_of(rcu, struct wg_endpoint_state, rcu);

	wg_socket_endpoint_state_free(state);
}

void wg_socket_get_peer_endpoint(struct wg_peer *peer,
				 struct endpoint *endpoint)
{
	struct wg_endpoint_state *state;

	rcu_read_lock_bh();
	state = rcu_dereference_bh(peer->endpoint_state);
	if (state)
		*endpoint = state->endpoint;
	else
		memset(endpoint, 0, sizeof(*endpoint));
	rcu_read_unlock_bh();
}

static int wg_socket_update_peer_endpoint(struct wg_peer *peer,
					  const struct endpoint *endpoint,
					  bool from_data)
{
	struct wg_endpoint_state *old_state, *new_state;
	struct endpoint updated;

	for (;;) {
		rcu_read_lock_bh();
		old_state = rcu_dereference_bh(peer->endpoint_state);
		updated = *endpoint;
		if (from_data) {
			if (old_state && !atomic_read(&old_state->src4_disabled) &&
			    !atomic_read(&old_state->src6_disabled) &&
			    endpoint_data_eq(endpoint, &old_state->endpoint)) {
				rcu_read_unlock_bh();
				return 0;
			}
			if (old_state &&
			    endpoint_same_ip(endpoint, &old_state->endpoint)) {
				if (endpoint->addr.sa_family == AF_INET)
					updated.addr4.sin_port =
						old_state->endpoint.addr4.sin_port;
				else
					updated.addr6.sin6_port =
						old_state->endpoint.addr6.sin6_port;
			}
		} else if (old_state && !atomic_read(&old_state->src4_disabled) &&
			   !atomic_read(&old_state->src6_disabled) &&
			   endpoint_eq(endpoint, &old_state->endpoint)) {
			rcu_read_unlock_bh();
			return 0;
		}

		new_state = endpoint_state_alloc(peer, &updated);
		if (unlikely(!new_state)) {
			rcu_read_unlock_bh();
			pr_warn_ratelimited("%s: Unable to allocate endpoint state for peer %llu\n",
					    peer->device->dev->name,
					    peer->internal_id);
			return -ENOMEM;
		}

		spin_lock_bh(&peer->endpoint_lock);
		if (old_state != rcu_dereference_protected(peer->endpoint_state,
							lockdep_is_held(&peer->endpoint_lock))) {
			spin_unlock_bh(&peer->endpoint_lock);
			rcu_read_unlock_bh();
			wg_socket_endpoint_state_free(new_state);
			continue;
		}
		rcu_assign_pointer(peer->endpoint_state, new_state);
		spin_unlock_bh(&peer->endpoint_lock);
		rcu_read_unlock_bh();

		if (old_state)
			call_rcu(&old_state->rcu, endpoint_state_free_rcu);
		return 0;
	}
}

int wg_socket_set_peer_endpoint(struct wg_peer *peer,
				const struct endpoint *endpoint)
{
	if (endpoint->addr.sa_family != AF_INET &&
	    (!IS_ENABLED(CONFIG_IPV6) ||
	     endpoint->addr.sa_family != AF_INET6))
		return -EAFNOSUPPORT;
	return wg_socket_update_peer_endpoint(peer, endpoint, false);
}

void wg_socket_set_peer_endpoint_from_data(struct wg_peer *peer,
					   const struct endpoint *endpoint)
{
	wg_socket_update_peer_endpoint(peer, endpoint, true);
}

void wg_socket_set_peer_endpoint_from_skb(struct wg_peer *peer,
					  const struct sk_buff *skb)
{
	struct endpoint endpoint;

	if (!wg_socket_endpoint_from_skb(&endpoint, skb))
		wg_socket_set_peer_endpoint(peer, &endpoint);
}

void wg_socket_clear_peer_endpoint_src(struct wg_peer *peer)
{
	struct wg_endpoint_state *old_state, *new_state;
	struct endpoint endpoint;

	for (;;) {
		rcu_read_lock_bh();
		old_state = rcu_dereference_bh(peer->endpoint_state);
		if (!old_state) {
			rcu_read_unlock_bh();
			return;
		}
		endpoint = old_state->endpoint;
		memset(&endpoint.src6, 0, sizeof(endpoint.src6));
		new_state = endpoint_state_alloc(peer, &endpoint);
		if (unlikely(!new_state)) {
			rcu_read_unlock_bh();
			pr_warn_ratelimited("%s: Unable to clear endpoint source for peer %llu\n",
					    peer->device->dev->name,
					    peer->internal_id);
			return;
		}
		spin_lock_bh(&peer->endpoint_lock);
		if (old_state != rcu_dereference_protected(peer->endpoint_state,
							lockdep_is_held(&peer->endpoint_lock))) {
			spin_unlock_bh(&peer->endpoint_lock);
			rcu_read_unlock_bh();
			wg_socket_endpoint_state_free(new_state);
			continue;
		}
		rcu_assign_pointer(peer->endpoint_state, new_state);
		spin_unlock_bh(&peer->endpoint_lock);
		rcu_read_unlock_bh();
		call_rcu(&old_state->rcu, endpoint_state_free_rcu);
		return;
	}
}

static bool wg_udp_gro __read_mostly = true;
module_param_named(udp_gro, wg_udp_gro, bool, 0644);
MODULE_PARM_DESC(udp_gro,
		 "Let GRO merge received packets of one outer flow, so IP and UDP receive run once per merged packet, from the next packet received (needs the NIC's GRO on)");

static int wg_receive(struct sock *sk, struct sk_buff *skb)
{
	struct wg_device *wg;

	if (unlikely(!sk))
		goto err;
	wg = sk->sk_user_data;
	if (unlikely(!wg))
		goto err;
	/* Follows udp_gro at run time; GRO reads the bit for the next packets. */
	if (unlikely(udp_test_bit(GRO_ENABLED, sk) != READ_ONCE(wg_udp_gro)))
		udp_assign_bit(GRO_ENABLED, sk, READ_ONCE(wg_udp_gro));
	skb_mark_not_on_list(skb);
	wg_packet_receive(wg, skb);
	return 0;

err:
	kfree_skb(skb);
	return 0;
}

static void sock_free(struct sock *sock)
{
	if (unlikely(!sock))
		return;
	sk_clear_memalloc(sock);
	#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 1, 5)
	udp_tunnel_sock_release(sock->sk_socket);
	#else
	udp_tunnel_sock_release(sock);
	#endif
}

static void set_sock_opts(struct socket *sock)
{
	sock->sk->sk_allocation = GFP_ATOMIC;
	sock->sk->sk_sndbuf = INT_MAX;
	sk_set_memalloc(sock->sk);
	/* The UDP layer splits merged packets again before encap_rcv: tunnel
	 * sockets never get them whole (udp_unexpected_gso()).
	 */
	udp_assign_bit(GRO_ENABLED, sock->sk, READ_ONCE(wg_udp_gro));
}

static int create_socket_pair(struct wg_device *wg, struct net *net, u16 port,
			      struct udp_tunnel_sock_cfg *cfg,
			      struct sock **sock4, struct sock **sock6)
{
	struct socket *new4 = NULL, *new6 = NULL;
	int ret;
	struct udp_port_cfg port4 = {
		.family = AF_INET,
		.local_ip.s_addr = htonl(INADDR_ANY),
		.local_udp_port = htons(port),
		.use_udp_checksums = true
	};
#if IS_ENABLED(CONFIG_IPV6)
	int retries = 0;
	struct udp_port_cfg port6 = {
		.family = AF_INET6,
		.local_ip6 = IN6ADDR_ANY_INIT,
		.use_udp6_tx_checksums = true,
		.use_udp6_rx_checksums = true,
		.ipv6_v6only = true
	};

retry:
#endif
	*sock4 = NULL;
	*sock6 = NULL;
	new4 = NULL;
	new6 = NULL;
	ret = udp_sock_create(net, &port4, &new4);
	if (ret < 0) {
		pr_err("%s: Could not create IPv4 socket\n", wg->dev->name);
		return ret;
	}
	set_sock_opts(new4);
	#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 0, 0) || UTS_UBUNTU_RELEASE_ABI < 38
	setup_udp_tunnel_sock(net, new4, cfg);
	#else
	setup_udp_tunnel_sock(net, new4->sk, cfg);
	#endif

#if IS_ENABLED(CONFIG_IPV6)
	if (ipv6_mod_enabled()) {
		port6.local_udp_port = inet_sk(new4->sk)->inet_sport;
		ret = udp_sock_create(net, &port6, &new6);
		if (ret < 0) {
			sock_free(new4->sk);
			if (ret == -EADDRINUSE && !port && retries++ < 100)
				goto retry;
			pr_err("%s: Could not create IPv6 socket\n",
			       wg->dev->name);
			return ret;
		}
		set_sock_opts(new6);
		#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 0, 0) || UTS_UBUNTU_RELEASE_ABI < 38
		setup_udp_tunnel_sock(net, new6, cfg);
		#else
		setup_udp_tunnel_sock(net, new6->sk, cfg);
		#endif
	}
#endif

	*sock4 = new4->sk;
	*sock6 = new6 ? new6->sk : NULL;
	return 0;
}

static void socket_pool_free(struct wg_socket_pool *pool)
{
	unsigned int i;

	if (!pool)
		return;
	for (i = 0; i < pool->count; ++i) {
		sock_free(pool->sock4[i]);
		sock_free(pool->sock6[i]);
	}
	kfree(pool);
}

int wg_socket_init(struct wg_device *wg, u16 port)
{
	struct net *net;
	struct wg_socket_pool *pool;
	unsigned int i;
	int ret;
	struct udp_tunnel_sock_cfg cfg = {
		.sk_user_data = wg,
		.encap_type = 1,
		.encap_rcv = wg_receive
	};

	rcu_read_lock();
	net = rcu_dereference(wg->creating_net);
	net = net ? maybe_get_net(net) : NULL;
	rcu_read_unlock();
	if (unlikely(!net))
		return -ENONET;

	pool = kzalloc(sizeof(*pool), GFP_KERNEL);
	if (!pool) {
		ret = -ENOMEM;
		goto out_net;
	}
	pool->count = wg_socket_src_port_count();
	for (i = 0; i < pool->count; ++i) {
		ret = create_socket_pair(wg, net, i ? 0 : port, &cfg,
					 &pool->sock4[i], &pool->sock6[i]);
		if (ret < 0)
			goto out_pool;
	}
	wg_socket_reinit(wg, pool);
	pool = NULL;
	ret = 0;
	goto out_net;

out_pool:
	socket_pool_free(pool);
out_net:
	put_net(net);
	return ret;
}

void wg_socket_reinit(struct wg_device *wg, struct wg_socket_pool *new_pool)
{
	struct wg_socket_pool *old_pool;

	mutex_lock(&wg->socket_update_lock);
	old_pool = rcu_dereference_protected(wg->socket_pool,
				lockdep_is_held(&wg->socket_update_lock));
	rcu_assign_pointer(wg->socket_pool, new_pool);
	if (new_pool)
		wg->incoming_port =
			ntohs(inet_sk(new_pool->sock4[0])->inet_sport);
	mutex_unlock(&wg->socket_update_lock);
	synchronize_net();
	socket_pool_free(old_pool);
}
