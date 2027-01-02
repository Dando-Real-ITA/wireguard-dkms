// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include "queueing.h"
#include "device.h"
#include "peer.h"
#include "timers.h"
#include "messages.h"
#include "cookie.h"
#include "socket.h"

#include <linux/hash.h>
#include <linux/jhash.h>
#include <linux/moduleparam.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/slab.h>
#include <linux/udp.h>
#include <linux/version.h>
#include <net/gro.h>
#include <net/ip_tunnels.h>
#include <net/ipv6.h>

#ifndef napi_gro_node
#define napi_gro_node(napi) (&(napi)->gro)
#endif
#ifndef wg_free_netdev_dummy
#define wg_free_netdev_dummy(dev) free_netdev(dev)
#endif

/* Must be called with bh disabled from the handshake worker or RX NAPI. */
static void update_rx_control_stats(struct wg_peer *peer, size_t len)
{
	dev_sw_netstats_rx_add(peer->device->dev, len);
	atomic64_add(len, &peer->control_rx_bytes);
}

/* Per CPU: RX channels deliver a peer's packets on several CPUs at once. */
static void update_rx_data_stats(struct wg_peer *peer, size_t len)
{
	struct wg_peer_stats *stats = this_cpu_ptr(peer->rx_stats);

	dev_sw_netstats_rx_add(peer->device->dev, len);
	u64_stats_update_begin(&stats->syncp);
	u64_stats_add(&stats->bytes, len);
	u64_stats_update_end(&stats->syncp);
}

#define SKB_TYPE_LE32(skb) (((struct message_header *)(skb)->data)->type)

static size_t validate_header_len(struct sk_buff *skb)
{
	if (unlikely(skb->len < sizeof(struct message_header)))
		return 0;
	if (SKB_TYPE_LE32(skb) == cpu_to_le32(MESSAGE_DATA) &&
	    skb->len >= MESSAGE_MINIMUM_LENGTH)
		return sizeof(struct message_data);
	if (SKB_TYPE_LE32(skb) == cpu_to_le32(MESSAGE_HANDSHAKE_INITIATION) &&
	    skb->len == sizeof(struct message_handshake_initiation))
		return sizeof(struct message_handshake_initiation);
	if (SKB_TYPE_LE32(skb) == cpu_to_le32(MESSAGE_HANDSHAKE_RESPONSE) &&
	    skb->len == sizeof(struct message_handshake_response))
		return sizeof(struct message_handshake_response);
	if (SKB_TYPE_LE32(skb) == cpu_to_le32(MESSAGE_HANDSHAKE_COOKIE) &&
	    skb->len == sizeof(struct message_handshake_cookie))
		return sizeof(struct message_handshake_cookie);
	return 0;
}

static int prepare_skb_header(struct sk_buff *skb, struct wg_device *wg)
{
	size_t data_offset, data_len, header_len;
	struct udphdr *udp;

	if (unlikely(!wg_check_packet_protocol(skb) ||
		     skb_transport_header(skb) < skb->head ||
		     (skb_transport_header(skb) + sizeof(struct udphdr)) >
			     skb_tail_pointer(skb)))
		return -EINVAL; /* Bogus IP header */
	udp = udp_hdr(skb);
	data_offset = (u8 *)udp - skb->data;
	if (unlikely(data_offset > U16_MAX ||
		     data_offset + sizeof(struct udphdr) > skb->len))
		/* Packet has offset at impossible location or isn't big enough
		 * to have UDP fields.
		 */
		return -EINVAL;
	#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 1, 5)
	data_len = ntohs(udp->len);
	#else
	data_len = udp_get_len_short(udp);
	#endif
	if (unlikely(data_len < sizeof(struct udphdr) ||
		     data_len > skb->len - data_offset))
		/* UDP packet is reporting too small of a size or lying about
		 * its size.
		 */
		return -EINVAL;
	data_len -= sizeof(struct udphdr);
	data_offset = (u8 *)udp + sizeof(struct udphdr) - skb->data;
	if (unlikely(!pskb_may_pull(skb,
				data_offset + sizeof(struct message_header)) ||
		     pskb_trim(skb, data_len + data_offset) < 0))
		return -EINVAL;
	skb_pull(skb, data_offset);
	if (unlikely(skb->len != data_len))
		/* Final len does not agree with calculated len */
		return -EINVAL;
	header_len = validate_header_len(skb);
	if (unlikely(!header_len))
		return -EINVAL;
	__skb_push(skb, data_offset);
	if (unlikely(!pskb_may_pull(skb, data_offset + header_len)))
		return -EINVAL;
	__skb_pull(skb, data_offset);
	return 0;
}

static void wg_receive_handshake_packet(struct wg_device *wg,
					struct sk_buff *skb)
{
	enum cookie_mac_state mac_state;
	struct wg_peer *peer = NULL;
	/* This is global, so that our load calculation applies to the whole
	 * system. We don't care about races with it at all.
	 */
	static u64 last_under_load;
	bool packet_needs_cookie;
	bool under_load;

	if (SKB_TYPE_LE32(skb) == cpu_to_le32(MESSAGE_HANDSHAKE_COOKIE)) {
		net_dbg_skb_ratelimited("%s: Receiving cookie response from %pISpfsc\n",
					wg->dev->name, skb);
		wg_cookie_message_consume(
			(struct message_handshake_cookie *)skb->data, wg);
		return;
	}

	under_load = atomic_read(&wg->handshake_queue_len) >=
			INCOMING_HANDSHAKES_UNDER_LOAD;
	if (under_load) {
		last_under_load = ktime_get_coarse_boottime_ns();
	} else if (last_under_load) {
		under_load = !wg_birthdate_has_expired(last_under_load, 1);
		if (!under_load)
			last_under_load = 0;
	}
	mac_state = wg_cookie_validate_packet(&wg->cookie_checker, skb,
					      under_load);
	if ((under_load && mac_state == VALID_MAC_WITH_COOKIE) ||
	    (!under_load && mac_state == VALID_MAC_BUT_NO_COOKIE)) {
		packet_needs_cookie = false;
	} else if (under_load && mac_state == VALID_MAC_BUT_NO_COOKIE) {
		packet_needs_cookie = true;
	} else {
		net_dbg_skb_ratelimited("%s: Invalid MAC of handshake, dropping packet from %pISpfsc\n",
					wg->dev->name, skb);
		return;
	}

	switch (SKB_TYPE_LE32(skb)) {
	case cpu_to_le32(MESSAGE_HANDSHAKE_INITIATION): {
		struct message_handshake_initiation *message =
			(struct message_handshake_initiation *)skb->data;
		struct endpoint endpoint;

		if (packet_needs_cookie) {
			wg_packet_send_handshake_cookie(wg, skb,
							message->sender_index);
			return;
		}
		peer = wg_noise_handshake_consume_initiation(message, wg);
		if (unlikely(!peer)) {
			net_dbg_skb_ratelimited("%s: Invalid handshake initiation from %pISpfsc\n",
						wg->dev->name, skb);
			return;
		}
		wg_socket_set_peer_endpoint_from_skb(peer, skb);
		wg_socket_get_peer_endpoint(peer, &endpoint);
		net_dbg_ratelimited("%s: Receiving handshake initiation from peer %llu (%pISpfsc)\n",
				    wg->dev->name, peer->internal_id,
				    &endpoint.addr);
		wg_packet_send_handshake_response(peer);
		break;
	}
	case cpu_to_le32(MESSAGE_HANDSHAKE_RESPONSE): {
		struct message_handshake_response *message =
			(struct message_handshake_response *)skb->data;
		struct endpoint endpoint;

		if (packet_needs_cookie) {
			wg_packet_send_handshake_cookie(wg, skb,
							message->sender_index);
			return;
		}
		peer = wg_noise_handshake_consume_response(message, wg);
		if (unlikely(!peer)) {
			net_dbg_skb_ratelimited("%s: Invalid handshake response from %pISpfsc\n",
						wg->dev->name, skb);
			return;
		}
		wg_socket_set_peer_endpoint_from_skb(peer, skb);
		wg_socket_get_peer_endpoint(peer, &endpoint);
		net_dbg_ratelimited("%s: Receiving handshake response from peer %llu (%pISpfsc)\n",
				    wg->dev->name, peer->internal_id,
				    &endpoint.addr);
		if (wg_noise_handshake_begin_session(&peer->handshake,
						     &peer->keypairs)) {
			wg_timers_session_derived(peer);
			wg_timers_handshake_complete(peer);
			/* Calling this function will either send any existing
			 * packets in the queue and not send a keepalive, which
			 * is the best case, Or, if there's nothing in the
			 * queue, it will send a keepalive, in order to give
			 * immediate confirmation of the session.
			 */
			wg_packet_send_keepalive(peer);
		}
		break;
	}
	}

	if (unlikely(!peer)) {
		WARN(1, "Somehow a wrong type of packet wound up in the handshake queue!\n");
		return;
	}

	local_bh_disable();
	update_rx_control_stats(peer, skb->len);
	local_bh_enable();

	wg_timers_any_authenticated_packet_received(peer);
	wg_timers_any_authenticated_packet_traversal(peer);
	wg_peer_put(peer);
}

void wg_packet_handshake_receive_worker(struct work_struct *work)
{
	struct crypt_queue *queue = container_of(work, struct multicore_worker, work)->ptr;
	struct wg_device *wg = container_of(queue, struct wg_device, handshake_queue);
	struct sk_buff *skb;

	while ((skb = ptr_ring_consume_bh(&queue->ring)) != NULL) {
		wg_receive_handshake_packet(wg, skb);
		dev_kfree_skb(skb);
		atomic_dec(&wg->handshake_queue_len);
		cond_resched();
	}
}

static void keep_key_fresh(struct wg_peer *peer)
{
	struct noise_keypair *keypair;
	bool send;

	if (peer->sent_lastminute_handshake)
		return;

	rcu_read_lock_bh();
	keypair = rcu_dereference_bh(peer->keypairs.current_keypair);
	send = keypair && READ_ONCE(keypair->sending.is_valid) &&
	       keypair->i_am_the_initiator &&
	       wg_birthdate_has_expired(keypair->sending.birthdate,
			REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT);
	rcu_read_unlock_bh();

	if (unlikely(send)) {
		peer->sent_lastminute_handshake = true;
		wg_packet_send_queued_handshake_initiation(peer, false);
	}
}

static bool decrypt_packet(struct sk_buff *skb, struct noise_keypair *keypair,
			   bool *auth_failure)
{
	struct scatterlist sg[MAX_SKB_FRAGS + 8];
	struct sk_buff *trailer;
	unsigned int offset;
	int num_frags;

	*auth_failure = false;
	if (unlikely(!keypair))
		return false;

	if (unlikely(!READ_ONCE(keypair->receiving.is_valid) ||
		  wg_birthdate_has_expired(keypair->receiving.birthdate, REJECT_AFTER_TIME) ||
		  READ_ONCE(keypair->receiving_counter.counter) >= REJECT_AFTER_MESSAGES)) {
		WRITE_ONCE(keypair->receiving.is_valid, false);
		return false;
	}

	PACKET_CB(skb)->nonce =
		le64_to_cpu(((struct message_data *)skb->data)->counter);

	/* The window only moves forward, so a packet already behind it would be
	 * rejected after decryption. Dropping it first keeps a CPU that fell a
	 * window behind (e.g. under overload) from spending all its time
	 * decrypting packets it then rejects, and so never catching up.
	 */
	if (unlikely(COUNTER_WINDOW_SIZE + PACKET_CB(skb)->nonce + 1 <
		     READ_ONCE(keypair->receiving_counter.counter)))
		return false;
	/* We ensure that the network header is part of the packet before we
	 * call skb_cow_data, so that there's no chance that data is removed
	 * from the skb, so that later we can extract the original endpoint.
	 */
	offset = -skb_network_offset(skb);
	skb_push(skb, offset);
	num_frags = skb_cow_data(skb, 0, &trailer);
	offset += sizeof(struct message_data);
	skb_pull(skb, offset);
	if (unlikely(num_frags < 0 || num_frags > ARRAY_SIZE(sg)))
		return false;

	sg_init_table(sg, num_frags);
	if (skb_to_sgvec(skb, sg, 0, skb->len) <= 0)
		return false;

	if (!chacha20poly1305_decrypt_sg_inplace(sg, skb->len, NULL, 0,
					         PACKET_CB(skb)->nonce,
						 keypair->receiving.key)) {
		*auth_failure = true;
		return false;
	}

	/* Another ugly situation of pushing and pulling the header so as to
	 * keep endpoint information intact.
	 */
	skb_push(skb, offset);
	if (pskb_trim(skb, skb->len - noise_encrypted_len(0)))
		return false;
	skb_pull(skb, offset);

	return true;
}

/* This is RFC6479, a replay detection bitmap algorithm that avoids bitshifts */
static bool __counter_validate(struct noise_replay_counter *counter,
			       u64 their_counter)
{
	unsigned long index, index_current, top, i;
	bool ret = false;

	if (unlikely(counter->counter >= REJECT_AFTER_MESSAGES + 1 ||
		     their_counter >= REJECT_AFTER_MESSAGES))
		goto out;

	++their_counter;

	if (unlikely((COUNTER_WINDOW_SIZE + their_counter) <
		     counter->counter))
		goto out;

	index = their_counter >> ilog2(BITS_PER_LONG);

	if (likely(their_counter > counter->counter)) {
		index_current = counter->counter >> ilog2(BITS_PER_LONG);
		top = min_t(unsigned long, index - index_current,
			    COUNTER_BITS_TOTAL / BITS_PER_LONG);
		for (i = 1; i <= top; ++i)
			counter->backtrack[(i + index_current) &
				((COUNTER_BITS_TOTAL / BITS_PER_LONG) - 1)] = 0;
		WRITE_ONCE(counter->counter, their_counter);
	}

	index &= (COUNTER_BITS_TOTAL / BITS_PER_LONG) - 1;
	ret = !test_and_set_bit(their_counter & (BITS_PER_LONG - 1),
				&counter->backtrack[index]);

out:
	return ret;
}

#ifdef DEBUG
static bool counter_validate(struct noise_replay_counter *counter,
			     u64 their_counter)
{
	bool ret;

	spin_lock_bh(&counter->lock);
	ret = __counter_validate(counter, their_counter);
	spin_unlock_bh(&counter->lock);
	return ret;
}
#endif

#include "selftest/counter.c"

static void wg_peer_rx_extra_port(struct wg_peer *peer)
{
	unsigned long now = jiffies;

	if (READ_ONCE(peer->tx_single_port_seen) != now)
		WRITE_ONCE(peer->tx_single_port_seen, now);
	if (READ_ONCE(peer->tx_single_port))
		return;
	WRITE_ONCE(peer->tx_single_port, true);
	net_dbg_ratelimited("%s: Peer %llu roams to our extra source ports; sending its data from the listen port only\n",
			    peer->device->dev->name, peer->internal_id);
}

static void wg_packet_consume_data_done(struct wg_peer *peer,
					struct napi_struct *napi,
					struct sk_buff *skb,
					struct endpoint *endpoint)
{
	struct net_device *dev = peer->device->dev;
	struct noise_keypair *keypair = PACKET_CB(skb)->keypair;
	struct endpoint peer_endpoint;
	u64 nonce = PACKET_CB(skb)->nonce;
	unsigned int len, len_before_trim;

	spin_lock_bh(&peer->rx_endpoint_lock);
	if (keypair->internal_id > peer->rx_endpoint_keypair_id ||
	    (keypair->internal_id == peer->rx_endpoint_keypair_id &&
	     nonce > peer->rx_endpoint_counter)) {
		peer->rx_endpoint_keypair_id = keypair->internal_id;
		peer->rx_endpoint_counter = nonce;
		wg_socket_set_peer_endpoint_from_data(peer, endpoint);
	}
	spin_unlock_bh(&peer->rx_endpoint_lock);

	if (unlikely(wg_noise_received_with_keypair(&peer->keypairs,
						    PACKET_CB(skb)->keypair))) {
		wg_timers_handshake_complete(peer);
		wg_packet_send_staged_packets(peer);
	}

	keep_key_fresh(peer);

	wg_timers_any_authenticated_packet_received(peer);
	wg_timers_any_authenticated_packet_traversal(peer);

	/* A packet with length 0 is a keepalive packet */
	if (unlikely(!skb->len)) {
		update_rx_data_stats(peer, message_data_len(0));
		wg_socket_get_peer_endpoint(peer, &peer_endpoint);
		net_dbg_ratelimited("%s: Receiving keepalive packet from peer %llu (%pISpfsc)\n",
				    dev->name, peer->internal_id,
				    &peer_endpoint.addr);
		goto packet_processed;
	}

	wg_timers_data_received(peer);

	if (unlikely(skb_network_header(skb) < skb->head))
		goto dishonest_packet_size;
	if (unlikely(!(pskb_network_may_pull(skb, sizeof(struct iphdr)) &&
		       (ip_hdr(skb)->version == 4 ||
			(ip_hdr(skb)->version == 6 &&
			 pskb_network_may_pull(skb, sizeof(struct ipv6hdr)))))))
		goto dishonest_packet_type;

	skb->dev = dev;
	/* We've already verified the Poly1305 auth tag, which means this packet
	 * was not modified in transit. We can therefore tell the networking
	 * stack that all checksums of every layer of encapsulation have already
	 * been checked "by the hardware" and therefore is unnecessary to check
	 * again in software.
	 */
	skb->ip_summed = CHECKSUM_UNNECESSARY;
	skb->csum_level = ~0; /* All levels */
	skb->protocol = ip_tunnel_parse_protocol(skb);
	if (skb->protocol == htons(ETH_P_IP)) {
		len = ntohs(ip_hdr(skb)->tot_len);
		if (unlikely(len < sizeof(struct iphdr)))
			goto dishonest_packet_size;
		INET_ECN_decapsulate(skb, PACKET_CB(skb)->ds, ip_hdr(skb)->tos);
	} else if (skb->protocol == htons(ETH_P_IPV6)) {
		len = ntohs(ipv6_hdr(skb)->payload_len) +
		      sizeof(struct ipv6hdr);
		INET_ECN_decapsulate(skb, PACKET_CB(skb)->ds, ipv6_get_dsfield(ipv6_hdr(skb)));
	} else {
		goto dishonest_packet_type;
	}

	if (unlikely(len > skb->len))
		goto dishonest_packet_size;
	len_before_trim = skb->len;
	if (unlikely(pskb_trim(skb, len)))
		goto packet_processed;

	/*
	 * Ordered receive-side policy: the first matching allowedroute for this
	 * peer decides whether the decrypted packet is accepted.
	 */
	if (unlikely(!wg_allowedroutes_check(peer, skb)))
		goto dishonest_packet_peer;

	update_rx_data_stats(peer, message_data_len(len_before_trim));
	napi_gro_receive(napi, skb);
	return;

dishonest_packet_peer:
	wg_socket_get_peer_endpoint(peer, &peer_endpoint);
	net_dbg_skb_ratelimited("%s: Packet does not match receive policy (%pISc) from peer %llu (%pISpfsc)\n",
				dev->name, skb, peer->internal_id,
				&peer_endpoint.addr);
	DEV_STATS_INC(dev, rx_errors);
	DEV_STATS_INC(dev, rx_frame_errors);
	goto packet_processed;
dishonest_packet_type:
	wg_socket_get_peer_endpoint(peer, &peer_endpoint);
	net_dbg_ratelimited("%s: Packet is neither ipv4 nor ipv6 from peer %llu (%pISpfsc)\n",
			    dev->name, peer->internal_id, &peer_endpoint.addr);
	DEV_STATS_INC(dev, rx_errors);
	DEV_STATS_INC(dev, rx_frame_errors);
	goto packet_processed;
dishonest_packet_size:
	wg_socket_get_peer_endpoint(peer, &peer_endpoint);
	net_dbg_ratelimited("%s: Packet has incorrect size from peer %llu (%pISpfsc)\n",
			    dev->name, peer->internal_id, &peer_endpoint.addr);
	DEV_STATS_INC(dev, rx_errors);
	DEV_STATS_INC(dev, rx_length_errors);
	goto packet_processed;
packet_processed:
	dev_kfree_skb(skb);
}

/* At most 64: the poll keeps one validity bit per packet in a u64. */
#define WG_RX_REPLAY_BATCH_MAX 64

/* Kept out of line: decrypt_packet()'s scatterlist would otherwise land in
 * the frame of wg_packet_consume_data(), on the NIC softirq's stack.
 */
static noinline enum packet_state wg_packet_decrypt_one(struct sk_buff *skb)
{
	bool auth_failure;
	bool decrypted = decrypt_packet(skb, PACKET_CB(skb)->keypair, &auth_failure);

	if (unlikely(!decrypted)) {
		struct net_device *dev = PACKET_PEER(skb)->device->dev;

		if (auth_failure)
			DEV_STATS_INC(dev, rx_errors);
		else
			DEV_STATS_INC(dev, rx_dropped);
	}
	return likely(decrypted) ? PACKET_STATE_CRYPTED : PACKET_STATE_DEAD;
}

/* RX channels.
 *
 * The CPU that receives an outer packet, picked by the NIC's RSS or by RPS,
 * checks its WireGuard header, queues handshakes to their workers and drops
 * junk, all stateless, then maps a data packet's outer flow hash to a CPU, as
 * RSS would with one queue per CPU. That CPU's channel runs the rest of the
 * receive path in its NAPI, in softirq: keypair lookup, decryption, replay
 * check and delivery; no ring, no worker wakeup, no per-peer reorder queue.
 * NICs often have fewer RSS queues than CPUs, or hash UDP by addresses only:
 * the receiving CPUs only run the IP and UDP layers, check, hash and hand
 * packets over, and all CPUs do the rest. The hash is this module's own, of
 * the outer addresses and ports, not skb->hash: that one is reused as is when
 * flagged L4 or software, so it can be a driver's address-only hash
 * misreported as L4, or one inherited from the sender over veth or loopback,
 * where WireGuard keeps the inner packet's hash on the outer one. An outer
 * flow is received on one CPU and mapped to one channel, so it stays in
 * order; only an
 * RSS or RPS change, or a CPU going on or offline, remaps flows. Moving flows
 * by load instead, even only while a CPU was saturated, cost throughput and
 * drops: a flow can only move with no packet of it left undelivered, which a
 * saturated flow never is.
 *
 * A packet mapped to the receiving CPU is queued to its channel as is. The
 * others are staged as received, without atomics or references,
 * and handed over at 64, or when the receiving CPU's own NAPI runs, at the end
 * of its softirq round: one list splice, one count and at most one wakeup per target channel. Waking
 * takes the target NAPI's scheduled state first, so an IPI is sent only to an
 * idle channel, as with TX. A poll takes a batch of either, and runs each
 * step over the whole batch before the next: lookups, decryption, replay
 * checks, delivery; each step's code stays in cache. rx_spread=0 keeps every
 * packet on its receiving CPU, for NICs whose RSS already spreads flows over
 * all CPUs.
 *
 * A peer that sends from one port (stock WireGuard) is one outer flow, so one
 * CPU decrypts it; this module's peers send from src_ports ports.
 * The replay window stays per keypair; channels validate in batches under its
 * lock at delivery. The stock replay bitmap is exact in any validation order,
 * so channels can validate concurrently; a packet left more than a window
 * behind by other CPUs is rejected as too old, as if it had arrived that late.
 * That bounds the queues: a peer's packets can wait in every channel at once,
 * so the channels' queues together must stay well within the window.
 */
enum {
	/* Packets waiting in a channel, received here or on other CPUs, each:
	 * 4096 is several ms of one CPU's decryption, and 32 CPUs' worth is
	 * the replay window. More CPUs add capacity, not depth.
	 */
	WG_RX_CHANNEL_QUEUE_MAX = 4096,
	/* Packets a receiving CPU stages before handing them over. */
	WG_RX_CHANNEL_STAGE_MAX = 64
};
static_assert(WG_RX_CHANNEL_QUEUE_MAX * 32 <= COUNTER_WINDOW_SIZE + 64);

static bool wg_rx_spread = true;
module_param_named(rx_spread, wg_rx_spread, bool, 0644);
MODULE_PARM_DESC(rx_spread,
		 "Process each outer flow on the CPU its hash maps to, as RSS over all CPUs would (0: on the CPU that received it)");

/* The outer flow's hash, from the IP and UDP headers the UDP layer pulled. */
static u32 wg_rx_outer_hash(struct sk_buff *skb)
{
	static u32 seed __read_mostly;
	const struct udphdr *udp = udp_hdr(skb);
	u32 ports = (u32)ntohs(udp->source) << 16 | ntohs(udp->dest);

	net_get_random_once(&seed, sizeof(seed));
	if (skb->protocol == htons(ETH_P_IP))
		return jhash_3words(ip_hdr(skb)->saddr, ip_hdr(skb)->daddr, ports, seed);
	return jhash_3words(ipv6_addr_hash(&ipv6_hdr(skb)->saddr),
			    ipv6_addr_hash(&ipv6_hdr(skb)->daddr), ports, seed);
}

/* The CPU whose channel processes skb, as received, or -1 for this one. */
static int wg_rx_channel_cpu(struct sk_buff *skb)
{
	if (!READ_ONCE(wg_rx_spread) ||
	    (skb->protocol != htons(ETH_P_IP) && skb->protocol != htons(ETH_P_IPV6)))
		return -1;
	return wg_channel_cpu(wg_rx_outer_hash(skb));
}

/* Takes references to the keypair and peer of a data packet. Returns false
 * once skb is freed.
 */
static bool wg_packet_consume_data(struct wg_device *wg, struct sk_buff *skb)
{
	__le32 idx = ((struct message_data *)skb->data)->key_idx;
	struct wg_peer *peer = NULL;

	rcu_read_lock_bh();
	PACKET_CB(skb)->keypair =
		(struct noise_keypair *)wg_index_hashtable_lookup(
			wg->index_hashtable, INDEX_HASHTABLE_KEYPAIR, idx,
			&peer);
	if (unlikely(!wg_noise_keypair_get(PACKET_CB(skb)->keypair)))
		goto err_keypair;

	if (unlikely(READ_ONCE(peer->is_dead)))
		goto err;
	rcu_read_unlock_bh();
	return true;

err:
	wg_noise_keypair_put(PACKET_CB(skb)->keypair, false);
err_keypair:
	rcu_read_unlock_bh();
	wg_peer_put(peer);
	dev_kfree_skb(skb);
	return false;
}

/* Queues a handshake packet to the handshake workers, or drops it. */
static void wg_packet_receive_handshake(struct wg_device *wg, struct sk_buff *skb)
{
	int cpu, ret = -EBUSY;

	if (unlikely(!rng_is_initialized()))
		goto drop;
	if (atomic_read(&wg->handshake_queue_len) > MAX_QUEUED_INCOMING_HANDSHAKES / 2) {
		if (spin_trylock_bh(&wg->handshake_queue.ring.producer_lock)) {
			ret = __ptr_ring_produce(&wg->handshake_queue.ring, skb);
			spin_unlock_bh(&wg->handshake_queue.ring.producer_lock);
		}
	} else
		ret = ptr_ring_produce_bh(&wg->handshake_queue.ring, skb);
	if (ret) {
	drop:
		net_dbg_skb_ratelimited("%s: Dropping handshake packet from %pISpfsc\n",
					wg->dev->name, skb);
		goto err;
	}
	atomic_inc(&wg->handshake_queue_len);
	cpu = wg_cpumask_next_online(&wg->handshake_queue.last_cpu);
	/* Queues up a call to packet_process_queued_handshake_packets(skb): */
	queue_work_on(cpu, wg->handshake_receive_wq,
		      &per_cpu_ptr(wg->handshake_queue.worker, cpu)->work);
	return;

err:
	dev_kfree_skb(skb);
}

/* Accounts count more packets to ch's remote list, or returns false at its
 * cap.
 */
static bool wg_rx_channel_reserve(struct wg_rx_channel *ch, unsigned int count)
{
	int queued = atomic_add_return(count, &ch->remote_queued);

	if (likely(queued <= WG_RX_CHANNEL_QUEUE_MAX || queued == count))
		return true;
	atomic_sub(count, &ch->remote_queued);
	return false;
}

/* Hands the packets staged on the CPU of self, as received, to their
 * channels, in order.
 */
static void wg_rx_channel_flush(struct wg_rx_channel *self)
{
	struct sk_buff *rest = self->staged, *skb, *next, **link;
	unsigned int count, dropped = 0;

	self->staged = NULL;
	self->staged_tail = &self->staged;
	self->staged_count = 0;

	/* One channel at a time: the first packet's, taking its packets
	 * newest first, the order of an llist.
	 */
	while (rest) {
		u16 cpu = PACKET_CB(rest)->rx_cpu;
		struct wg_rx_channel *ch = per_cpu_ptr(self->wg->rx_channels, cpu);
		struct llist_node *first = NULL, *last = NULL;

		count = 0;
		for (link = &rest, skb = rest; skb; skb = next) {
			next = skb->next;
			if (PACKET_CB(skb)->rx_cpu != cpu) {
				link = &skb->next;
				continue;
			}
			*link = next;
			++count;
			skb->ll_node.next = first;
			first = &skb->ll_node;
			if (!last)
				last = first;
		}
		if (unlikely(!wg_rx_channel_reserve(ch, count))) {
			llist_for_each_entry_safe(skb, next, first, ll_node) {
				kfree_skb(skb);
				++dropped;
			}
			continue;
		}
		if (llist_add_batch(first, last, &ch->remote))
			wg_channel_wake(&ch->napi, &ch->csd, ch->cpu, ch == self);
	}
	if (unlikely(dropped))
		DEV_STATS_ADD(self->wg->dev, rx_dropped, dropped);
}

/* From the UDP socket's encap_rcv, in the receive softirq. */
void wg_packet_receive(struct wg_device *wg, struct sk_buff *skb)
{
	struct wg_rx_channel *self = this_cpu_ptr(wg->rx_channels);
	int cpu;

	if (unlikely(prepare_skb_header(skb, wg) < 0)) {
		dev_kfree_skb(skb);
		return;
	}
	if (unlikely(SKB_TYPE_LE32(skb) != cpu_to_le32(MESSAGE_DATA))) {
		wg_packet_receive_handshake(wg, skb);
		return;
	}
	PACKET_CB(skb)->ds = ip_tunnel_get_dsfield(ip_hdr(skb), skb);
	cpu = wg_rx_channel_cpu(skb);
	if (cpu >= 0 && cpu != self->cpu) {
		PACKET_CB(skb)->rx_cpu = cpu;
		skb->next = NULL;
		*self->staged_tail = skb;
		self->staged_tail = &skb->next;
		if (!self->staged_count++)
			napi_schedule(&self->napi);
		else if (self->staged_count >= WG_RX_CHANNEL_STAGE_MAX)
			wg_rx_channel_flush(self);
		return;
	}
	if (unlikely(skb_queue_len(&self->queue) >= WG_RX_CHANNEL_QUEUE_MAX)) {
		DEV_STATS_INC(wg->dev, rx_dropped);
		kfree_skb(skb);
		return;
	}
	__skb_queue_tail(&self->queue, skb);
	napi_schedule(&self->napi);
}

/* Takes packets received on other CPUs into batch, up to max in all. */
static unsigned int wg_rx_channel_take_remote(struct wg_rx_channel *ch,
					      struct sk_buff **batch,
					      unsigned int count, unsigned int max)
{
	struct llist_node *nodes = llist_del_all(&ch->remote);
	struct sk_buff *skb, *next;
	unsigned int taken = 0;

	if (nodes) {
		nodes = llist_reverse_order(nodes);
		llist_for_each_entry_safe(skb, next, nodes, ll_node)
			__skb_queue_tail(&ch->backlog, skb);
	}
	while (count < max && (skb = __skb_dequeue(&ch->backlog)) != NULL) {
		++taken;
		batch[count++] = skb;
	}
	if (taken)
		atomic_sub(taken, &ch->remote_queued);
	return count;
}

static int wg_rx_channel_poll(struct napi_struct *napi, int budget)
{
	struct wg_rx_channel *ch = container_of(napi, struct wg_rx_channel, napi);
	struct sk_buff *batch[WG_RX_REPLAY_BATCH_MAX];
	u64 counter_valid = 0;
	unsigned int taken, count, i, j, k;
	struct endpoint endpoint;
	struct sk_buff *skb;

	/* Only this CPU's receive path stages here; after it went offline,
	 * none does, wherever this NAPI now runs.
	 */
	if (ch->staged)
		wg_rx_channel_flush(ch);
	budget = min_t(int, budget, WG_RX_REPLAY_BATCH_MAX);
	/* Other CPUs' packets get at least half the budget while this CPU's
	 * own are waiting too, and the rest of it otherwise.
	 */
	count = wg_rx_channel_take_remote(ch, batch, 0,
					  skb_queue_empty(&ch->queue) ? budget : budget / 2);
	while (count < budget && (skb = __skb_dequeue(&ch->queue)) != NULL)
		batch[count++] = skb;
	if (count < budget)
		count = wg_rx_channel_take_remote(ch, batch, count, budget);
	taken = count;

	for (i = count = 0; i < taken; ++i) {
		if (wg_packet_consume_data(ch->wg, batch[i]))
			batch[count++] = batch[i];
	}
	for (i = 0; i < count; ++i)
		atomic_set(&PACKET_CB(batch[i])->state, wg_packet_decrypt_one(batch[i]));

	/* Runs of one keypair: one replay lock and one reference drop each. */
	for (i = 0; i < count; i = j) {
		struct noise_keypair *keypair = PACKET_CB(batch[i])->keypair;
		struct noise_replay_counter *counter = &keypair->receiving_counter;
		struct wg_peer *peer = keypair->entry.peer;
		struct net_device *dev = peer->device->dev;
		bool dead = READ_ONCE(peer->is_dead);

		for (j = i + 1; j < count && PACKET_CB(batch[j])->keypair == keypair; ++j)
			;
		spin_lock(&counter->lock);
		for (k = i; k < j; ++k)
			if (atomic_read(&PACKET_CB(batch[k])->state) == PACKET_STATE_CRYPTED &&
			    __counter_validate(counter, PACKET_CB(batch[k])->nonce))
				counter_valid |= BIT_ULL(k);
		spin_unlock(&counter->lock);

		for (k = i; k < j; ++k) {
			skb = batch[k];
			if (unlikely(!(counter_valid & BIT_ULL(k)) || dead)) {
				if (atomic_read(&PACKET_CB(skb)->state) == PACKET_STATE_CRYPTED && !dead) {
					DEV_STATS_INC(dev, rx_dropped);
					net_dbg_ratelimited("%s: Packet has invalid nonce %llu (max %llu)\n",
							    dev->name, PACKET_CB(skb)->nonce,
							    READ_ONCE(counter->counter));
				}
				dev_kfree_skb(skb);
				continue;
			}
			if (unlikely(wg_socket_endpoint_from_skb(&endpoint, skb))) {
				DEV_STATS_INC(dev, rx_dropped);
				dev_kfree_skb(skb);
				continue;
			}
			if (unlikely(udp_hdr(skb)->dest !=
				     htons(READ_ONCE(peer->device->incoming_port))))
				wg_peer_rx_extra_port(peer);
			wg_reset_packet(skb, false);
			wg_packet_consume_data_done(peer, napi, skb, &endpoint);
		}
		wg_noise_keypair_put_many(keypair, j - i);
		wg_peer_put_many(peer, j - i);
	}
	if (taken < budget)
		napi_complete_done(napi, taken);
	return taken;
}

int wg_rx_channels_init(struct wg_device *wg)
{
	int cpu;

	wg->napi_dev = alloc_netdev_dummy(0);
	if (!wg->napi_dev)
		return -ENOMEM;
	wg->rx_channels = alloc_percpu(struct wg_rx_channel);
	if (!wg->rx_channels) {
		wg_free_netdev_dummy(wg->napi_dev);
		return -ENOMEM;
	}
	for_each_possible_cpu(cpu) {
		struct wg_rx_channel *ch = per_cpu_ptr(wg->rx_channels, cpu);

		ch->wg = wg;
		ch->cpu = cpu;
		ch->staged_tail = &ch->staged;
		init_llist_head(&ch->remote);
		INIT_CSD(&ch->csd, wg_channel_kick, &ch->napi);
		skb_queue_head_init(&ch->queue);
		skb_queue_head_init(&ch->backlog);
		set_bit(NAPI_STATE_NO_BUSY_POLL, &ch->napi.state);
		netif_napi_add(wg->napi_dev, &ch->napi, wg_rx_channel_poll);
		napi_enable(&ch->napi);
	}
	return 0;
}

/* After the sockets are closed: nothing receives any more. */
void wg_rx_channels_free(struct wg_device *wg)
{
	struct sk_buff *skb, *next;
	int cpu;

	/* Each waits for a poll already scheduled, and for the IPI that
	 * schedules it; all before any purge, as a poll hands staged packets
	 * to other channels.
	 */
	for_each_possible_cpu(cpu)
		napi_disable(&per_cpu_ptr(wg->rx_channels, cpu)->napi);
	for_each_possible_cpu(cpu) {
		struct wg_rx_channel *ch = per_cpu_ptr(wg->rx_channels, cpu);

		for (skb = ch->staged; skb; skb = next) {
			next = skb->next;
			kfree_skb(skb);
		}
		ch->staged = NULL;
		llist_for_each_entry_safe(skb, next, llist_del_all(&ch->remote), ll_node)
			kfree_skb(skb);
		__skb_queue_purge(&ch->backlog);
		__skb_queue_purge(&ch->queue);
		__netif_napi_del(&ch->napi);
	}
	synchronize_net();
	free_percpu(wg->rx_channels);
	wg_free_netdev_dummy(wg->napi_dev);
}
