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

#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/slab.h>
#include <linux/udp.h>
#include <linux/version.h>
#include <net/ip_tunnels.h>

/* Must be called with bh disabled from the handshake worker or RX NAPI. */
static void update_rx_control_stats(struct wg_peer *peer, size_t len)
{
	dev_sw_netstats_rx_add(peer->device->dev, len);
	atomic64_add(len, &peer->control_rx_bytes);
}

static void update_rx_data_stats(struct wg_peer *peer,
				 struct wg_rx_shard *shard, size_t len)
{
	dev_sw_netstats_rx_add(peer->device->dev, len);
	u64_stats_update_begin(&shard->rx_bytes_syncp);
	u64_stats_add(&shard->rx_bytes, len);
	u64_stats_update_end(&shard->rx_bytes_syncp);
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

	while ((skb = ptr_ring_consume_bh(&queue->rings[0])) != NULL) {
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

static void wg_packet_consume_data_done(struct wg_peer *peer,
					struct wg_rx_shard *shard,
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
		update_rx_data_stats(peer, shard, message_data_len(0));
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

	napi_gro_receive(&shard->napi, skb);
	update_rx_data_stats(peer, shard, message_data_len(len_before_trim));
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

static u64 wg_packet_rx_pending_floor(struct wg_peer *peer,
				      struct noise_keypair *keypair)
{
	struct noise_replay_counter *counter = &keypair->receiving_counter;
	u64 floor = U64_MAX;
	unsigned int i;
	unsigned int shard_count = smp_load_acquire(&peer->rx_shard_count);

	for (i = 0; i < shard_count; ++i) {
		struct wg_rx_shard *shard = i ?
			&peer->rx_shards_extra[i - 1] : &peer->rx_shard0;
		struct sk_buff *skb;
		u64 shard_floor = U64_MAX;

		/* Enqueue lowers the floor under this same lock. */
		spin_lock(&shard->queue.lock);
		skb_queue_walk(&shard->queue, skb) {
			if (PACKET_CB(skb)->keypair == keypair &&
			    atomic_read_acquire(&PACKET_CB(skb)->state) !=
				    PACKET_STATE_DEAD)
				shard_floor = min(shard_floor,
						  PACKET_CB(skb)->nonce);
		}
		noise_replay_floor_set(counter, i, shard_floor);
		spin_unlock(&shard->queue.lock);
		floor = min(floor, shard_floor);
	}
	return floor;
}

/* Lockless: a concurrent enqueue missed here is ordered after this batch, the
 * same as a packet arriving late, so stock replay-window semantics still hold.
 * A stale-low floor only causes an extra rescan.
 */
static u64 wg_packet_rx_pending_floor_cached(
	struct noise_replay_counter *counter)
{
	u64 floor = U64_MAX;
	unsigned int i;

	for (i = 0; i < WG_RX_MAX_SHARDS; ++i)
		floor = min(floor, noise_replay_floor_read(counter, i));
	return floor;
}

static bool wg_packet_rx_counter_distance_safe(u64 floor, u64 nonce)
{
	return floor == U64_MAX || nonce <= floor ||
	       nonce - floor <= COUNTER_WINDOW_SIZE / 2;
}

#define WG_RX_REPLAY_BATCH_MAX 64
/* How many packets past the batch limit dequeue may look at, to bypass flows
 * blocked by an undecrypted head; bounds the walk so it stays O(1) per call.
 */
#define WG_RX_SCAN_LOOKAHEAD 64

static u64 wg_packet_rx_counter_batch_floor(struct sk_buff **batch,
					    unsigned int count)
{
	u64 floor = U64_MAX;
	unsigned int i;

	for (i = 0; i < count; ++i)
		floor = min(floor, PACKET_CB(batch[i])->nonce);
	return floor;
}

static unsigned int wg_packet_rx_counter_validate_batch(
	struct wg_peer *peer, struct sk_buff **batch, bool *valid,
	unsigned int count)
{
	struct noise_keypair *keypair = PACKET_CB(batch[0])->keypair;
	struct noise_replay_counter *counter = &keypair->receiving_counter;
	unsigned int i = 0;

	while (i < count) {
		u64 floor;

		spin_lock(&counter->lock);
		floor = wg_packet_rx_pending_floor_cached(counter);
		if (!wg_packet_rx_counter_distance_safe(
			    floor, PACKET_CB(batch[i])->nonce)) {
			/* The queue walk can be long; recheck floors after it. */
			spin_unlock(&counter->lock);
			wg_packet_rx_pending_floor(peer, keypair);
			spin_lock(&counter->lock);
			floor = wg_packet_rx_pending_floor_cached(counter);
			if (!wg_packet_rx_counter_distance_safe(
				    floor, PACKET_CB(batch[i])->nonce)) {
				if (floor == wg_packet_rx_counter_batch_floor(batch, i)) {
					spin_unlock(&counter->lock);
					return i;
				}
				valid[i++] = false;
				spin_unlock(&counter->lock);
				continue;
			}
		}

		do {
			valid[i] = __counter_validate(
				counter, PACKET_CB(batch[i])->nonce);
			++i;
		} while (i < count &&
			 wg_packet_rx_counter_distance_safe(
				 floor,
				 PACKET_CB(batch[i])->nonce));
		spin_unlock(&counter->lock);
	}
	return count;
}

static unsigned int wg_packet_rx_dequeue_ready(struct wg_peer *peer,
					       struct wg_rx_shard *shard,
					       struct sk_buff **batch,
					       bool *counter_valid,
					       unsigned int limit)
{
	u32 blocked_hashes[WG_MAX_SRC_PORTS];
	unsigned int blocked_count = 0, batch_count = 0, scanned = 0, i;
	bool blocked_overflow = false;
	struct sk_buff *skb;
	struct noise_keypair *keypair = NULL;
	enum packet_state state;
	bool single_shard;

	if (!limit)
		return 0;

retry:
	single_shard = smp_load_acquire(&peer->rx_shard_count) == 1;
	if (single_shard) {
		spin_lock_bh(&peer->rx_queue_lock);
		if (peer->rx_shard_count != 1) {
			spin_unlock_bh(&peer->rx_queue_lock);
			goto retry;
		}
	}

	spin_lock(&shard->queue.lock);
	skb_queue_walk(&shard->queue, skb) {
		if (++scanned > limit + WG_RX_SCAN_LOOKAHEAD)
			break;
		state = atomic_read_acquire(&PACKET_CB(skb)->state);
		if (state == PACKET_STATE_DEAD) {
			if (!batch_count)
				batch[batch_count++] = skb;
			break;
		}
		if (state == PACKET_STATE_UNCRYPTED) {
			for (i = 0; i < blocked_count; ++i) {
				if (blocked_hashes[i] == PACKET_CB(skb)->rx_flow_hash)
					break;
			}
			if (i == blocked_count) {
				if (blocked_count < ARRAY_SIZE(blocked_hashes))
					blocked_hashes[blocked_count++] =
						PACKET_CB(skb)->rx_flow_hash;
				else
					blocked_overflow = true;
			}
			continue;
		}
		if (blocked_overflow)
			continue;
		for (i = 0; i < blocked_count; ++i) {
			if (blocked_hashes[i] == PACKET_CB(skb)->rx_flow_hash)
				break;
		}
		if (i != blocked_count)
			continue;
		if (!batch_count)
			keypair = PACKET_CB(skb)->keypair;
		else if (PACKET_CB(skb)->keypair != keypair)
			break;
		batch[batch_count++] = skb;
		if (batch_count >= limit)
			break;
	}
	spin_unlock(&shard->queue.lock);

	if (!batch_count) {
		if (single_shard)
			spin_unlock_bh(&peer->rx_queue_lock);
		return 0;
	}

	state = atomic_read_acquire(&PACKET_CB(batch[0])->state);
	if (state == PACKET_STATE_CRYPTED) {
		batch_count = wg_packet_rx_counter_validate_batch(
			peer, batch, counter_valid, batch_count);
		for (i = 0; i < batch_count; ++i) {
			if (!counter_valid[i])
				DEV_STATS_INC(peer->device->dev, rx_dropped);
		}
	} else {
		counter_valid[0] = false;
	}

	spin_lock(&shard->queue.lock);
	for (i = 0; i < batch_count; ++i) {
		__skb_unlink(batch[i], &shard->queue);
		atomic_dec(&shard->queue_count);
		atomic_inc(&peer->rx_active);
	}
	spin_unlock(&shard->queue.lock);
	if (single_shard)
		spin_unlock_bh(&peer->rx_queue_lock);
	return batch_count;
}

#ifdef DEBUG
bool __init wg_packet_rx_selftest(void)
{
	struct wg_peer *peer;
	struct noise_keypair *keypair;
	struct sk_buff *head, *same_flow, *other_flow;
	struct sk_buff *head_expected, *same_flow_expected, *other_flow_expected;
	struct sk_buff *batch[3];
	bool counter_valid[ARRAY_SIZE(batch)];
	atomic_t queue_counts[2];
	unsigned int batch_count = 0, validated_count, i;
	bool success = false;

	if (wg_packet_rx_counter_distance_safe(0, COUNTER_WINDOW_SIZE / 2 + 1) ||
	    !wg_packet_rx_counter_distance_safe(0, COUNTER_WINDOW_SIZE / 2) ||
	    !wg_packet_rx_counter_distance_safe(2, 1) ||
	    !wg_packet_rx_counter_distance_safe(U64_MAX, U64_MAX - 1))
		goto err_distance;

	atomic_set(&queue_counts[0], MAX_QUEUED_PACKETS_RX_PER_SHARD - 1);
	atomic_set(&queue_counts[1], 0);
	if (!wg_rx_queue_reserve(&queue_counts[0]) ||
	    wg_rx_queue_reserve(&queue_counts[0]) ||
	    atomic_read(&queue_counts[0]) != MAX_QUEUED_PACKETS_RX_PER_SHARD ||
	    !wg_rx_queue_reserve(&queue_counts[1]) ||
	    atomic_read(&queue_counts[1]) != 1)
		goto err_queue_cap;
	atomic_dec(&queue_counts[0]);
	if (!wg_rx_queue_reserve(&queue_counts[0]))
		goto err_queue_cap;

	peer = kzalloc(sizeof(*peer), GFP_KERNEL);
	if (peer) {
		spin_lock_init(&peer->rx_queue_lock);
		skb_queue_head_init(&peer->rx_shard0.queue);
		atomic_set(&peer->rx_shard0.queue_count, 0);
	}
	keypair = kvzalloc(sizeof(*keypair), GFP_KERNEL);
	head = alloc_skb(0, GFP_KERNEL);
	same_flow = alloc_skb(0, GFP_KERNEL);
	other_flow = alloc_skb(0, GFP_KERNEL);
	if (!peer || !keypair || !head || !same_flow || !other_flow)
		goto out;

	peer->rx_shard_count = 1;
	peer->rx_shard0.peer = peer;
	atomic_set(&peer->rx_active, 0);
	noise_replay_counter_init(&keypair->receiving_counter);
	noise_replay_floor_set(&keypair->receiving_counter, 0, 100);
	noise_replay_floor_set(&keypair->receiving_counter, 1, 50);
	if (wg_packet_rx_pending_floor_cached(
		    &keypair->receiving_counter) != 50)
		goto err_floor;
	noise_replay_floor_set(&keypair->receiving_counter, 0, 0);
	noise_replay_floor_set(&keypair->receiving_counter, 1, U64_MAX);

	batch[0] = head;
	batch[1] = same_flow;
	batch[2] = other_flow;
	for (i = 0; i < ARRAY_SIZE(batch); ++i) {
		PACKET_CB(batch[i])->keypair = keypair;
		PACKET_CB(batch[i])->nonce = COUNTER_WINDOW_SIZE + i;
	}
	PACKET_CB(batch[2])->nonce = COUNTER_WINDOW_SIZE;
	validated_count = wg_packet_rx_counter_validate_batch(
		peer, batch, counter_valid, ARRAY_SIZE(batch));
	if (validated_count != ARRAY_SIZE(batch) || !counter_valid[0] ||
	    !counter_valid[1] || counter_valid[2])
		goto out;
	batch_count = 0;

	memset(keypair->receiving_counter.backtrack, 0,
	       sizeof(keypair->receiving_counter.backtrack));
	keypair->receiving_counter.counter = 0;
	noise_replay_floor_set(&keypair->receiving_counter, 0, 0);

#define RX_TEST_PACKET(_skb, _nonce, _hash, _state) do { \
	PACKET_CB(_skb)->keypair = keypair; \
	PACKET_CB(_skb)->nonce = (_nonce); \
	PACKET_CB(_skb)->rx_flow_hash = (_hash); \
	atomic_set(&PACKET_CB(_skb)->state, (_state)); \
	skb_queue_tail(&peer->rx_shard0.queue, (_skb)); \
} while (0)
	RX_TEST_PACKET(head, 0, 0x11, PACKET_STATE_UNCRYPTED);
	RX_TEST_PACKET(same_flow, 1, 0x11, PACKET_STATE_CRYPTED);
	RX_TEST_PACKET(other_flow, 2, 0x22, PACKET_STATE_CRYPTED);
#undef RX_TEST_PACKET
	atomic_set(&peer->rx_shard0.queue_count, 3);
	head_expected = head;
	same_flow_expected = same_flow;
	other_flow_expected = other_flow;
	head = same_flow = other_flow = NULL;

	batch_count = wg_packet_rx_dequeue_ready(
		peer, &peer->rx_shard0, batch, counter_valid,
		ARRAY_SIZE(batch));
	if (batch_count != 1 || batch[0] != other_flow_expected ||
	    !counter_valid[0] ||
	    atomic_read(&peer->rx_shard0.queue_count) != 2)
		goto out;
	atomic_dec(&peer->rx_active);
	dev_kfree_skb(batch[0]);
	batch_count = 0;
	if (wg_packet_rx_dequeue_ready(peer, &peer->rx_shard0, batch,
				       counter_valid, ARRAY_SIZE(batch)))
		goto out;

	atomic_set_release(&PACKET_CB(head_expected)->state, PACKET_STATE_CRYPTED);
	batch_count = wg_packet_rx_dequeue_ready(
		peer, &peer->rx_shard0, batch, counter_valid,
		ARRAY_SIZE(batch));
	if (batch_count != 2 || batch[0] != head_expected ||
	    batch[1] != same_flow_expected || !counter_valid[0] ||
	    !counter_valid[1] ||
	    atomic_read(&peer->rx_shard0.queue_count))
		goto out;
	for (i = 0; i < batch_count; ++i) {
		atomic_dec(&peer->rx_active);
		dev_kfree_skb(batch[i]);
	}
	batch_count = 0;
	if (wg_packet_rx_pending_floor(peer, keypair) != U64_MAX ||
	    wg_packet_rx_pending_floor_cached(
		    &keypair->receiving_counter) != U64_MAX)
		goto out;
	success = true;
	goto out;

err_distance:
	pr_err("RX shard self-test counter-distance boundary: FAIL\n");
	return false;
err_queue_cap:
	pr_err("RX shard self-test per-shard queue cap: FAIL\n");
	return false;
err_floor:
	pr_err("RX shard self-test per-shard replay floor: FAIL\n");
	goto out;
out:
	for (i = 0; i < batch_count; ++i)
		dev_kfree_skb(batch[i]);
	if (peer)
		skb_queue_purge(&peer->rx_shard0.queue);
	if (head)
		dev_kfree_skb(head);
	if (same_flow)
		dev_kfree_skb(same_flow);
	if (other_flow)
		dev_kfree_skb(other_flow);
	kfree(peer);
	kvfree(keypair);
	if (!success)
		pr_err("RX shard self-test ordering: FAIL\n");
	else
		pr_info("RX shard self-tests: pass\n");
	return success;
}
#endif

int wg_packet_rx_poll(struct napi_struct *napi, int budget)
{
	struct wg_rx_shard *shard = container_of(napi, struct wg_rx_shard, napi);
	struct wg_peer *peer = shard->peer;
	struct noise_keypair *keypair;
	struct endpoint endpoint;
	struct sk_buff *batch[WG_RX_REPLAY_BATCH_MAX];
	unsigned int batch_count, i;
	int work_done = 0;
	bool counter_valid[WG_RX_REPLAY_BATCH_MAX], free;

	if (unlikely(budget <= 0))
		return 0;

	while (work_done < budget) {
		batch_count = wg_packet_rx_dequeue_ready(
			peer, shard, batch, counter_valid,
			min_t(unsigned int, ARRAY_SIZE(batch), budget - work_done));
		if (!batch_count)
			break;

		for (i = 0; i < batch_count; ++i) {
			struct sk_buff *skb = batch[i];
			enum packet_state state =
				atomic_read_acquire(&PACKET_CB(skb)->state);

			keypair = PACKET_CB(skb)->keypair;
			free = true;

			if (unlikely(state != PACKET_STATE_CRYPTED ||
				     !counter_valid[i])) {
				if (state == PACKET_STATE_CRYPTED &&
				    !counter_valid[i])
					net_dbg_ratelimited("%s: Packet has invalid or too-distant nonce %llu (max %llu)\n",
							    peer->device->dev->name,
							    PACKET_CB(skb)->nonce,
							    READ_ONCE(keypair->receiving_counter.counter));
				goto next;
			}

			if (unlikely(wg_socket_endpoint_from_skb(&endpoint, skb))) {
				DEV_STATS_INC(peer->device->dev, rx_dropped);
				goto next;
			}
			if (unlikely(udp_hdr(skb)->dest !=
				     htons(READ_ONCE(peer->device->incoming_port)) &&
				     !READ_ONCE(peer->tx_single_port))) {
				WRITE_ONCE(peer->tx_single_port, true);
				net_dbg_ratelimited("%s: Peer %llu roams to our extra source ports; sending its data from the listen port only\n",
						    peer->device->dev->name,
						    peer->internal_id);
			}

			wg_reset_packet(skb, false);
			wg_packet_consume_data_done(peer, shard, skb, &endpoint);
			free = false;

next:
			atomic_dec(&peer->rx_active);
			wg_peer_rx_shards_maybe_enable(peer);
			wg_noise_keypair_put(keypair, false);
			wg_peer_put(peer);
			if (unlikely(free))
				dev_kfree_skb(skb);

			++work_done;
		}
	}

	if (work_done < budget)
		napi_complete_done(napi, work_done);

	return work_done;
}

void wg_packet_decrypt_worker(struct work_struct *work)
{
	struct multicore_worker *worker = container_of(work, struct multicore_worker, work);
	struct ptr_ring *ring = wg_crypt_queue_worker_ring(work);
	struct sk_buff **batch = worker->batch;
	unsigned int count, i;

	while ((count = wg_packet_consume_batch_bh(ring, batch, false)) != 0) {
		for (i = 0; i < count; ++i) {
			struct sk_buff *skb = batch[i];
			bool auth_failure;
			bool decrypted = decrypt_packet(skb, PACKET_CB(skb)->keypair,
							&auth_failure);
			enum packet_state state = likely(decrypted) ? PACKET_STATE_CRYPTED :
								       PACKET_STATE_DEAD;

			if (unlikely(!decrypted)) {
				struct net_device *dev = PACKET_PEER(skb)->device->dev;

				if (auth_failure)
					DEV_STATS_INC(dev, rx_errors);
				else
					DEV_STATS_INC(dev, rx_dropped);
			}

			wg_queue_enqueue_per_peer_rx(skb, state);
			if (need_resched())
				cond_resched();
		}
	}
}

static void wg_packet_consume_data(struct wg_device *wg, struct sk_buff *skb)
{
	__le32 idx = ((struct message_data *)skb->data)->key_idx;
	struct wg_peer *peer = NULL;
	int ret;

	rcu_read_lock_bh();
	PACKET_CB(skb)->keypair =
		(struct noise_keypair *)wg_index_hashtable_lookup(
			wg->index_hashtable, INDEX_HASHTABLE_KEYPAIR, idx,
			&peer);
	if (unlikely(!wg_noise_keypair_get(PACKET_CB(skb)->keypair)))
		goto err_keypair;

	if (unlikely(READ_ONCE(peer->is_dead)))
		goto err;

	PACKET_CB(skb)->nonce =
		le64_to_cpu(((struct message_data *)skb->data)->counter);
	ret = wg_queue_enqueue_per_device_and_rx_peer(&wg->decrypt_queue, peer, skb,
						      wg->packet_crypt_wq);
	if (unlikely(ret == -EPIPE)) {
		DEV_STATS_INC(wg->dev, rx_dropped);
		wg_queue_enqueue_per_peer_rx(skb, PACKET_STATE_DEAD);
	}
	if (likely(!ret || ret == -EPIPE)) {
		rcu_read_unlock_bh();
		return;
	}
	if (ret == -ENOSPC)
		DEV_STATS_INC(wg->dev, rx_dropped);
err:
	wg_noise_keypair_put(PACKET_CB(skb)->keypair, false);
err_keypair:
	rcu_read_unlock_bh();
	wg_peer_put(peer);
	dev_kfree_skb(skb);
}

void wg_packet_receive(struct wg_device *wg, struct sk_buff *skb)
{
	if (unlikely(prepare_skb_header(skb, wg) < 0))
		goto err;
	switch (SKB_TYPE_LE32(skb)) {
	case cpu_to_le32(MESSAGE_HANDSHAKE_INITIATION):
	case cpu_to_le32(MESSAGE_HANDSHAKE_RESPONSE):
	case cpu_to_le32(MESSAGE_HANDSHAKE_COOKIE): {
		int cpu, ret = -EBUSY;

		if (unlikely(!rng_is_initialized()))
			goto drop;
		if (atomic_read(&wg->handshake_queue_len) > MAX_QUEUED_INCOMING_HANDSHAKES / 2) {
			if (spin_trylock_bh(&wg->handshake_queue.rings[0].producer_lock)) {
				ret = __ptr_ring_produce(&wg->handshake_queue.rings[0], skb);
				spin_unlock_bh(&wg->handshake_queue.rings[0].producer_lock);
			}
		} else
			ret = ptr_ring_produce_bh(&wg->handshake_queue.rings[0], skb);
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
		break;
	}
	case cpu_to_le32(MESSAGE_DATA):
		PACKET_CB(skb)->ds = ip_tunnel_get_dsfield(ip_hdr(skb), skb);
		wg_packet_consume_data(wg, skb);
		break;
	default:
		WARN(1, "Non-exhaustive parsing of packet header lead to unknown packet type!\n");
		goto err;
	}
	return;

err:
	dev_kfree_skb(skb);
}
