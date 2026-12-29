// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include "queueing.h"
#include "timers.h"
#include "device.h"
#include "peer.h"
#include "socket.h"
#include "messages.h"
#include "cookie.h"

#include <linux/uio.h>
#include <linux/inetdevice.h>
#include <linux/init.h>
#include <linux/socket.h>
#include <net/ip_tunnels.h>
#include <net/udp.h>
#include <net/sock.h>

static u64 wg_peer_tx_seq_oldest(struct wg_peer *peer)
{
	u64 oldest = peer->tx_seq_next;
	unsigned int i;

	for (i = 0; i < peer->tx_shard_count; ++i) {
		struct wg_tx_shard *shard = &peer->tx_shards[i];
		u64 shard_oldest = atomic64_read(&shard->tx_seq_oldest);

		if (shard_oldest < oldest)
			oldest = shard_oldest;
	}
	return oldest;
}

static bool wg_peer_tx_seq_can_assign(struct wg_peer *peer, unsigned int packets)
{
	u64 outstanding = peer->tx_seq_next - wg_peer_tx_seq_oldest(peer);

	/* Keep completed fast-shard packets in the distance until the oldest
	 * pending shard advances.
	 */
	return outstanding <= MAX_INFLIGHT_PACKETS &&
	       packets <= MAX_INFLIGHT_PACKETS - outstanding;
}

static bool wg_packet_reserve_nonces(atomic64_t *counter, unsigned int packets,
				      u64 *first)
{
	u64 next = atomic64_read(counter);

	if (unlikely(next >= REJECT_AFTER_MESSAGES ||
		     packets > REJECT_AFTER_MESSAGES - next))
		return false;
	/* TX sequence locking serializes writers; rekey checks read atomically. */
	atomic64_set(counter, next + packets);
	*first = next;
	return true;
}

static void wg_packet_tx_sequence_complete(struct wg_tx_shard *shard)
{
	struct wg_peer *peer = shard->peer;
	struct sk_buff *next;

	next = wg_prev_queue_peek(&shard->queue);
	if (next) {
		atomic64_set(&shard->tx_seq_oldest, PACKET_CB(next)->tx_seq);
		return;
	}

	spin_lock_bh(&peer->tx_seq_lock);
	next = wg_prev_queue_peek(&shard->queue);
	atomic64_set(&shard->tx_seq_oldest,
		     next ? PACKET_CB(next)->tx_seq : U64_MAX);
	spin_unlock_bh(&peer->tx_seq_lock);
}

#ifdef DEBUG
static bool __init wg_packet_staged_queue_selftest(void);

static bool __init wg_packet_tx_sequence_completion_selftest(void)
{
	struct wg_peer *peer = kzalloc(sizeof(*peer), GFP_KERNEL);
	struct wg_tx_shard *shard = kzalloc(sizeof(*shard), GFP_KERNEL);
	struct sk_buff *skb = NULL;
	bool success = false;

	if (!peer || !shard)
		goto done;
	shard->peer = peer;
	spin_lock_init(&peer->tx_seq_lock);
	wg_prev_queue_init(&shard->queue);
	atomic64_set(&shard->tx_seq_oldest, U64_MAX);
	skb = alloc_skb(0, GFP_KERNEL);
	if (!skb)
		goto done;

	PACKET_CB(skb)->tx_seq = 42;
	if (!wg_prev_queue_enqueue(&shard->queue, skb, 1))
		goto out;
	wg_packet_tx_sequence_complete(shard);
	if (atomic64_read(&shard->tx_seq_oldest) != 42)
		goto out_drop;

	wg_prev_queue_drop_peeked(&shard->queue);
	kfree_skb(skb);
	skb = NULL;
	wg_packet_tx_sequence_complete(shard);
	success = atomic64_read(&shard->tx_seq_oldest) == U64_MAX;
	goto done;

out_drop:
	wg_prev_queue_drop_peeked(&shard->queue);
out:
	kfree_skb(skb);
done:
	kfree(shard);
	kfree(peer);
	if (!success)
		pr_err("TX sequence completion self-test: FAIL\n");
	return success;
}

static bool __init wg_packet_tx_nonce_selftest(void)
{
	atomic64_t counter = ATOMIC64_INIT(REJECT_AFTER_MESSAGES - 3);
	u64 first;

	if (wg_packet_reserve_nonces(&counter, 2, &first) &&
	    first == REJECT_AFTER_MESSAGES - 3 &&
	    !wg_packet_reserve_nonces(&counter, 2, &first) &&
	    wg_packet_reserve_nonces(&counter, 1, &first) &&
	    first == REJECT_AFTER_MESSAGES - 1 &&
	    !wg_packet_reserve_nonces(&counter, 1, &first))
		return true;
	pr_err("TX nonce reservation self-test: FAIL\n");
	return false;
}

bool __init wg_packet_tx_sequence_selftest(void)
{
	struct wg_tx_shard shards[2] = { };
	struct wg_peer *peer;

	peer = kzalloc(sizeof(*peer), GFP_KERNEL);
	if (!peer) {
		pr_err("TX counter-distance self-test allocation: FAIL\n");
		return false;
	}
	peer->tx_shards = shards;
	peer->tx_shard_count = ARRAY_SIZE(shards);
	peer->tx_seq_next = MAX_INFLIGHT_PACKETS - 1;
	atomic64_set(&shards[0].tx_seq_oldest, 0);
	atomic64_set(&shards[1].tx_seq_oldest, 100);
	if (!wg_peer_tx_seq_can_assign(peer, 1) ||
	    wg_peer_tx_seq_can_assign(peer, 2))
		goto fail;

	atomic64_set(&shards[0].tx_seq_oldest, U64_MAX);
	if (!wg_peer_tx_seq_can_assign(peer, 2))
		goto fail;
	kfree(peer);
	return wg_packet_tx_sequence_completion_selftest() &&
	       wg_packet_tx_nonce_selftest() &&
	       wg_packet_staged_queue_selftest();
fail:
	kfree(peer);
	pr_err("TX counter-distance self-test: FAIL\n");
	return false;
}
#endif

static void wg_packet_send_handshake_initiation(struct wg_peer *peer)
{
	struct message_handshake_initiation packet;
	struct endpoint endpoint;

	if (!wg_birthdate_has_expired(atomic64_read(&peer->last_sent_handshake),
				      REKEY_TIMEOUT))
		return; /* This function is rate limited. */

	atomic64_set(&peer->last_sent_handshake, ktime_get_coarse_boottime_ns());
	wg_socket_get_peer_endpoint(peer, &endpoint);
	net_dbg_ratelimited("%s: Sending handshake initiation to peer %llu (%pISpfsc)\n",
			    peer->device->dev->name, peer->internal_id,
			    &endpoint.addr);

	if (wg_noise_handshake_create_initiation(&packet, &peer->handshake)) {
		wg_cookie_add_mac_to_packet(&packet, sizeof(packet), peer);
		wg_timers_any_authenticated_packet_traversal(peer);
		wg_timers_any_authenticated_packet_sent(peer);
		atomic64_set(&peer->last_sent_handshake,
			     ktime_get_coarse_boottime_ns());
		wg_socket_send_buffer_to_peer(peer, &packet, sizeof(packet),
					      HANDSHAKE_DSCP);
		wg_timers_handshake_initiated(peer);
	}
}

void wg_packet_handshake_send_worker(struct work_struct *work)
{
	struct wg_peer *peer = container_of(work, struct wg_peer,
					    transmit_handshake_work);

	wg_packet_send_handshake_initiation(peer);
	wg_peer_put(peer);
}

void wg_packet_send_queued_handshake_initiation(struct wg_peer *peer,
						bool is_retry)
{
	if (!is_retry)
		peer->timer_handshake_attempts = 0;

	rcu_read_lock_bh();
	/* We check last_sent_handshake here in addition to the actual function
	 * we're queueing up, so that we don't queue things if not strictly
	 * necessary:
	 */
	if (!wg_birthdate_has_expired(atomic64_read(&peer->last_sent_handshake),
				      REKEY_TIMEOUT) ||
			unlikely(READ_ONCE(peer->is_dead)))
		goto out;

	wg_peer_get(peer);
	/* Queues up calling packet_send_queued_handshakes(peer), where we do a
	 * peer_put(peer) after:
	 */
	if (!queue_work(peer->device->handshake_send_wq,
			&peer->transmit_handshake_work))
		/* If the work was already queued, we want to drop the
		 * extra reference:
		 */
		wg_peer_put(peer);
out:
	rcu_read_unlock_bh();
}

void wg_packet_send_handshake_response(struct wg_peer *peer)
{
	struct message_handshake_response packet;
	struct endpoint endpoint;

	atomic64_set(&peer->last_sent_handshake, ktime_get_coarse_boottime_ns());
	wg_socket_get_peer_endpoint(peer, &endpoint);
	net_dbg_ratelimited("%s: Sending handshake response to peer %llu (%pISpfsc)\n",
			    peer->device->dev->name, peer->internal_id,
			    &endpoint.addr);

	if (wg_noise_handshake_create_response(&packet, &peer->handshake)) {
		wg_cookie_add_mac_to_packet(&packet, sizeof(packet), peer);
		if (wg_noise_handshake_begin_session(&peer->handshake,
						     &peer->keypairs)) {
			wg_timers_session_derived(peer);
			wg_timers_any_authenticated_packet_traversal(peer);
			wg_timers_any_authenticated_packet_sent(peer);
			atomic64_set(&peer->last_sent_handshake,
				     ktime_get_coarse_boottime_ns());
			wg_socket_send_buffer_to_peer(peer, &packet,
						      sizeof(packet),
						      HANDSHAKE_DSCP);
		}
	}
}

void wg_packet_send_handshake_cookie(struct wg_device *wg,
				     struct sk_buff *initiating_skb,
				     __le32 sender_index)
{
	struct message_handshake_cookie packet;

	net_dbg_skb_ratelimited("%s: Sending cookie response for denied handshake message for %pISpfsc\n",
				wg->dev->name, initiating_skb);
	wg_cookie_message_create(&packet, initiating_skb, sender_index,
				 &wg->cookie_checker);
	wg_socket_send_buffer_as_reply_to_skb(wg, initiating_skb, &packet,
					      sizeof(packet));
}

static void keep_key_fresh(struct wg_peer *peer)
{
	struct noise_keypair *keypair;
	bool send;

	rcu_read_lock_bh();
	keypair = rcu_dereference_bh(peer->keypairs.current_keypair);
	send = keypair && READ_ONCE(keypair->sending.is_valid) &&
	       (atomic64_read(&keypair->sending_counter) > REKEY_AFTER_MESSAGES ||
		(keypair->i_am_the_initiator &&
		 wg_birthdate_has_expired(keypair->sending.birthdate, REKEY_AFTER_TIME)));
	rcu_read_unlock_bh();

	if (unlikely(send))
		wg_packet_send_queued_handshake_initiation(peer, false);
}

static unsigned int calculate_skb_padding(struct sk_buff *skb)
{
	unsigned int padded_size, last_unit = skb->len;

	if (unlikely(!PACKET_CB(skb)->mtu))
		return ALIGN(last_unit, MESSAGE_PADDING_MULTIPLE) - last_unit;

	/* We do this modulo business with the MTU, just in case the networking
	 * layer gives us a packet that's bigger than the MTU. In that case, we
	 * wouldn't want the final subtraction to overflow in the case of the
	 * padded_size being clamped. Fortunately, that's very rarely the case,
	 * so we optimize for that not happening.
	 */
	if (unlikely(last_unit > PACKET_CB(skb)->mtu))
		last_unit %= PACKET_CB(skb)->mtu;

	padded_size = min(PACKET_CB(skb)->mtu,
			  ALIGN(last_unit, MESSAGE_PADDING_MULTIPLE));
	return padded_size - last_unit;
}

static bool encrypt_packet(struct sk_buff *skb, struct noise_keypair *keypair)
{
	unsigned int padding_len, plaintext_len, trailer_len;
	struct scatterlist sg[MAX_SKB_FRAGS + 8];
	struct message_data *header;
	struct sk_buff *trailer;
	int num_frags;

	/* Calculate lengths. */
	padding_len = calculate_skb_padding(skb);
	trailer_len = padding_len + noise_encrypted_len(0);
	plaintext_len = skb->len + padding_len;

	/* Expand head section to have room for our header and the network
	 * stack's headers.
	 */
	if (unlikely(skb_cow_head(skb, DATA_PACKET_HEAD_ROOM) < 0))
		return false;

	/* Finalize checksum calculation for the inner packet, if required. */
	if (unlikely(skb->ip_summed == CHECKSUM_PARTIAL &&
		     skb_checksum_help(skb)))
		return false;

	/* Expand data section to have room for padding and auth tag. */
	num_frags = skb_cow_data(skb, trailer_len, &trailer);
	if (unlikely(num_frags < 0 || num_frags > ARRAY_SIZE(sg)))
		return false;

	/* Set the padding to zeros, and make sure it and the auth tag are part
	 * of the skb.
	 */
	memset(skb_tail_pointer(trailer), 0, padding_len);

	/* Only after checksumming can we safely add on the padding at the end
	 * and the header.
	 */
	skb_set_inner_network_header(skb, 0);
	header = (struct message_data *)skb_push(skb, sizeof(*header));
	header->header.type = cpu_to_le32(MESSAGE_DATA);
	header->key_idx = keypair->remote_index;
	header->counter = cpu_to_le64(PACKET_CB(skb)->nonce);
	pskb_put(skb, trailer, trailer_len);

	/* Now we can encrypt the scattergather segments */
	sg_init_table(sg, num_frags);
	if (skb_to_sgvec(skb, sg, sizeof(struct message_data),
			 noise_encrypted_len(plaintext_len)) <= 0)
		return false;
	return chacha20poly1305_encrypt_sg_inplace(sg, plaintext_len, NULL, 0,
						   PACKET_CB(skb)->nonce,
						   keypair->sending.key);
}

void wg_packet_send_keepalive(struct wg_peer *peer)
{
	struct sk_buff *skb;
	struct endpoint endpoint;
	unsigned int i;
	bool staged_queue_empty = true;

	for (i = 0; i < peer->tx_shard_count; ++i) {
		if (!skb_queue_empty_lockless(&peer->staged_packet_queues[i])) {
			staged_queue_empty = false;
			break;
		}
	}

	if (staged_queue_empty) {
		skb = alloc_skb(DATA_PACKET_HEAD_ROOM + MESSAGE_MINIMUM_LENGTH,
				GFP_ATOMIC);
		if (unlikely(!skb))
			return;
		skb_reserve(skb, DATA_PACKET_HEAD_ROOM);
		skb->dev = peer->device->dev;
		PACKET_CB(skb)->mtu = skb->dev->mtu;
		wg_packet_stage_packets(peer, 0, skb);
		wg_socket_get_peer_endpoint(peer, &endpoint);
		net_dbg_ratelimited("%s: Sending keepalive packet to peer %llu (%pISpfsc)\n",
				    peer->device->dev->name, peer->internal_id,
				    &endpoint.addr);
		return;
	}

	wg_packet_send_staged_packets(peer);
}

static void wg_packet_create_data_done(struct wg_tx_shard *shard,
				       struct sk_buff *first)
{
	struct wg_peer *peer = shard->peer;
	struct sk_buff *skb, *next;
	bool is_keepalive, data_sent = false;

	wg_timers_any_authenticated_packet_traversal(peer);
	wg_timers_any_authenticated_packet_sent(peer);
	skb_list_walk_safe(first, skb, next) {
		unsigned int skb_len = skb->len;
		is_keepalive = skb->len == message_data_len(0);
		if (likely(!wg_socket_send_skb_to_peer(peer, skb,
				PACKET_CB(skb)->ds, !is_keepalive))) {
			u64_stats_update_begin(&shard->tx_bytes_syncp);
			u64_stats_add(&shard->tx_bytes, skb_len);
			u64_stats_update_end(&shard->tx_bytes_syncp);
			if (!is_keepalive)
				data_sent = true;
		}
	}

	if (likely(data_sent))
		wg_timers_data_sent(peer);

	keep_key_fresh(peer);
}

void wg_packet_tx_worker(struct work_struct *work)
{
	struct wg_tx_shard *shard = container_of(work, struct wg_tx_shard, work);
	struct wg_peer *peer = shard->peer;
	struct noise_keypair *keypair;
	enum packet_state state;
	struct sk_buff *first;

	while ((first = wg_prev_queue_peek(&shard->queue)) != NULL &&
	       (state = atomic_read_acquire(&PACKET_CB(first)->state)) !=
		       PACKET_STATE_UNCRYPTED) {
		wg_prev_queue_drop_peeked(&shard->queue);
		keypair = PACKET_CB(first)->keypair;

		if (likely(state == PACKET_STATE_CRYPTED))
			wg_packet_create_data_done(shard, first);
		else {
			DEV_STATS_ADD(peer->device->dev, tx_dropped,
				      PACKET_CB(first)->queued);
			kfree_skb_list(first);
		}

		wg_packet_tx_sequence_complete(shard);
		wg_noise_keypair_put(keypair, false);
		wg_peer_put(peer);
		if (need_resched())
			cond_resched();
	}
}

void wg_packet_encrypt_worker(struct work_struct *work)
{
	struct multicore_worker *worker = container_of(work, struct multicore_worker, work);
	struct ptr_ring *ring = wg_crypt_queue_worker_ring(work);
	struct sk_buff **batch = worker->batch;
	unsigned int count, i;

	while ((count = wg_packet_consume_batch_bh(ring, batch, true)) != 0) {
		for (i = 0; i < count; ++i) {
			struct sk_buff *first = batch[i], *skb, *next;
			enum packet_state state = PACKET_STATE_CRYPTED;

			skb_list_walk_safe(first, skb, next) {
				if (likely(encrypt_packet(skb,
						PACKET_CB(first)->keypair))) {
					wg_reset_packet(skb, true);
				} else {
					state = PACKET_STATE_DEAD;
					break;
				}
			}
			wg_queue_enqueue_per_peer_tx(first, state);
			if (need_resched())
				cond_resched();
		}
	}
}

/* Called under peer->tx_seq_lock and rcu_read_lock_bh(). On success, the
 * caller must pass first to wg_packet_create_data_crypt() in the same RCU-BH
 * section once it has dropped the lock.
 */
static bool wg_packet_create_data(struct wg_peer *peer, struct sk_buff *first)
{
	struct wg_device *wg = peer->device;
	struct wg_tx_shard *shard = &peer->tx_shards[PACKET_CB(first)->tx_shard];
	struct sk_buff *skb, *next;
	unsigned int packets = 0;

	skb_list_walk_safe(first, skb, next)
		++packets;

	if (likely(!READ_ONCE(peer->is_dead))) {
		if (likely(wg_queue_enqueue_tx_shard(shard, first, packets)))
			return true;
		DEV_STATS_ADD(wg->dev, tx_dropped, packets);
	}
	wg_noise_keypair_put(PACKET_CB(first)->keypair, false);
	wg_peer_put(peer);
	kfree_skb_list(first);
	return false;
}

static void wg_packet_create_data_crypt(struct wg_peer *peer, struct sk_buff *first)
{
	struct wg_device *wg = peer->device;

	if (unlikely(wg_queue_enqueue_per_device_tx(&wg->encrypt_queue,
						    &peer->tx_shards[PACKET_CB(first)->tx_shard],
						    first, wg->packet_crypt_wq)))
		wg_queue_enqueue_per_peer_tx(first, PACKET_STATE_DEAD);
}

void wg_packet_purge_staged_packets(struct wg_peer *peer)
{
	unsigned int i;

	for (i = 0; i < peer->tx_shard_count; ++i) {
		struct sk_buff_head *queue = &peer->staged_packet_queues[i];

		spin_lock_bh(&queue->lock);
		DEV_STATS_ADD(peer->device->dev, tx_dropped, queue->qlen);
		__skb_queue_purge(queue);
		spin_unlock_bh(&queue->lock);
	}
}

static unsigned int wg_packet_stage_list(struct sk_buff_head *queue,
					 struct sk_buff *first)
{
	struct sk_buff *skb, *next;
	unsigned int incoming = 0, dropped = 0;

	for (skb = first; skb; skb = skb->next)
		++incoming;

	spin_lock_bh(&queue->lock);
	while (skb_queue_len(queue) >
	       (incoming >= MAX_STAGED_PACKETS ? 0 :
		MAX_STAGED_PACKETS - incoming)) {
		dev_kfree_skb(__skb_dequeue(queue));
		++dropped;
	}
	while (incoming > MAX_STAGED_PACKETS) {
		skb = first;
		first = skb->next;
		skb_mark_not_on_list(skb);
		dev_kfree_skb(skb);
		--incoming;
		++dropped;
	}
	skb_list_walk_safe(first, skb, next) {
		skb_mark_not_on_list(skb);
		__skb_queue_tail(queue, skb);
	}
	spin_unlock_bh(&queue->lock);
	return dropped;
}

#ifdef DEBUG
static bool __init wg_packet_staged_queue_selftest(void)
{
	struct sk_buff_head queues[2];
	struct sk_buff *first = NULL, *tail = NULL, *skb;
	unsigned int i, dropped;
	bool passed = false;

	skb_queue_head_init(&queues[0]);
	skb_queue_head_init(&queues[1]);
	for (i = 0; i <= MAX_STAGED_PACKETS; ++i) {
		skb = alloc_skb(0, GFP_KERNEL);
		if (!skb)
			goto out;
		skb_mark_not_on_list(skb);
		skb->mark = i;
		if (tail)
			tail->next = skb;
		else
			first = skb;
		tail = skb;
	}

	dropped = wg_packet_stage_list(&queues[0], first);
	first = NULL;
	if (dropped != 1 || skb_queue_len(&queues[0]) != MAX_STAGED_PACKETS ||
	    skb_peek(&queues[0])->mark != 1 ||
	    skb_peek_tail(&queues[0])->mark != MAX_STAGED_PACKETS)
		goto out;

	skb = alloc_skb(0, GFP_KERNEL);
	if (!skb)
		goto out;
	skb_mark_not_on_list(skb);
	skb->mark = 0;
	if (wg_packet_stage_list(&queues[1], skb) ||
	    skb_queue_len(&queues[1]) != 1 ||
	    skb_queue_len(&queues[0]) != MAX_STAGED_PACKETS ||
	    skb_peek(&queues[0])->mark != 1)
		goto out;

	skb = alloc_skb(0, GFP_KERNEL);
	if (!skb)
		goto out;
	skb_mark_not_on_list(skb);
	skb->mark = MAX_STAGED_PACKETS + 1;
	if (wg_packet_stage_list(&queues[0], skb) != 1 ||
	    skb_queue_len(&queues[0]) != MAX_STAGED_PACKETS ||
	    skb_peek(&queues[0])->mark != 2 ||
	    skb_peek_tail(&queues[0])->mark != MAX_STAGED_PACKETS + 1)
		goto out;

	tail = NULL;
	for (i = 0; i <= MAX_STAGED_PACKETS + 1; ++i) {
		skb = alloc_skb(0, GFP_KERNEL);
		if (!skb)
			goto out;
		skb_mark_not_on_list(skb);
		skb->mark = 2 * MAX_STAGED_PACKETS + i;
		if (tail)
			tail->next = skb;
		else
			first = skb;
		tail = skb;
	}
	dropped = wg_packet_stage_list(&queues[0], first);
	first = NULL;
	if (dropped != MAX_STAGED_PACKETS + 2 ||
	    skb_queue_len(&queues[0]) != MAX_STAGED_PACKETS ||
	    skb_peek(&queues[0])->mark != 2 * MAX_STAGED_PACKETS + 2 ||
	    skb_peek_tail(&queues[0])->mark != 3 * MAX_STAGED_PACKETS + 1)
	goto out;

	passed = true;
out:
	kfree_skb_list(first);
	__skb_queue_purge(&queues[0]);
	__skb_queue_purge(&queues[1]);
	if (!passed)
		pr_err("Staged packet shard self-test: FAIL\n");
	return passed;
}
#endif

static void wg_packet_send_staged_packets_shard(struct wg_peer *peer,
						 unsigned int shard_index)
{
	struct noise_keypair *keypair;
	struct sk_buff_head packets;
	struct sk_buff_head *staged_queue = &peer->staged_packet_queues[shard_index];
	struct sk_buff *skb;
	struct sk_buff *shard_heads[WG_TX_MAX_SHARDS] = { };
	struct sk_buff *shard_tails[WG_TX_MAX_SHARDS] = { };
	unsigned int shard_packets[WG_TX_MAX_SHARDS] = { };
	unsigned int packet_shard_index, i, packet_count;
	u64 nonce;

	/* Steal the current queue into our local one. */
	__skb_queue_head_init(&packets);
	spin_lock_bh(&staged_queue->lock);
	skb_queue_splice_init(staged_queue, &packets);
	spin_unlock_bh(&staged_queue->lock);
	if (unlikely(skb_queue_empty(&packets)))
		return;

	/* First we make sure we have a valid reference to a valid key. */
	rcu_read_lock_bh();
	keypair = wg_noise_keypair_get(
		rcu_dereference_bh(peer->keypairs.current_keypair));
	rcu_read_unlock_bh();
	if (unlikely(!keypair))
		goto out_nokey;
	if (unlikely(!READ_ONCE(keypair->sending.is_valid)))
		goto out_nokey;
	if (unlikely(wg_birthdate_has_expired(keypair->sending.birthdate,
					      REJECT_AFTER_TIME))) {
		WRITE_ONCE(keypair->sending.is_valid, false);
		goto out_nokey;
	}

	packet_count = skb_queue_len(&packets);
	/* Covers both TX enqueue steps, so peer removal (is_dead, then
	 * synchronize_net()) cannot flush the crypt workers between them.
	 */
	rcu_read_lock_bh();
	spin_lock_bh(&peer->tx_seq_lock);
	if (unlikely(!READ_ONCE(keypair->sending.is_valid))) {
		spin_unlock_bh(&peer->tx_seq_lock);
		rcu_read_unlock_bh();
		goto out_nokey;
	}
	if (unlikely(!wg_peer_tx_seq_can_assign(peer, packet_count))) {
		spin_unlock_bh(&peer->tx_seq_lock);
		rcu_read_unlock_bh();
		DEV_STATS_ADD(peer->device->dev, tx_dropped, packet_count);
		__skb_queue_purge(&packets);
		wg_noise_keypair_put(keypair, false);
		return;
	}

	if (!wg_packet_reserve_nonces(&keypair->sending_counter, packet_count,
				      &nonce)) {
		WRITE_ONCE(keypair->sending.is_valid, false);
		spin_unlock_bh(&peer->tx_seq_lock);
		rcu_read_unlock_bh();
		goto out_nokey;
	}

	while ((skb = __skb_dequeue(&packets)) != NULL) {
		/* 0 for no outer TOS: no leak. TODO: at some later point, we
		 * might consider using flowi->tos as outer instead.
		 */
		PACKET_CB(skb)->ds = ip_tunnel_ecn_encap(0, ip_hdr(skb), skb);
		PACKET_CB(skb)->nonce = nonce++;
		packet_shard_index = skb->len ?
			skb_get_hash(skb) & (peer->tx_shard_count - 1) : 0;
		skb_mark_not_on_list(skb);
		PACKET_CB(skb)->tx_shard = packet_shard_index;
		PACKET_CB(skb)->tx_seq = peer->tx_seq_next++;
		if (shard_tails[packet_shard_index])
			shard_tails[packet_shard_index]->next = skb;
		else
			shard_heads[packet_shard_index] = skb;
		shard_tails[packet_shard_index] = skb;
		++shard_packets[packet_shard_index];
	}

	for (i = 0; i < peer->tx_shard_count; ++i) {
		struct noise_keypair *shard_keypair;
		u64 shard_first_seq;

		if (!shard_heads[i])
			continue;
		shard_first_seq = PACKET_CB(shard_heads[i])->tx_seq;
		shard_keypair = wg_noise_keypair_get(keypair);
		if (unlikely(!shard_keypair)) {
			DEV_STATS_ADD(peer->device->dev, tx_dropped, shard_packets[i]);
			kfree_skb_list(shard_heads[i]);
			shard_heads[i] = NULL;
			continue;
		}
		PACKET_CB(shard_heads[i])->keypair = shard_keypair;
		wg_peer_get(peer);
		if (wg_packet_create_data(peer, shard_heads[i])) {
			struct wg_tx_shard *shard = &peer->tx_shards[i];

			atomic64_cmpxchg(&shard->tx_seq_oldest, U64_MAX,
					 shard_first_seq);
		} else {
			shard_heads[i] = NULL;
		}
	}
	spin_unlock_bh(&peer->tx_seq_lock);
	for (i = 0; i < peer->tx_shard_count; ++i) {
		if (shard_heads[i])
			wg_packet_create_data_crypt(peer, shard_heads[i]);
	}
	rcu_read_unlock_bh();
	wg_noise_keypair_put(keypair, false);
	return;

out_nokey:
	wg_noise_keypair_put(keypair, false);

	/* We orphan the packets if we're waiting on a handshake, so that they
	 * don't block a socket's pool.
	 */
	skb_queue_walk(&packets, skb)
		skb_orphan(skb);
	/* Restore the batch at the head so packets staged during the key check
	 * remain behind it in this shard's FIFO.
	 */
	spin_lock_bh(&staged_queue->lock);
	skb_queue_splice(&packets, staged_queue);
	spin_unlock_bh(&staged_queue->lock);

	/* If we're exiting because there's something wrong with the key, it
	 * means we should initiate a new handshake.
	 */
	wg_packet_send_queued_handshake_initiation(peer, false);
}

void wg_packet_stage_packets(struct wg_peer *peer, unsigned int shard_index,
			     struct sk_buff *first)
{
	struct sk_buff *skb;
	unsigned int dropped;

	if (WARN_ON_ONCE(shard_index >= peer->tx_shard_count)) {
		dropped = 0;
		for (skb = first; skb; skb = skb->next)
			++dropped;
		DEV_STATS_ADD(peer->device->dev, tx_dropped, dropped);
		kfree_skb_list(first);
		return;
	}

	dropped = wg_packet_stage_list(&peer->staged_packet_queues[shard_index],
				       first);
	if (dropped)
		DEV_STATS_ADD(peer->device->dev, tx_dropped, dropped);
	wg_packet_send_staged_packets_shard(peer, shard_index);
}

void wg_packet_send_staged_packets(struct wg_peer *peer)
{
	unsigned int i;

	for (i = 0; i < peer->tx_shard_count; ++i)
		wg_packet_send_staged_packets_shard(peer, i);
}
