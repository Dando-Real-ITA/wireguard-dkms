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
#include <linux/moduleparam.h>
#include <linux/sched/clock.h>
#include <linux/sysfs.h>
#include <linux/inetdevice.h>
#include <linux/init.h>
#include <linux/socket.h>
#include <net/ip_tunnels.h>
#include <net/udp.h>
#include <net/sock.h>

/* Shards reserve nonce ranges concurrently; a cmpxchg keeps the counter from
 * passing REJECT_AFTER_MESSAGES, which rekey checks read atomically.
 */
static bool wg_packet_reserve_nonces(atomic64_t *counter, unsigned int packets,
				      u64 *first)
{
	s64 next = atomic64_read(counter);

	do {
		if (unlikely((u64)next >= REJECT_AFTER_MESSAGES ||
			     packets > REJECT_AFTER_MESSAGES - (u64)next))
			return false;
	} while (!atomic64_try_cmpxchg(counter, &next, next + packets));
	*first = next;
	return true;
}

/* A packet whose nonce trails the newest reserved nonce by more than this
 * would fall out of the receiver's replay window, e.g. after its shard's CPU
 * stalled while other shards kept sending. Drop it instead of sending.
 */
static inline bool wg_packet_nonce_is_stale(u64 nonce, u64 sending_counter)
{
	return sending_counter > nonce &&
	       sending_counter - nonce > MAX_INFLIGHT_PACKETS;
}

#ifdef DEBUG
static bool __init wg_packet_staged_queue_selftest(void);
static bool __init wg_packet_tx_order_selftest(void);

static bool __init wg_packet_tx_nonce_selftest(void)
{
	atomic64_t counter = ATOMIC64_INIT(REJECT_AFTER_MESSAGES - 3);
	u64 first;

	if (wg_packet_reserve_nonces(&counter, 2, &first) &&
	    first == REJECT_AFTER_MESSAGES - 3 &&
	    !wg_packet_reserve_nonces(&counter, 2, &first) &&
	    wg_packet_reserve_nonces(&counter, 1, &first) &&
	    first == REJECT_AFTER_MESSAGES - 1 &&
	    !wg_packet_reserve_nonces(&counter, 1, &first) &&
	    atomic64_read(&counter) == REJECT_AFTER_MESSAGES)
		return true;
	pr_err("TX nonce reservation self-test: FAIL\n");
	return false;
}

bool __init wg_packet_tx_sequence_selftest(void)
{
	if (wg_packet_nonce_is_stale(0, MAX_INFLIGHT_PACKETS) ||
	    !wg_packet_nonce_is_stale(0, MAX_INFLIGHT_PACKETS + 1) ||
	    wg_packet_nonce_is_stale(10, 5) ||
	    wg_packet_nonce_is_stale(1000, 1001)) {
		pr_err("TX stale nonce self-test: FAIL\n");
		return false;
	}
	return wg_packet_tx_nonce_selftest() &&
	       wg_packet_staged_queue_selftest() &&
	       wg_packet_tx_order_selftest();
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
	u64 sending_counter =
		atomic64_read(&PACKET_CB(first)->keypair->sending_counter);
	struct sk_buff *skb, *next;
	unsigned int stale = 0;
	bool is_keepalive, data_sent = false;

	wg_timers_any_authenticated_packet_traversal(peer);
	wg_timers_any_authenticated_packet_sent(peer);
	skb_list_walk_safe(first, skb, next) {
		unsigned int skb_len = skb->len;

		if (unlikely(wg_packet_nonce_is_stale(PACKET_CB(skb)->nonce,
						      sending_counter))) {
			skb_mark_not_on_list(skb);
			kfree_skb(skb);
			++stale;
			continue;
		}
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

	if (unlikely(stale))
		DEV_STATS_ADD(peer->device->dev, tx_dropped, stale);
	if (likely(data_sent))
		wg_timers_data_sent(peer);

	keep_key_fresh(peer);
}

/* How many jobs the TX worker looks at behind a head that is still being
 * encrypted; jobs stay counted in tx_queue_count until sent.
 */
#define WG_TX_SCAN_LOOKAHEAD 64
#define WG_TX_FLAG_HELD BIT(0)
#define WG_TX_WAIT_BUCKETS 21

static unsigned int tx_hol_timeout_us;
module_param(tx_hol_timeout_us, uint, 0644);
MODULE_PARM_DESC(tx_hol_timeout_us,
		 "Experimental, breaks per-flow order: send a flow's later encrypted packets ahead of one still being encrypted after this many microseconds, in whole jiffies; below one jiffy sends in encryption-completion order (0: keep per-flow order)");

enum {
	WG_TX_STAT_JOBS,
	WG_TX_STAT_BYPASSED,
	WG_TX_STAT_HELD,
	WG_TX_STAT_SKIPPED,
	WG_TX_STAT_WAIT,
	WG_TX_STAT_COUNT = WG_TX_STAT_WAIT + WG_TX_WAIT_BUCKETS
};

static bool tx_stats_enable;
module_param(tx_stats_enable, bool, 0644);
MODULE_PARM_DESC(tx_stats_enable,
		 "Count TX shard jobs and their enqueue-to-send wait in tx_stats");

static DEFINE_PER_CPU(u64 [WG_TX_STAT_COUNT], wg_tx_stats);

static int wg_tx_stats_get(char *buffer, const struct kernel_param *kp)
{
	u64 sum[WG_TX_STAT_COUNT] = { 0 };
	unsigned int i;
	int cpu, len;

	for_each_possible_cpu(cpu) {
		for (i = 0; i < WG_TX_STAT_COUNT; ++i)
			sum[i] += READ_ONCE(per_cpu(wg_tx_stats, cpu)[i]);
	}
	len = sysfs_emit(buffer, "jobs %llu bypassed %llu held %llu skipped %llu wait_us_log2",
			 sum[WG_TX_STAT_JOBS], sum[WG_TX_STAT_BYPASSED],
			 sum[WG_TX_STAT_HELD], sum[WG_TX_STAT_SKIPPED]);
	for (i = 0; i < WG_TX_WAIT_BUCKETS; ++i)
		len += sysfs_emit_at(buffer, len, " %llu",
				     sum[WG_TX_STAT_WAIT + i]);
	len += sysfs_emit_at(buffer, len, "\n");
	return len;
}

static const struct kernel_param_ops wg_tx_stats_ops = {
	.get = wg_tx_stats_get,
};
module_param_cb(tx_stats, &wg_tx_stats_ops, NULL, 0444);
MODULE_PARM_DESC(tx_stats,
		 "TX shard jobs, cross-flow bypasses, jobs held for an earlier job of their flow, timeout skips, and enqueue-to-send wait histogram (bucket i: < 2^i us)");

/* Jobs are stamped with jiffies, which costs nothing, for the HOL timeout.
 * The wait histogram wants microseconds, and local_clock() can be a costly
 * paravirt call, so that stamp is only taken with tx_stats_enable, and the
 * worker refreshes its clock at most once per jiffy rather than per job:
 * waits below a jiffy are approximate.
 */
struct wg_tx_clock {
	unsigned long jiffies;
	u32 us;
};

static inline u32 wg_tx_clock_us(void)
{
	return (u32)(local_clock() >> 10) ?: 1;
}

static inline void wg_tx_clock_refresh(struct wg_tx_clock *clock, bool force)
{
	unsigned long now = jiffies;

	if (!force && now == clock->jiffies)
		return;
	clock->jiffies = now;
	clock->us = READ_ONCE(tx_stats_enable) ? wg_tx_clock_us() : 0;
}

static inline u32 wg_tx_waited_us(const struct sk_buff *skb,
				  const struct wg_tx_clock *clock)
{
	u32 enqueued = PACKET_CB(skb)->tx_enqueued_us;

	return enqueued && clock->us ? clock->us - enqueued : 0;
}

/* Whether a job still encrypting has waited timeout_j jiffies or more. */
static inline bool wg_tx_past_timeout(const struct sk_buff *skb,
				      const struct wg_tx_clock *clock,
				      unsigned int timeout_us, u32 timeout_j)
{
	return timeout_us &&
	       (u32)clock->jiffies - PACKET_CB(skb)->tx_enqueued_j >= timeout_j;
}

static inline u32 wg_tx_flow_mask(const struct sk_buff *skb)
{
	return 1U << (skb->hash >> 27);
}

enum wg_tx_decision { WG_TX_SEND, WG_TX_HOLD, WG_TX_SKIP };

/* Decides one pending job in queue order. blocked and expired accumulate the
 * flow masks of earlier unsent jobs: held ones, and ones still encrypting past
 * the timeout, which no longer hold back their flows.
 */
static enum wg_tx_decision wg_tx_job_decide(enum packet_state state, u32 mask,
					    bool past_timeout,
					    u32 *blocked, u32 *expired)
{
	if (state == PACKET_STATE_UNCRYPTED) {
		if (past_timeout)
			*expired |= mask;
		else
			*blocked |= mask;
		return WG_TX_HOLD;
	}
	if (state != PACKET_STATE_CRYPTED)
		return WG_TX_SEND;
	if (mask & *blocked) {
		*blocked |= mask;
		return WG_TX_HOLD;
	}
	return mask & *expired ? WG_TX_SKIP : WG_TX_SEND;
}

#ifdef DEBUG
static bool __init wg_packet_tx_order_selftest(void)
{
	static const struct {
		u8 state, expect;
		u32 mask;
		bool past_timeout;
	} steps[] __initconst = {
		/* Strict per-flow order: A (flow 1) still encrypting. */
		{ PACKET_STATE_UNCRYPTED, WG_TX_HOLD, 1, false },
		{ PACKET_STATE_CRYPTED, WG_TX_SEND, 2, false },
		{ PACKET_STATE_CRYPTED, WG_TX_HOLD, 1, false },
		{ PACKET_STATE_CRYPTED, WG_TX_HOLD, 1 | 4, false },
		{ PACKET_STATE_CRYPTED, WG_TX_HOLD, 4, false },
		{ PACKET_STATE_CRYPTED, WG_TX_SEND, 8, false },
		{ PACKET_STATE_DEAD, WG_TX_SEND, 1, false },
		/* Timeout: A past it stops holding flow 1; F (flow 2) is not. */
		{ 0xff, 0, 0, false },
		{ PACKET_STATE_UNCRYPTED, WG_TX_HOLD, 1, true },
		{ PACKET_STATE_CRYPTED, WG_TX_SKIP, 1, false },
		{ PACKET_STATE_UNCRYPTED, WG_TX_HOLD, 2, false },
		{ PACKET_STATE_CRYPTED, WG_TX_HOLD, 2, false },
		{ PACKET_STATE_CRYPTED, WG_TX_SKIP, 1 | 8, false },
		/* A held job holds back all its flows, expired ones too. */
		{ PACKET_STATE_CRYPTED, WG_TX_HOLD, 1 | 2, false },
		{ PACKET_STATE_CRYPTED, WG_TX_HOLD, 1, false },
		{ PACKET_STATE_CRYPTED, WG_TX_SEND, 8, false },
	};
	u32 blocked = 0, expired = 0;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(steps); ++i) {
		if (steps[i].state == 0xff) {
			blocked = expired = 0;
			continue;
		}
		if (wg_tx_job_decide(steps[i].state, steps[i].mask,
				     steps[i].past_timeout,
				     &blocked, &expired) != steps[i].expect) {
			pr_err("TX per-flow order self-test %u: FAIL\n", i + 1);
			return false;
		}
	}
	return true;
}
#endif

static void wg_packet_tx_job_done(struct wg_tx_shard *shard,
				  struct sk_buff *first, enum packet_state state)
{
	struct wg_peer *peer = shard->peer;
	struct noise_keypair *keypair = PACKET_CB(first)->keypair;

	wg_prev_queue_uncount(&shard->queue, first);
	if (likely(state == PACKET_STATE_CRYPTED))
		wg_packet_create_data_done(shard, first);
	else {
		DEV_STATS_ADD(peer->device->dev, tx_dropped,
			      PACKET_CB(first)->queued);
		kfree_skb_list(first);
	}

	wg_noise_keypair_put(keypair, false);
	wg_peer_put(peer);
}

static void wg_packet_tx_send_job(struct wg_tx_shard *shard,
				  struct sk_buff *skb, enum packet_state state,
				  const struct wg_tx_clock *clock, unsigned int stat)
{
	if (READ_ONCE(tx_stats_enable)) {
		if (stat)
			this_cpu_inc(wg_tx_stats[stat]);
		this_cpu_inc(wg_tx_stats[WG_TX_STAT_JOBS]);
		this_cpu_inc(wg_tx_stats[WG_TX_STAT_WAIT +
			min_t(unsigned int, fls(wg_tx_waited_us(skb, clock)),
			      WG_TX_WAIT_BUCKETS - 1)]);
	}
	wg_packet_tx_job_done(shard, skb, state);
}

/* Called with the head still encrypting. Walks the queue behind it and sends
 * the finished jobs whose flows no earlier unsent job shares, leaving the
 * others in place. Returns whether it sent anything.
 */
static bool wg_packet_tx_lookahead(struct wg_tx_shard *shard,
				   struct sk_buff *head,
				   const struct wg_tx_clock *clock)
{
	unsigned int timeout = READ_ONCE(tx_hol_timeout_us);
	u32 timeout_j = timeout / jiffies_to_usecs(1), blocked = 0, expired = 0;
	struct prev_queue_cursor cur;
	enum packet_state state;
	unsigned int scanned = 0;
	bool sent = false;

	wg_tx_job_decide(PACKET_STATE_UNCRYPTED, PACKET_CB(head)->tx_flow_mask,
			 wg_tx_past_timeout(head, clock, timeout, timeout_j),
			 &blocked, &expired);
	/* Nothing can pass a head that holds back every flow seen. */
	if (!(READ_ONCE(shard->flows_seen) & ~blocked))
		return false;

	for (wg_prev_queue_cursor_init(&shard->queue, &cur);
	     cur.entry && scanned < WG_TX_SCAN_LOOKAHEAD; ++scanned) {
		struct sk_buff *skb = cur.entry;

		state = atomic_read_acquire(&PACKET_CB(skb)->state);
		switch (wg_tx_job_decide(state, PACKET_CB(skb)->tx_flow_mask,
					 wg_tx_past_timeout(skb, clock, timeout, timeout_j),
					 &blocked, &expired)) {
		case WG_TX_HOLD:
			if (state == PACKET_STATE_CRYPTED &&
			    !(PACKET_CB(skb)->tx_flags & WG_TX_FLAG_HELD)) {
				PACKET_CB(skb)->tx_flags |= WG_TX_FLAG_HELD;
				if (READ_ONCE(tx_stats_enable))
					this_cpu_inc(wg_tx_stats[WG_TX_STAT_HELD]);
			}
			wg_prev_queue_cursor_advance(&shard->queue, &cur);
			continue;
		case WG_TX_SKIP:
			wg_prev_queue_cursor_unlink(&shard->queue, &cur);
			wg_packet_tx_send_job(shard, skb, state, clock,
					      WG_TX_STAT_SKIPPED);
			break;
		case WG_TX_SEND:
			wg_prev_queue_cursor_unlink(&shard->queue, &cur);
			wg_packet_tx_send_job(shard, skb, state, clock,
					      state == PACKET_STATE_CRYPTED ?
					      WG_TX_STAT_BYPASSED : 0);
			break;
		}
		sent = true;
	}
	return sent;
}

/* Jobs of a shard are sent in queue order per inner flow only: while the head
 * is still being encrypted, a finished job behind it goes out when no earlier
 * unsent job shares a bit of its flow mask, so the head holds back its own
 * flows but not the others. The experimental tx_hol_timeout_us gives up
 * per-flow order: a job encrypting for longer than that stops holding back
 * its flows; their later jobs go out first and it follows when done.
 */
void wg_packet_tx_worker(struct work_struct *work)
{
	struct wg_tx_shard *shard = container_of(work, struct wg_tx_shard, work);
	enum packet_state state;
	struct wg_tx_clock clock;
	struct sk_buff *first;
	bool force = true;

	while ((first = wg_prev_queue_peek(&shard->queue)) != NULL) {
		wg_tx_clock_refresh(&clock, force);
		force = false;
		state = atomic_read_acquire(&PACKET_CB(first)->state);
		if (state == PACKET_STATE_UNCRYPTED) {
			if (!wg_packet_tx_lookahead(shard, first, &clock))
				return;
		} else {
			wg_prev_queue_drop_peeked(&shard->queue);
			wg_packet_tx_send_job(shard, first, state, &clock, 0);
		}
		if (need_resched())
			cond_resched();
	}
	WRITE_ONCE(shard->flows_seen, 0);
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

/* Called under the shard's send_lock and rcu_read_lock_bh(). On success, the
 * caller must pass first to wg_packet_create_data_crypt() in the same RCU-BH
 * section once it has dropped the lock.
 */
static bool wg_packet_create_data(struct wg_peer *peer, struct sk_buff *first)
{
	struct wg_device *wg = peer->device;
	struct wg_tx_shard *shard = &peer->tx_shards[PACKET_CB(first)->tx_shard];
	struct sk_buff *skb, *next;
	unsigned int packets = 0;
	u32 mask = 0, seen;

	skb_list_walk_safe(first, skb, next) {
		mask |= wg_tx_flow_mask(skb);
		++packets;
	}
	PACKET_CB(first)->tx_flow_mask = mask;
	PACKET_CB(first)->tx_flags = 0;
	PACKET_CB(first)->tx_enqueued_j = (u32)jiffies;
	PACKET_CB(first)->tx_enqueued_us = READ_ONCE(tx_stats_enable) ? wg_tx_clock_us() : 0;
	seen = READ_ONCE(shard->flows_seen);
	if ((seen | mask) != seen)
		WRITE_ONCE(shard->flows_seen, seen | mask);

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

/* Staged queue i holds only packets hashed to TX shard i (see wg_xmit()), so
 * one shard's send_lock orders splice, nonce reservation and shard enqueue:
 * each flow keeps its order and its nonces stay ascending in the shard FIFO,
 * while different shards never contend.
 */
static void wg_packet_send_staged_packets_shard(struct wg_peer *peer,
						 unsigned int shard_index)
{
	struct wg_tx_shard *shard = &peer->tx_shards[shard_index];
	struct sk_buff_head *staged_queue = &peer->staged_packet_queues[shard_index];
	struct noise_keypair *keypair, *job_keypair;
	struct sk_buff *skb, *first = NULL, *tail = NULL;
	struct sk_buff_head packets;
	unsigned int packet_count;
	u64 nonce;

	if (skb_queue_empty_lockless(staged_queue))
		return;

	/* First we make sure we have a valid reference to a valid key. */
	rcu_read_lock_bh();
	keypair = wg_noise_keypair_get(
		rcu_dereference_bh(peer->keypairs.current_keypair));
	rcu_read_unlock_bh();

	__skb_queue_head_init(&packets);
	/* Covers both TX enqueue steps, so peer removal (is_dead, then
	 * synchronize_net()) cannot flush the crypt workers between them.
	 */
	rcu_read_lock_bh();
	spin_lock(&shard->send_lock);
	spin_lock(&staged_queue->lock);
	skb_queue_splice_init(staged_queue, &packets);
	spin_unlock(&staged_queue->lock);
	if (unlikely(skb_queue_empty(&packets))) {
		spin_unlock(&shard->send_lock);
		rcu_read_unlock_bh();
		wg_noise_keypair_put(keypair, false);
		return;
	}

	if (unlikely(!keypair || !READ_ONCE(keypair->sending.is_valid)))
		goto out_nokey;
	if (unlikely(wg_birthdate_has_expired(keypair->sending.birthdate,
					      REJECT_AFTER_TIME))) {
		WRITE_ONCE(keypair->sending.is_valid, false);
		goto out_nokey;
	}
	packet_count = skb_queue_len(&packets);
	if (unlikely(!wg_packet_reserve_nonces(&keypair->sending_counter,
					       packet_count, &nonce))) {
		WRITE_ONCE(keypair->sending.is_valid, false);
		goto out_nokey;
	}

	while ((skb = __skb_dequeue(&packets)) != NULL) {
		/* 0 for no outer TOS: no leak. TODO: at some later point, we
		 * might consider using flowi->tos as outer instead.
		 */
		PACKET_CB(skb)->ds = ip_tunnel_ecn_encap(0, ip_hdr(skb), skb);
		PACKET_CB(skb)->nonce = nonce++;
		PACKET_CB(skb)->tx_shard = shard_index;
		skb_mark_not_on_list(skb);
		if (tail)
			tail->next = skb;
		else
			first = skb;
		tail = skb;
	}

	job_keypair = wg_noise_keypair_get(keypair);
	if (unlikely(!job_keypair)) {
		spin_unlock(&shard->send_lock);
		rcu_read_unlock_bh();
		DEV_STATS_ADD(peer->device->dev, tx_dropped, packet_count);
		kfree_skb_list(first);
		wg_noise_keypair_put(keypair, false);
		return;
	}
	PACKET_CB(first)->keypair = job_keypair;
	wg_peer_get(peer);
	if (!wg_packet_create_data(peer, first))
		first = NULL;
	spin_unlock(&shard->send_lock);
	if (first)
		wg_packet_create_data_crypt(peer, first);
	rcu_read_unlock_bh();
	wg_noise_keypair_put(keypair, false);
	return;

out_nokey:
	/* We orphan the packets if we're waiting on a handshake, so that they
	 * don't block a socket's pool.
	 */
	skb_queue_walk(&packets, skb)
		skb_orphan(skb);
	/* Restore the batch at the head so packets staged during the key check
	 * remain behind it in this shard's FIFO.
	 */
	spin_lock(&staged_queue->lock);
	skb_queue_splice(&packets, staged_queue);
	spin_unlock(&staged_queue->lock);
	spin_unlock(&shard->send_lock);
	rcu_read_unlock_bh();
	wg_noise_keypair_put(keypair, false);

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
