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
#include <linux/hash.h>
#include <linux/llist.h>
#include <linux/smp.h>
#include <linux/inetdevice.h>
#include <linux/init.h>
#include <linux/socket.h>
#include <net/ip_tunnels.h>
#include <net/udp.h>
#include <net/sock.h>

/* TX channels reserve nonce ranges concurrently; a cmpxchg keeps the counter
 * from passing REJECT_AFTER_MESSAGES, which rekey checks read atomically.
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

#ifdef DEBUG
static bool __init wg_packet_staged_queue_selftest(void);
static bool __init wg_tx_channel_selftest(void);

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
	return wg_packet_tx_nonce_selftest() &&
	       wg_packet_staged_queue_selftest() &&
	       wg_tx_channel_selftest();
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

static void wg_tx_send_list(struct wg_peer *peer, struct sk_buff *first,
			    unsigned int count);

void wg_packet_send_keepalive(struct wg_peer *peer)
{
	struct endpoint endpoint;
	struct sk_buff *skb;

	if (READ_ONCE(peer->tx_staged)) {
		wg_packet_send_staged_packets(peer);
		return;
	}
	skb = alloc_skb(DATA_PACKET_HEAD_ROOM + MESSAGE_MINIMUM_LENGTH, GFP_ATOMIC);
	if (unlikely(!skb))
		return;
	skb_reserve(skb, DATA_PACKET_HEAD_ROOM);
	skb->dev = peer->device->dev;
	PACKET_CB(skb)->mtu = skb->dev->mtu;
	rcu_read_lock_bh();
	wg_tx_send_list(peer, skb, 1);
	rcu_read_unlock_bh();
	wg_socket_get_peer_endpoint(peer, &endpoint);
	net_dbg_ratelimited("%s: Sending keepalive packet to peer %llu (%pISpfsc)\n",
			    peer->device->dev->name, peer->internal_id,
			    &endpoint.addr);
}

enum {
	/* Nonces reserved at once, right before use. */
	WG_TX_NONCE_CHUNK = 64,
	/* Packets a TX channel's NAPI takes per poll. */
	WG_TX_POLL_BATCH = 64,
	/* Packets, GSO segments included, queued to one TX channel. */
	WG_TX_CHANNEL_QUEUE_MAX = 4096
};

static int wg_udp_gso __read_mostly = 1;
module_param_named(udp_gso, wg_udp_gso, int, 0644);
MODULE_PARM_DESC(udp_gso,
		 "Send each run of encrypted packets of one inner flow as one UDP GSO packet: 0 never, 1 when the outer route's device does UDP segmentation offload, 2 always");

/* UDP payload of one GSO packet: its IPv4 total or IPv6 payload length must fit
 * in 16 bits.
 */
#define WG_GSO_MAX_BYTES (65535 - sizeof(struct iphdr) - sizeof(struct udphdr))

/* Per-CPU pages that GSO packets' payloads are copied to, used with BH
 * disabled. A page is reused once all packets that pointed to it are freed,
 * which costs neither an allocation nor the zeroing of init_on_alloc.
 */
enum { WG_GSO_PAGES = 8, WG_GSO_PAGE_ORDER = 3 };

struct wg_gso_pages {
	struct page_frag frag;
	struct page *pages[WG_GSO_PAGES];
	unsigned int next;
};

static DEFINE_PER_CPU(struct wg_gso_pages, wg_tx_gso_pages);

void wg_packet_send_uninit(void)
{
	struct wg_gso_pages *gp;
	int cpu, i;

	for_each_possible_cpu(cpu) {
		gp = per_cpu_ptr(&wg_tx_gso_pages, cpu);
		for (i = 0; i < WG_GSO_PAGES; ++i) {
			if (gp->pages[i])
				put_page(gp->pages[i]);
			gp->pages[i] = NULL;
		}
		gp->frag.page = NULL;
	}
}

/* Makes room for at least sz bytes at gp->frag: in the current page, in a
 * page no packet uses any more, or in a new one that replaces the oldest.
 */
static bool wg_gso_pages_refill(struct wg_gso_pages *gp, unsigned int sz)
{
	struct page *page;
	unsigned int i;

	if (gp->frag.page && gp->frag.offset + sz <= gp->frag.size)
		return true;
	for (i = 0; i < WG_GSO_PAGES; ++i) {
		page = gp->pages[i];
		if (page && page_ref_count(page) == 1)
			goto found;
	}
	page = alloc_pages(GFP_ATOMIC | __GFP_COMP | __GFP_NOWARN |
			   __GFP_NORETRY, WG_GSO_PAGE_ORDER);
	if (unlikely(!page))
		return false;
	i = gp->next++ % WG_GSO_PAGES;
	if (gp->pages[i])
		put_page(gp->pages[i]);
	gp->pages[i] = page;
found:
	gp->frag.page = page;
	gp->frag.offset = 0;
	gp->frag.size = PAGE_SIZE << WG_GSO_PAGE_ORDER;
	return sz <= gp->frag.size;
}

/* Returns one UDP GSO packet carrying the count encrypted packets of first,
 * all gso_size bytes long but the last, or NULL to send them one by one. The
 * messages are copied to page fragments, so a NIC with UDP segmentation
 * offload can send it as is. It takes over the packets' socket and truesize:
 * as a TCP GSO segment's, its destructor runs once the NIC sent it (or the
 * last of its segments), which keeps TCP small queues' backpressure.
 */
static struct sk_buff *wg_tx_gso_build(struct sk_buff *first, unsigned int count,
				       unsigned int total, unsigned int gso_size)
{
	struct wg_gso_pages *gp = this_cpu_ptr(&wg_tx_gso_pages);
	struct page_frag *pfrag = &gp->frag;
	unsigned int i, len, room, truesize = 0;
	struct sk_buff *gso, *skb, *next;
	u8 *va;

	gso = alloc_skb(SKB_HEADER_LEN, GFP_ATOMIC);
	if (unlikely(!gso))
		return NULL;
	skb_reserve(gso, SKB_HEADER_LEN);
	/* Each fragment holds whole messages, as many as fit in the page. */
	for (i = 0, skb = first; skb; ++i) {
		if (unlikely(i == MAX_SKB_FRAGS ||
			     !wg_gso_pages_refill(gp, skb->len))) {
			kfree_skb(gso);
			return NULL;
		}
		va = page_address(pfrag->page) + pfrag->offset;
		room = pfrag->size - pfrag->offset;
		for (len = 0; skb && len + skb->len <= room; skb = skb->next) {
			WARN_ON_ONCE(skb_copy_bits(skb, 0, va + len, skb->len));
			len += skb->len;
		}
		get_page(pfrag->page);
		skb_fill_page_desc(gso, i, pfrag->page, pfrag->offset, len);
		pfrag->offset += len;
		gso->truesize += len;
	}
	gso->len = gso->data_len = total;
	skb_shinfo(gso)->gso_size = gso_size;
	skb_shinfo(gso)->gso_segs = count;
	skb_shinfo(gso)->gso_type = SKB_GSO_UDP_L4;
	/* As udp_send_skb() leaves a UDP GSO packet: the pseudo-header sum is
	 * set by udp_set_csum(), segments finish theirs.
	 */
	gso->ip_summed = CHECKSUM_PARTIAL;
	gso->csum_start = skb_headroom(gso) - sizeof(struct udphdr);
	gso->csum_offset = offsetof(struct udphdr, check);
	skb_copy_hash(gso, first);
	gso->priority = first->priority;
	gso->sk = first->sk;
	gso->destructor = first->destructor;
	skb_list_walk_safe(first, skb, next) {
		truesize += skb->truesize;
		skb->sk = NULL;
		skb->destructor = NULL;
		consume_skb(skb);
	}
	if (gso->sk)
		gso->truesize = truesize;
	return gso;
}

/* Sends the encrypted packets of list in order. A run of packets of one inner
 * flow (hash, so outer port and flow label), outer DS field and socket, all of
 * one length but a shorter last, goes down the stack as one UDP GSO packet:
 * one route, netfilter and qdisc pass instead of one per packet.
 */
static void wg_tx_send_crypted(struct wg_peer *peer, struct sk_buff *list,
			       u64 *bytes, bool *data_sent)
{
	int mode = READ_ONCE(wg_udp_gso);
	/* Without offload, segmenting after the qdisc costs about what it
	 * saves, plus the copy.
	 */
	bool gso_on = mode > 1 || (mode == 1 && READ_ONCE(peer->tx_uso));
	struct sk_buff *first, *skb, *last, *gso;
	unsigned int count, total, len;
	bool is_keepalive;

	while (list) {
		first = last = list;
		len = total = first->len;
		count = 1;
		if (gso_on && len > message_data_len(0)) {
			for (skb = first->next; skb; skb = skb->next) {
				if (skb->hash != first->hash || skb->len > len ||
				    skb->len == message_data_len(0) ||
				    PACKET_CB(skb)->ds != PACKET_CB(first)->ds ||
				    skb->sk != first->sk ||
				    skb->destructor != first->destructor ||
				    total + skb->len > WG_GSO_MAX_BYTES)
					break;
				last = skb;
				total += skb->len;
				++count;
				if (skb->len < len)
					break;
			}
		}
		list = last->next;
		last->next = NULL;
		if (count > 1) {
			u8 ds = PACKET_CB(first)->ds;

			gso = wg_tx_gso_build(first, count, total, len);
			if (likely(gso)) {
				if (likely(!wg_socket_send_skb_to_peer(peer, gso, ds, true))) {
					*bytes += total;
					*data_sent = true;
				}
				continue;
			}
		}
		skb_list_walk_safe(first, skb, last) {
			skb_mark_not_on_list(skb);
			len = skb->len;
			is_keepalive = len == message_data_len(0);
			if (likely(!wg_socket_send_skb_to_peer(peer, skb,
					PACKET_CB(skb)->ds, !is_keepalive))) {
				*bytes += len;
				*data_sent |= !is_keepalive;
			}
		}
	}
}

/* Encrypts and sends the count packets of first with keypair, in order, from
 * this CPU, with BH disabled, in the RCU-BH section that read keypair from the
 * peer: that keeps it from being freed. Nonces are reserved at most
 * WG_TX_NONCE_CHUNK at a time, right before use; with every CPU doing the same,
 * a sent nonce trails the newest reserved one by about WG_TX_NONCE_CHUNK per
 * CPU, well inside a stock receiver's replay window. Only a CPU stalled between
 * reservation and send (e.g. a preempted vCPU) while others send more than a
 * window can fall behind it; the receiver then drops those packets, as if lost,
 * which costs no more than a stale-nonce check here would. Returns the
 * packets left unsent once the keypair runs out of nonces. Out of line so that
 * encrypt_packet()'s scatterlist is not in the frame of the channel poll.
 */
static noinline struct sk_buff *wg_tx_encrypt_send(struct wg_peer *peer,
						   struct noise_keypair *keypair,
						   struct sk_buff *first,
						   unsigned int count)
{
	struct net_device *dev = peer->device->dev;
	struct wg_peer_stats *stats;
	struct sk_buff *skb = first, *next, *crypted, **tail;
	unsigned int n, dropped = 0;
	bool reserved = false, data_sent = false;
	u64 nonce, bytes = 0;

	while (skb) {
		n = min_t(unsigned int, count, WG_TX_NONCE_CHUNK);
		if (unlikely(!n))
			break;
		if (unlikely(!wg_packet_reserve_nonces(&keypair->sending_counter,
						       n, &nonce))) {
			WRITE_ONCE(keypair->sending.is_valid, false);
			break;
		}
		reserved = true;
		count -= n;
		/* The whole chunk is encrypted, then sent: each loop keeps
		 * its code and data in cache.
		 */
		crypted = NULL;
		tail = &crypted;
		for (; n && skb; --n, skb = next) {
			next = skb->next;
			/* 0 for no outer TOS: no leak. TODO: at some later point, we
			 * might consider using flowi->tos as outer instead.
			 */
			PACKET_CB(skb)->ds = ip_tunnel_ecn_encap(0, ip_hdr(skb), skb);
			PACKET_CB(skb)->nonce = nonce++;
			if (unlikely(!encrypt_packet(skb, keypair))) {
				skb_mark_not_on_list(skb);
				kfree_skb(skb);
				++dropped;
				continue;
			}
			wg_reset_packet(skb, true);
			*tail = skb;
			tail = &skb->next;
		}
		*tail = NULL;
		wg_tx_send_crypted(peer, crypted, &bytes, &data_sent);
	}
	if (unlikely(!reserved))
		return skb;

	stats = this_cpu_ptr(peer->tx_stats);
	u64_stats_update_begin(&stats->syncp);
	u64_stats_add(&stats->bytes, bytes);
	u64_stats_update_end(&stats->syncp);
	if (unlikely(dropped))
		DEV_STATS_ADD(dev, tx_dropped, dropped);
	wg_timers_any_authenticated_packet_traversal(peer);
	wg_timers_any_authenticated_packet_sent(peer);
	if (likely(data_sent))
		wg_timers_data_sent(peer);
	keep_key_fresh(peer);
	return skb;
}

/* Packets wait in the peer's staged queue for a key. While any do
 * (tx_staged), every CPU stages a peer's new packets behind them rather than
 * sending, so a flush sends each flow in order.
 */
static unsigned int wg_packet_stage_list(struct sk_buff_head *queue,
					 struct sk_buff *first, bool *staged)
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
	if (staged)
		WRITE_ONCE(*staged, true);
	spin_unlock_bh(&queue->lock);
	return dropped;
}

/* Sends the peer's staged packets once it has a key, or starts a handshake.
 * One CPU flushes at a time (tx_flushing), taking the whole queue each round,
 * so staged packets leave in order; packets staged meanwhile are taken in the
 * next round, and tx_staged only clears once a round finds the queue empty.
 */
void wg_packet_send_staged_packets(struct wg_peer *peer)
{
	struct sk_buff_head *queue = &peer->staged_packet_queue;
	struct noise_keypair *keypair;
	struct sk_buff *first, *skb, *next;
	struct sk_buff_head rest;
	unsigned int count;

	if (!READ_ONCE(peer->tx_staged))
		return;
	rcu_read_lock_bh();
	spin_lock(&queue->lock);
	if (peer->tx_flushing)
		goto out;
	if (skb_queue_empty(queue)) {
		WRITE_ONCE(peer->tx_staged, false);
		goto out;
	}
	peer->tx_flushing = true;
	do {
		keypair = rcu_dereference_bh(peer->keypairs.current_keypair);
		if (unlikely(!keypair || !READ_ONCE(keypair->sending.is_valid)))
			goto out_nokey;
		if (unlikely(wg_birthdate_has_expired(keypair->sending.birthdate,
						      REJECT_AFTER_TIME))) {
			WRITE_ONCE(keypair->sending.is_valid, false);
			goto out_nokey;
		}
		count = skb_queue_len(queue);
		first = skb_peek(queue);
		skb_peek_tail(queue)->next = NULL;
		__skb_queue_head_init(queue);
		spin_unlock(&queue->lock);

		first = wg_tx_encrypt_send(peer, keypair, first, count);

		spin_lock(&queue->lock);
		if (unlikely(first)) {
			__skb_queue_head_init(&rest);
			skb_list_walk_safe(first, skb, next)
				__skb_queue_tail(&rest, skb);
			skb_queue_splice(&rest, queue);
		}
	} while (!skb_queue_empty(queue));
	WRITE_ONCE(peer->tx_staged, false);
	peer->tx_flushing = false;
out:
	spin_unlock(&queue->lock);
	rcu_read_unlock_bh();
	return;

out_nokey:
	/* We orphan the packets if we're waiting on a handshake, so that they
	 * don't block a socket's pool.
	 */
	skb_queue_walk(queue, skb)
		skb_orphan(skb);
	peer->tx_flushing = false;
	spin_unlock(&queue->lock);
	rcu_read_unlock_bh();

	/* If we're exiting because there's something wrong with the key, it
	 * means we should initiate a new handshake.
	 */
	wg_packet_send_queued_handshake_initiation(peer, false);
}

/* Sends count packets of peer in order, or stages them until there is a key.
 * With BH disabled, in an RCU-BH section that saw !peer->is_dead: peer removal
 * purges the staged queue only after synchronize_net().
 */
static void wg_tx_send_list(struct wg_peer *peer, struct sk_buff *first,
			    unsigned int count)
{
	struct noise_keypair *keypair;
	unsigned int dropped;

	if (unlikely(READ_ONCE(peer->tx_staged)))
		goto stage;
	keypair = rcu_dereference_bh(peer->keypairs.current_keypair);
	if (unlikely(!keypair || !READ_ONCE(keypair->sending.is_valid)))
		goto stage;
	if (unlikely(wg_birthdate_has_expired(keypair->sending.birthdate,
					      REJECT_AFTER_TIME))) {
		WRITE_ONCE(keypair->sending.is_valid, false);
		goto stage;
	}
	first = wg_tx_encrypt_send(peer, keypair, first, count);
	if (likely(!first))
		return;
stage:
	dropped = wg_packet_stage_list(&peer->staged_packet_queue, first,
				       &peer->tx_staged);
	if (unlikely(dropped))
		DEV_STATS_ADD(peer->device->dev, tx_dropped, dropped);
	wg_packet_send_staged_packets(peer);
}

void wg_packet_purge_staged_packets(struct wg_peer *peer)
{
	struct sk_buff_head *queue = &peer->staged_packet_queue;

	spin_lock_bh(&queue->lock);
	DEV_STATS_ADD(peer->device->dev, tx_dropped, queue->qlen);
	__skb_queue_purge(queue);
	/* A flusher owns packets it took off the queue: until it is done, new
	 * packets must still stage behind them, and it clears tx_staged.
	 */
	if (!peer->tx_flushing)
		WRITE_ONCE(peer->tx_staged, false);
	spin_unlock_bh(&queue->lock);
}

#ifdef DEBUG
static bool __init wg_packet_staged_queue_selftest(void)
{
	struct sk_buff_head queues[2];
	struct sk_buff *first = NULL, *tail = NULL, *skb;
	unsigned int i, dropped;
	bool staged = false, passed = false;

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

	dropped = wg_packet_stage_list(&queues[0], first, &staged);
	first = NULL;
	if (dropped != 1 || !staged ||
	    skb_queue_len(&queues[0]) != MAX_STAGED_PACKETS ||
	    skb_peek(&queues[0])->mark != 1 ||
	    skb_peek_tail(&queues[0])->mark != MAX_STAGED_PACKETS)
		goto out;

	skb = alloc_skb(0, GFP_KERNEL);
	if (!skb)
		goto out;
	skb_mark_not_on_list(skb);
	skb->mark = 0;
	if (wg_packet_stage_list(&queues[1], skb, NULL) ||
	    skb_queue_len(&queues[1]) != 1 ||
	    skb_queue_len(&queues[0]) != MAX_STAGED_PACKETS ||
	    skb_peek(&queues[0])->mark != 1)
		goto out;

	skb = alloc_skb(0, GFP_KERNEL);
	if (!skb)
		goto out;
	skb_mark_not_on_list(skb);
	skb->mark = MAX_STAGED_PACKETS + 1;
	if (wg_packet_stage_list(&queues[0], skb, NULL) != 1 ||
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
	dropped = wg_packet_stage_list(&queues[0], first, NULL);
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
		pr_err("Staged packet queue self-test: FAIL\n");
	return passed;
}
#endif

/* TX channels.
 *
 * wg_xmit() looks up the peer on the CPU that produced the packet and queues
 * it to the TX channel, one per CPU, that its inner flow hash maps to, as RSS
 * maps a NIC's flows to CPUs. That channel's NAPI segments GSO packets,
 * encrypts and sends them, run to completion: no crypt ring, no worker wakeup,
 * no per-peer reorder queue. A flow is always sent from the same CPU, through
 * the same per-CPU queues further on (a veth backlog, a NIC TX queue), so it
 * stays in order; only a CPU going on or offline remaps flows. Moving an
 * active flow to spread load, even only while its CPU was saturated,
 * reordered TCP: its packets still queued behind the old CPU were overtaken.
 * So one flow is encrypted by one CPU, and many flows by all of them.
 *
 * Forwarded packets are staged on the producing CPU first, without atomics,
 * and handed over when its own channel's NAPI runs, at the end of the softirq
 * round that forwarded them: one list splice, one count and at most one wakeup
 * per target channel for the round. A forwarded flow is produced on the CPU
 * the NIC's RSS picked, so staging keeps its order. A local flow is produced
 * on its sender's CPU and the CPUs its ACKs arrive on, in turns that staging
 * could reorder; its packets are queued at once, and GSO batches them anyway.
 *
 * Waking a channel takes its NAPI's scheduled state first, as RPS does with
 * its backlog: if the NAPI is already scheduled or running, it is only marked
 * to poll again, and no IPI is sent. Only an idle channel costs an IPI, whose
 * handler puts the NAPI on its CPU's poll list.
 */

static void wg_tx_channel_wake(struct wg_tx_channel *ch,
			       struct wg_tx_channel *self)
{
	wg_channel_wake(&ch->napi, &ch->csd, ch->cpu, ch == self);
}

/* Accounts segs more packets to ch, or returns false at its cap. */
static bool wg_tx_channel_reserve(struct wg_tx_channel *ch, unsigned int segs)
{
	int queued = atomic_add_return(segs, &ch->queued);

	if (likely(queued <= WG_TX_CHANNEL_QUEUE_MAX || queued == segs))
		return true;
	atomic_sub(segs, &ch->queued);
	return false;
}

static void wg_tx_channel_purge(struct sk_buff *skb)
{
	wg_peer_put(PACKET_CB(skb)->tx_peer);
	kfree_skb(skb);
}

/* Hands the packets staged on the CPU of self to their channels, in order. */
static void wg_tx_channel_flush(struct wg_tx_channel *self)
{
	struct sk_buff *rest = self->staged, *skb, *next, **link;
	unsigned int segs, dropped = 0;

	self->staged = NULL;
	self->staged_tail = &self->staged;
	self->staged_count = 0;
	/* One channel at a time: the first packet's, taking its packets
	 * newest first, the order of an llist.
	 */
	while (rest) {
		u16 cpu = PACKET_CB(rest)->tx_cpu;
		struct wg_tx_channel *ch = per_cpu_ptr(self->wg->tx_channels, cpu);
		struct llist_node *first = NULL, *last = NULL;

		segs = 0;
		for (link = &rest, skb = rest; skb; skb = next) {
			next = skb->next;
			if (PACKET_CB(skb)->tx_cpu != cpu) {
				link = &skb->next;
				continue;
			}
			*link = next;
			segs += PACKET_CB(skb)->tx_segs;
			skb->ll_node.next = first;
			first = &skb->ll_node;
			if (!last)
				last = first;
		}
		if (unlikely(!wg_tx_channel_reserve(ch, segs))) {
			llist_for_each_entry_safe(skb, next, first, ll_node) {
				wg_tx_channel_purge(skb);
				++dropped;
			}
			continue;
		}
		if (llist_add_batch(first, last, &ch->list))
			wg_tx_channel_wake(ch, self);
	}
	if (unlikely(dropped))
		DEV_STATS_ADD(self->wg->dev, tx_dropped, dropped);
}

/* From wg_xmit(), with BH disabled, in the RCU-BH section that saw
 * !peer->is_dead, with a peer reference in PACKET_CB(skb)->tx_peer. Returns 0
 * once skb is queued or staged; on error skb and its reference stay the
 * caller's.
 */
int wg_tx_channel_enqueue(struct wg_device *wg, struct sk_buff *skb)
{
	struct wg_tx_channel *self = this_cpu_ptr(wg->tx_channels), *ch;
	unsigned int segs = skb_is_gso(skb) ?
		max_t(unsigned int, skb_shinfo(skb)->gso_segs, 1) : 1;
	int cpu = wg_channel_cpu(skb->hash);

	if (cpu < 0)
		cpu = self->cpu;
	PACKET_CB(skb)->tx_segs = segs;
	PACKET_CB(skb)->tx_cpu = cpu;
	if (!skb->sk) {
		skb->next = NULL;
		*self->staged_tail = skb;
		self->staged_tail = &skb->next;
		if (!self->staged_count++)
			napi_schedule(&self->napi);
		else if (self->staged_count >= WG_TX_POLL_BATCH)
			wg_tx_channel_flush(self);
		return 0;
	}
	ch = per_cpu_ptr(wg->tx_channels, cpu);
	if (unlikely(!wg_tx_channel_reserve(ch, segs)))
		return -ENOSPC;
	/* Only the producer that finds the list empty wakes the NAPI; a poll
	 * empties the list before it sends, so it misses nothing.
	 */
	if (llist_add(&skb->ll_node, &ch->list))
		wg_tx_channel_wake(ch, self);
	return 0;
}

static int wg_tx_channel_poll(struct napi_struct *napi, int budget)
{
	struct wg_tx_channel *ch = container_of(napi, struct wg_tx_channel, napi);
	struct wg_device *wg = ch->wg;
	struct sk_buff *batch[WG_TX_POLL_BATCH];
	unsigned int count = 0, segs = 0, i, j, n;
	struct llist_node *nodes;
	struct sk_buff *skb, *next, *first, **tail;

	/* Only this CPU's producers stage here; after it went offline, none
	 * do, wherever this NAPI now runs.
	 */
	if (ch->staged)
		wg_tx_channel_flush(ch);
	nodes = llist_del_all(&ch->list);
	if (nodes) {
		nodes = llist_reverse_order(nodes);
		llist_for_each_entry_safe(skb, next, nodes, ll_node)
			__skb_queue_tail(&ch->backlog, skb);
	}
	budget = min_t(int, budget, WG_TX_POLL_BATCH);
	while (count < budget && (skb = __skb_dequeue(&ch->backlog)) != NULL) {
		segs += PACKET_CB(skb)->tx_segs;
		batch[count++] = skb;
	}

	/* Runs of one peer: one nonce reservation and one reference drop each. */
	rcu_read_lock_bh();
	for (i = 0; i < count; i = j) {
		struct wg_peer *peer = PACKET_CB(batch[i])->tx_peer;
		bool dead = READ_ONCE(peer->is_dead);

		first = NULL;
		tail = &first;
		n = 0;
		for (j = i; j < count && PACKET_CB(batch[j])->tx_peer == peer; ++j) {
			u32 mtu = PACKET_CB(batch[j])->mtu;

			skb = batch[j];
			if (unlikely(dead)) {
				kfree_skb(skb);
				continue;
			}
			if (skb_is_gso(skb)) {
				struct sk_buff *segs_list = skb_gso_segment(skb, 0);

				if (IS_ERR_OR_NULL(segs_list)) {
					DEV_STATS_INC(wg->dev, tx_errors);
					kfree_skb(skb);
					continue;
				}
				consume_skb(skb);
				skb = segs_list;
			}
			/* Segmentation reuses the control block. */
			for (; skb; skb = skb->next) {
				PACKET_CB(skb)->mtu = mtu;
				*tail = skb;
				tail = &skb->next;
				++n;
			}
		}
		if (first)
			wg_tx_send_list(peer, first, n);
		wg_peer_put_many(peer, j - i);
	}
	rcu_read_unlock_bh();
	if (segs)
		atomic_sub(segs, &ch->queued);

	if (count < budget)
		napi_complete_done(napi, count);
	return count;
}

/* After the RX channels, whose dummy device owns the NAPIs too. */
int wg_tx_channels_init(struct wg_device *wg)
{
	int cpu;

	wg->tx_channels = alloc_percpu(struct wg_tx_channel);
	if (!wg->tx_channels)
		return -ENOMEM;
	for_each_possible_cpu(cpu) {
		struct wg_tx_channel *ch = per_cpu_ptr(wg->tx_channels, cpu);

		init_llist_head(&ch->list);
		atomic_set(&ch->queued, 0);
		skb_queue_head_init(&ch->backlog);
		INIT_CSD(&ch->csd, wg_channel_kick, &ch->napi);
		ch->wg = wg;
		ch->cpu = cpu;
		ch->staged_tail = &ch->staged;
		set_bit(NAPI_STATE_NO_BUSY_POLL, &ch->napi.state);
		netif_napi_add(wg->napi_dev, &ch->napi, wg_tx_channel_poll);
		napi_enable(&ch->napi);
	}
	return 0;
}

/* Once the device no longer transmits, before the RX channels are freed. */
void wg_tx_channels_free(struct wg_device *wg)
{
	struct wg_tx_channel *ch;
	struct sk_buff *skb, *next;
	int cpu;

	/* Each waits for a poll already scheduled, and for the kick that
	 * schedules it; a disabled NAPI takes no more wakeups.
	 */
	for_each_possible_cpu(cpu)
		napi_disable(&per_cpu_ptr(wg->tx_channels, cpu)->napi);
	for_each_possible_cpu(cpu) {
		ch = per_cpu_ptr(wg->tx_channels, cpu);
		skb_list_walk_safe(ch->staged, skb, next)
			wg_tx_channel_purge(skb);
		llist_for_each_entry_safe(skb, next, llist_del_all(&ch->list), ll_node)
			wg_tx_channel_purge(skb);
		while ((skb = __skb_dequeue(&ch->backlog)) != NULL)
			wg_tx_channel_purge(skb);
		__netif_napi_del(&ch->napi);
	}
	synchronize_net();
	free_percpu(wg->tx_channels);
}

#ifdef DEBUG
static bool __init wg_tx_channel_selftest(void)
{
	unsigned int hits[8] = { 0 }, online = num_online_cpus(), i;
	int cpu;

	/* A flow keeps its CPU, an online one, and flows reach every CPU. */
	for (i = 0; i < 64 * online; ++i) {
		u32 hash = i * 0x9e3779b9;

		cpu = wg_channel_cpu(hash);
		if (cpu < 0 || !cpu_online(cpu) || wg_channel_cpu(hash) != cpu)
			goto fail;
		if (cpu < ARRAY_SIZE(hits))
			++hits[cpu];
	}
	for (i = 0; i < ARRAY_SIZE(hits); ++i) {
		if (i < nr_cpu_ids && cpu_online(i) && !hits[i])
			goto fail;
	}
	return true;
fail:
	pr_err("TX channel self-test: FAIL\n");
	return false;
}
#endif
