/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#ifndef _WG_QUEUEING_H
#define _WG_QUEUEING_H

#include "peer.h"
#include <linux/types.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <net/ip_tunnels.h>

struct wg_device;
struct wg_peer;
struct multicore_worker;
struct crypt_queue;
struct prev_queue;
struct ptr_ring;
struct sk_buff;

/* queueing.c APIs: */
int wg_packet_queue_init(struct crypt_queue *queue, work_func_t function,
			 unsigned int len, bool per_cpu);
void wg_packet_queue_free(struct crypt_queue *queue, bool purge);
struct multicore_worker __percpu *
wg_packet_percpu_multicore_worker_alloc(work_func_t function, void *ptr);
unsigned int wg_packet_consume_batch_bh(struct ptr_ring *ring,
					struct sk_buff **batch, bool packet_weighted);

/* receive.c APIs: */
void wg_packet_receive(struct wg_device *wg, struct sk_buff *skb);
void wg_packet_handshake_receive_worker(struct work_struct *work);
/* NAPI poll function: */
int wg_packet_rx_poll(struct napi_struct *napi, int budget);
/* Workqueue worker: */
void wg_packet_decrypt_worker(struct work_struct *work);

/* send.c APIs: */
void wg_packet_send_queued_handshake_initiation(struct wg_peer *peer,
						bool is_retry);
void wg_packet_send_handshake_response(struct wg_peer *peer);
void wg_packet_send_handshake_cookie(struct wg_device *wg,
				     struct sk_buff *initiating_skb,
				     __le32 sender_index);
void wg_packet_send_keepalive(struct wg_peer *peer);
void wg_packet_purge_staged_packets(struct wg_peer *peer);
void wg_packet_stage_packets(struct wg_peer *peer, unsigned int shard_index,
			    struct sk_buff *first);
void wg_packet_send_staged_packets(struct wg_peer *peer);
/* Workqueue workers: */
void wg_packet_handshake_send_worker(struct work_struct *work);
void wg_packet_tx_worker(struct work_struct *work);
void wg_packet_encrypt_worker(struct work_struct *work);

static inline bool wg_rx_queue_reserve(atomic_t *queue_count)
{
	int count = atomic_read(queue_count);

	do {
		if (unlikely(count >= MAX_QUEUED_PACKETS_RX_PER_SHARD))
			return false;
	} while (!atomic_try_cmpxchg(queue_count, &count, count + 1));
	return true;
}

enum packet_state {
	PACKET_STATE_UNCRYPTED,
	PACKET_STATE_CRYPTED,
	PACKET_STATE_DEAD
};

struct packet_cb {
	u64 nonce;
	u64 tx_seq;
	struct noise_keypair *keypair;
	atomic_t state;
	u32 mtu;
	u32 queued; /* packets accounted in the prev_queue for this entry */
	u32 rx_flow_hash;
	u8 ds;
	u8 tx_shard;
	u8 rx_shard;
};

#define PACKET_CB(skb) ((struct packet_cb *)((skb)->cb))
#define PACKET_PEER(skb) (PACKET_CB(skb)->keypair->entry.peer)

static inline bool wg_check_packet_protocol(struct sk_buff *skb)
{
	__be16 real_protocol = ip_tunnel_parse_protocol(skb);
	return real_protocol && skb->protocol == real_protocol;
}

static inline void wg_reset_packet(struct sk_buff *skb, bool encapsulating)
{
	u8 l4_hash = skb->l4_hash;
	u8 sw_hash = skb->sw_hash;
	u32 hash = skb->hash;
	u8 tstamp_type = skb->tstamp_type;
	skb_scrub_packet(skb, true);
	memset(&skb->headers, 0, sizeof(skb->headers));
	if (encapsulating) {
		skb->l4_hash = l4_hash;
		skb->sw_hash = sw_hash;
		skb->hash = hash;
		skb->tstamp_type = tstamp_type;
	}
	skb->queue_mapping = 0;
	skb->nohdr = 0;
	skb->peeked = 0;
	skb->mac_len = 0;
	skb->dev = NULL;
#ifdef CONFIG_NET_SCHED
	skb->tc_index = 0;
#endif
	skb_reset_redirect(skb);
	skb->hdr_len = skb_headroom(skb);
	skb_reset_mac_header(skb);
	skb_reset_network_header(skb);
	skb_reset_transport_header(skb);
	skb_probe_transport_header(skb);
	skb_reset_inner_headers(skb);
}

/* This function is racy, in the sense that it's called while last_cpu is
 * unlocked, so it could return the same CPU twice. Adding locking or using
 * atomic sequence numbers is slower though, and the consequences of racing are
 * harmless, so live with it.
 */
static inline int wg_cpumask_next_online(int *last_cpu)
{
	int cpu = cpumask_next(READ_ONCE(*last_cpu), cpu_online_mask);
	if (cpu >= nr_cpu_ids)
		cpu = cpumask_first(cpu_online_mask);
	WRITE_ONCE(*last_cpu, cpu);
	return cpu;
}

enum {
	WG_RX_CRYPT_BATCH = 2048,
	WG_TX_CRYPT_BATCH = 128,
	WG_CRYPT_CHUNK_PACKETS = 128,
	WG_CRYPT_RING_OVERFLOW = 3
};

/* Picks the CPU, and so the per-CPU ring, for the next crypt job.
 * With prefer_self (RX, from softirq), the calling CPU comes first: it is
 * awake and the skb is cache-hot there, so no other CPU needs waking. It takes
 * jobs while its ring is empty, then up to batch_max more until the ring is
 * seen empty again (per-CPU count, so RX CPUs of different peers do not
 * interfere). Beyond that, jobs spread as below but skip the calling CPU.
 * TX does not prefer self: the caller is often the sending application's
 * thread, and a crypt worker on its CPU only runs when that thread yields,
 * which halved single-flow UDP throughput.
 * Spreading follows a cursor (*last_cpu, *batch): one per device for RX, one
 * per TX shard, starting at the shard's CPU, so the shards of a peer spill to
 * different CPUs. While the cursor CPU's ring is empty its worker keeps up, so
 * jobs stay on that CPU, with no extra wakeups and hot caches. Once its ring
 * backs up, keep using it until the batch counter reaches batch_max, then move
 * to the next online CPU. The fan-out thus follows the backlog: more load backs
 * up more rings and reaches more CPUs, light load stays on a few awake ones.
 * Keeping a target for a batch matters on RX: waking an idle worker on another
 * CPU costs an IPI, and paying that per packet saturates the CPU of the single
 * RSS queue a peer's outer flow lands on; later queue_work_on() calls find the
 * work pending or running.
 * Callers have BH disabled. Races on a cursor are harmless: at worst a job
 * lands on another CPU than intended.
 */
static inline int wg_crypt_queue_next_cpu(struct crypt_queue *queue, int *last_cpu,
					  unsigned int *batch, unsigned int batch_max,
					  bool prefer_self)
{
	int self = -1;
	int cpu;
	unsigned int n;

	if (prefer_self) {
		struct multicore_worker *w = this_cpu_ptr(queue->worker);

		self = smp_processor_id();
		/* Lock-free hint; rings are never resized. */
		if (__ptr_ring_empty(&queue->rings[self])) {
			if (w->self_batch)
				w->self_batch = 0;
			return self;
		}
		if (w->self_batch < batch_max) {
			++w->self_batch;
			return self;
		}
	}

	cpu = READ_ONCE(*last_cpu);
	if (likely(cpu >= 0 && cpu < nr_cpu_ids && cpu_online(cpu) && cpu != self)) {
		/* Lock-free hint; rings are never resized. */
		if (__ptr_ring_empty(&queue->rings[cpu])) {
			if (READ_ONCE(*batch))
				WRITE_ONCE(*batch, 0);
			return cpu;
		}
		n = READ_ONCE(*batch) + 1;
		if (n < batch_max) {
			WRITE_ONCE(*batch, n);
			return cpu;
		}
	}
	WRITE_ONCE(*batch, 0);
	cpu = wg_cpumask_next_online(last_cpu);
	if (prefer_self && cpu == self && num_online_cpus() > 1)
		cpu = wg_cpumask_next_online(last_cpu);
	return cpu;
}

void wg_prev_queue_init(struct prev_queue *queue);

/* Multi producer */
bool wg_prev_queue_enqueue(struct prev_queue *queue, struct sk_buff *skb, unsigned int packets);

/* Single consumer */
struct sk_buff *wg_prev_queue_dequeue(struct prev_queue *queue);

/* Single consumer */
static inline struct sk_buff *wg_prev_queue_peek(struct prev_queue *queue)
{
	if (queue->peeked)
		return queue->peeked;
	queue->peeked = wg_prev_queue_dequeue(queue);
	return queue->peeked;
}

/* Single consumer */
static inline void wg_prev_queue_drop_peeked(struct prev_queue *queue)
{
	queue->peeked = NULL;
}

/* Produces to the ring of cpu; if it is full, to those of up to
 * WG_CRYPT_RING_OVERFLOW next online CPUs. Workers only drain their own ring, so
 * the caller must wake the returned CPU, which owns the ring that took ptr.
 */
static inline int wg_crypt_queue_produce_bh(struct crypt_queue *queue, void *ptr, int cpu)
{
	int first = cpu;
	unsigned int i;

	for (i = 0; i <= WG_CRYPT_RING_OVERFLOW; ++i) {
		if (!ptr_ring_produce_bh(&queue->rings[cpu], ptr))
			return cpu;
		cpu = cpumask_next(cpu, cpu_online_mask);
		if (cpu >= nr_cpu_ids)
			cpu = cpumask_first(cpu_online_mask);
		if (cpu == first)
			break;
	}
	return -ENOSPC;
}

/* Workers drain only the ring of the CPU they were queued for. */
static inline struct ptr_ring *wg_crypt_queue_worker_ring(struct work_struct *work)
{
	struct multicore_worker *worker = container_of(work, struct multicore_worker, work);

	return &((struct crypt_queue *)worker->ptr)->rings[worker->cpu];
}

/* TX step 1, under peer->tx_seq_lock so each shard's FIFO follows tx_seq:
 * queue the job for the in-order shard worker, which waits for the state to
 * change to CRYPTED or DEAD before sending.
 */
static inline bool wg_queue_enqueue_tx_shard(struct wg_tx_shard *shard, struct sk_buff *skb,
					     unsigned int packets)
{
	atomic_set_release(&PACKET_CB(skb)->state, PACKET_STATE_UNCRYPTED);
	return wg_prev_queue_enqueue(&shard->queue, skb, packets);
}

/* TX step 2, after dropping peer->tx_seq_lock but in the same RCU-BH section
 * as step 1: hand the job to an encryption worker. Producing and waking a
 * worker (an IPI when it is idle) does not need the lock; holding it there
 * serialized all senders of a peer. Concurrent callers race on the shard
 * cursor, which is only a hint: at worst a job lands on another CPU.
 */
static inline int wg_queue_enqueue_per_device_tx(struct crypt_queue *device_queue,
						 struct wg_tx_shard *shard, struct sk_buff *skb,
						 struct workqueue_struct *wq)
{
	int target, cpu;

	target = wg_crypt_queue_next_cpu(device_queue, &shard->crypt_cpu, &shard->crypt_batch,
					 WG_TX_CRYPT_BATCH, false);
	cpu = wg_crypt_queue_produce_bh(device_queue, skb, target);
	if (unlikely(cpu < 0))
		return -EPIPE;
	if (unlikely(cpu != target)) {
		WRITE_ONCE(shard->crypt_cpu, cpu);
		WRITE_ONCE(shard->crypt_batch, 0);
	}
	queue_work_on(cpu, wq, &per_cpu_ptr(device_queue->worker, cpu)->work);
	return 0;
}

static inline int wg_queue_enqueue_per_device_and_rx_peer(
	struct crypt_queue *device_queue, struct wg_peer *peer,
	struct sk_buff *skb, struct workqueue_struct *wq)
{
	unsigned int shard_index;
	struct wg_rx_shard *shard;
	unsigned int shard_count;
	u32 hash;
	int target, cpu;

	atomic_set_release(&PACKET_CB(skb)->state, PACKET_STATE_UNCRYPTED);
	hash = skb_get_hash(skb);
	PACKET_CB(skb)->rx_flow_hash = hash;

	for (;;) {
		shard_count = smp_load_acquire(&peer->rx_shard_count);
		if (shard_count > 1) {
			shard_index = hash & (shard_count - 1);
			shard = shard_index ?
				&peer->rx_shards_extra[shard_index - 1] :
				&peer->rx_shard0;
			if (unlikely(!wg_rx_queue_reserve(&shard->queue_count)))
				return -ENOSPC;
			spin_lock_bh(&shard->queue.lock);
			__skb_queue_tail(&shard->queue, skb);
			spin_unlock_bh(&shard->queue.lock);
			break;
		}

		spin_lock_bh(&peer->rx_queue_lock);
		if (peer->rx_shard_count > 1) {
			spin_unlock_bh(&peer->rx_queue_lock);
			continue;
		}
		shard = &peer->rx_shard0;
		if (unlikely(!wg_rx_queue_reserve(&shard->queue_count))) {
			spin_unlock_bh(&peer->rx_queue_lock);
			return -ENOSPC;
		}
		shard_index = 0;
		spin_lock(&shard->queue.lock);
		__skb_queue_tail(&shard->queue, skb);
		spin_unlock(&shard->queue.lock);

		if (peer->rx_shard_target_count > 1 &&
		    !peer->rx_shards_prepared && !peer->rx_shards_failed) {
			if (!peer->rx_first_hash_valid) {
				peer->rx_first_hash = hash;
				peer->rx_first_hash_valid = true;
			} else if (hash != peer->rx_first_hash) {
				peer->rx_second_hash_seen = true;
			}
			if (peer->rx_second_hash_seen && !peer->rx_shards_pending) {
				peer->rx_shards_pending = true;
				schedule_work(&peer->rx_shard_work);
			}
		}
		spin_unlock_bh(&peer->rx_queue_lock);
		break;
	}
	PACKET_CB(skb)->rx_shard = shard_index;

	target = wg_crypt_queue_next_cpu(device_queue, &device_queue->last_cpu, &device_queue->batch,
					 WG_RX_CRYPT_BATCH, true);
	cpu = wg_crypt_queue_produce_bh(device_queue, skb, target);
	if (unlikely(cpu < 0))
		return -EPIPE;
	if (unlikely(cpu != target)) {
		WRITE_ONCE(device_queue->last_cpu, cpu);
		WRITE_ONCE(device_queue->batch, 0);
	}
	queue_work_on(cpu, wq, &per_cpu_ptr(device_queue->worker, cpu)->work);
	return 0;
}

static inline void wg_queue_enqueue_per_peer_tx(struct sk_buff *skb, enum packet_state state)
{
	/* We take a reference, because as soon as we call atomic_set, the
	 * peer can be freed from below us.
	 */
	struct wg_peer *peer = wg_peer_get(PACKET_PEER(skb));
	struct wg_tx_shard *shard = &peer->tx_shards[PACKET_CB(skb)->tx_shard];

	atomic_set_release(&PACKET_CB(skb)->state, state);
	queue_work_on(shard->cpu, peer->device->packet_crypt_wq, &shard->work);
	wg_peer_put(peer);
}

static inline void wg_queue_enqueue_per_peer_rx(struct sk_buff *skb, enum packet_state state)
{
	/* We take a reference, because as soon as we call atomic_set, the
	 * peer can be freed from below us.
	 */
	struct wg_peer *peer = wg_peer_get(PACKET_PEER(skb));
	struct wg_rx_shard *shard =
		PACKET_CB(skb)->rx_shard ?
		&peer->rx_shards_extra[PACKET_CB(skb)->rx_shard - 1] :
		&peer->rx_shard0;

	atomic_set_release(&PACKET_CB(skb)->state, state);
	napi_schedule(&shard->napi);
	wg_peer_put(peer);
}

#ifdef DEBUG
bool wg_packet_counter_selftest(void);
bool wg_packet_rx_selftest(void);
bool wg_packet_queue_batch_selftest(void);
bool wg_packet_tx_sequence_selftest(void);
#endif

#endif /* _WG_QUEUEING_H */
