// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include "queueing.h"
#include <linux/init.h>
#include <linux/skb_array.h>
#include <linux/topology.h>

struct multicore_worker __percpu *
wg_packet_percpu_multicore_worker_alloc(work_func_t function, void *ptr)
{
	int cpu, i;
	struct multicore_worker __percpu *worker = alloc_percpu(struct multicore_worker);
	bool crypt_worker = function == wg_packet_encrypt_worker ||
			    function == wg_packet_decrypt_worker;

	if (!worker)
		return NULL;

	for_each_possible_cpu(cpu) {
		struct multicore_worker *w = per_cpu_ptr(worker, cpu);

		w->ptr = ptr;
		w->cpu = cpu;
		w->batch = NULL;
		w->self_batch = 0;
		INIT_WORK(&w->work, function);
	}
	if (crypt_worker) {
		for_each_possible_cpu(cpu) {
			struct multicore_worker *w = per_cpu_ptr(worker, cpu);

			w->batch = kmalloc_array_node(WG_CRYPT_CHUNK_PACKETS,
						      sizeof(*w->batch), GFP_KERNEL,
						      cpu_to_node(cpu));
			if (w->batch)
				continue;
			for_each_possible_cpu(i)
				kfree(per_cpu_ptr(worker, i)->batch);
			free_percpu(worker);
			return NULL;
		}
	}
	return worker;
}

unsigned int wg_packet_consume_batch_bh(struct ptr_ring *ring,
					struct sk_buff **batch, bool packet_weighted)
{
	unsigned int count = 0, packets = 0;
	struct sk_buff *skb;

	spin_lock_bh(&ring->consumer_lock);
	while (count < WG_CRYPT_CHUNK_PACKETS) {
		unsigned int queued;

		skb = __ptr_ring_peek(ring);
		if (!skb)
			break;
		queued = packet_weighted ? PACKET_CB(skb)->queued : 1;
		if (count && queued > WG_CRYPT_CHUNK_PACKETS - packets)
			break;
		batch[count++] = skb;
		packets += queued;
		__ptr_ring_discard_one(ring);
		if (packets >= WG_CRYPT_CHUNK_PACKETS)
			break;
	}
	spin_unlock_bh(&ring->consumer_lock);

	return count;
}

#ifdef DEBUG
static bool __init wg_prev_queue_shared_count_selftest(void)
{
	struct prev_queue queues[2];
	struct sk_buff *skbs;
	atomic_t shared_count;
	bool success = false;
	unsigned int i;

	skbs = kcalloc(2, sizeof(*skbs), GFP_KERNEL);
	if (!skbs)
		return false;
	wg_prev_queue_init(&queues[0]);
	wg_prev_queue_init(&queues[1]);
	atomic_set(&shared_count, MAX_QUEUED_PACKETS_TX_PER_PEER - 1);
	queues[0].shared_count = &shared_count;
	queues[1].shared_count = &shared_count;

	if (!wg_prev_queue_enqueue(&queues[0], &skbs[0], 1) ||
	    wg_prev_queue_enqueue(&queues[1], &skbs[1], 1) ||
	    atomic_read(&shared_count) != MAX_QUEUED_PACKETS_TX_PER_PEER ||
	    wg_prev_queue_dequeue(&queues[0]) != &skbs[0] ||
	    atomic_read(&shared_count) != MAX_QUEUED_PACKETS_TX_PER_PEER - 1)
		goto out;
	success = true;
out:
	for (i = 0; i < ARRAY_SIZE(queues); ++i)
		wg_prev_queue_dequeue(&queues[i]);
	kfree(skbs);
	if (!success)
		pr_err("crypt queue shared TX count self-test: FAIL\n");
	return success;
}

static bool __init wg_crypt_queue_prefer_self_selftest(void)
{
	struct crypt_queue queue = { .last_cpu = -1 };
	unsigned int i, ring_count = 0;
	int self, cpu;
	bool success = false;

	queue.rings = kcalloc(nr_cpu_ids, sizeof(*queue.rings), GFP_KERNEL);
	queue.worker = alloc_percpu(struct multicore_worker);
	if (!queue.rings || !queue.worker)
		goto out;
	for (; ring_count < nr_cpu_ids; ++ring_count) {
		if (ptr_ring_init(&queue.rings[ring_count], 4, GFP_KERNEL))
			goto out;
	}

	local_bh_disable();
	self = smp_processor_id();
	if (wg_crypt_queue_next_cpu(&queue, &queue.last_cpu, &queue.batch, 3, true) != self)
		goto out_bh;
	if (ptr_ring_produce(&queue.rings[self], &queue))
		goto out_bh;
	for (i = 0; i < 3; ++i) {
		if (wg_crypt_queue_next_cpu(&queue, &queue.last_cpu, &queue.batch, 3, true) != self)
			goto out_bh;
	}
	cpu = wg_crypt_queue_next_cpu(&queue, &queue.last_cpu, &queue.batch, 3, true);
	if ((num_online_cpus() > 1) != (cpu != self))
		goto out_bh;
	ptr_ring_consume(&queue.rings[self]);
	if (wg_crypt_queue_next_cpu(&queue, &queue.last_cpu, &queue.batch, 3, true) != self ||
	    this_cpu_ptr(queue.worker)->self_batch)
		goto out_bh;
	success = true;
out_bh:
	local_bh_enable();
out:
	for (i = 0; i < ring_count; ++i)
		ptr_ring_cleanup(&queue.rings[i], NULL);
	free_percpu(queue.worker);
	kfree(queue.rings);
	if (!success)
		pr_err("crypt queue prefer-self self-test: FAIL\n");
	return success;
}

bool __init wg_packet_queue_batch_selftest(void)
{
	struct ptr_ring ring;
	struct sk_buff *skbs, **batch;
	unsigned int count, i;
	bool ring_initialized = false, success = false;

	if (!wg_crypt_queue_prefer_self_selftest())
		return false;
	if (!wg_prev_queue_shared_count_selftest())
		return false;

	skbs = kcalloc(WG_CRYPT_CHUNK_PACKETS + 2, sizeof(*skbs), GFP_KERNEL);
	batch = kmalloc_array(WG_CRYPT_CHUNK_PACKETS, sizeof(*batch), GFP_KERNEL);
	if (!skbs || !batch) {
		pr_err("crypt queue batch self-test allocation: FAIL\n");
		goto out;
	}
	if (ptr_ring_init(&ring, WG_CRYPT_CHUNK_PACKETS + 2, GFP_KERNEL)) {
		pr_err("crypt queue batch self-test ring init: FAIL\n");
		goto out;
	}
	ring_initialized = true;

	for (i = 0; i < WG_CRYPT_CHUNK_PACKETS + 2; ++i) {
		if (ptr_ring_produce_bh(&ring, &skbs[i])) {
			pr_err("crypt queue batch self-test RX produce: FAIL\n");
			goto out;
		}
	}
	count = wg_packet_consume_batch_bh(&ring, batch, false);
	if (count != WG_CRYPT_CHUNK_PACKETS) {
		pr_err("crypt queue batch self-test RX chunk size: FAIL\n");
		goto out;
	}
	for (i = 0; i < count; ++i) {
		if (batch[i] != &skbs[i]) {
			pr_err("crypt queue batch self-test RX order: FAIL\n");
			goto out;
		}
	}
	count = wg_packet_consume_batch_bh(&ring, batch, false);
	if (count != 2 || batch[0] != &skbs[WG_CRYPT_CHUNK_PACKETS] ||
	    batch[1] != &skbs[WG_CRYPT_CHUNK_PACKETS + 1] ||
	    wg_packet_consume_batch_bh(&ring, batch, false)) {
		pr_err("crypt queue batch self-test RX remainder: FAIL\n");
		goto out;
	}

	PACKET_CB(&skbs[0])->queued = 64;
	PACKET_CB(&skbs[1])->queued = 64;
	PACKET_CB(&skbs[2])->queued = WG_CRYPT_CHUNK_PACKETS + 1;
	PACKET_CB(&skbs[3])->queued = 1;
	for (i = 0; i < 4; ++i) {
		if (ptr_ring_produce_bh(&ring, &skbs[i])) {
			pr_err("crypt queue batch self-test TX produce: FAIL\n");
			goto out;
		}
	}
	count = wg_packet_consume_batch_bh(&ring, batch, true);
	if (count != 2 || batch[0] != &skbs[0] || batch[1] != &skbs[1]) {
		pr_err("crypt queue batch self-test TX weighted boundary: FAIL\n");
		goto out;
	}
	count = wg_packet_consume_batch_bh(&ring, batch, true);
	if (count != 1 || batch[0] != &skbs[2]) {
		pr_err("crypt queue batch self-test TX oversized entry: FAIL\n");
		goto out;
	}
	count = wg_packet_consume_batch_bh(&ring, batch, true);
	if (count != 1 || batch[0] != &skbs[3] ||
	    wg_packet_consume_batch_bh(&ring, batch, true)) {
		pr_err("crypt queue batch self-test TX remainder: FAIL\n");
		goto out;
	}

	success = true;
	pr_info("crypt queue batch self-tests: pass\n");
out:
	if (ring_initialized)
		ptr_ring_cleanup(&ring, NULL);
	kfree(batch);
	kfree(skbs);
	return success;
}
#endif

/* Rings of CPUs that were offline at init have size 0: always empty, produce
 * fails with -ENOSPC (overflow moves on), and cleanup is a no-op.
 */
static void wg_packet_queue_free_rings(struct crypt_queue *queue, bool purge)
{
	unsigned int i;

	for (i = 0; i < queue->nr_rings; ++i) {
		WARN_ON(!purge && !__ptr_ring_empty(&queue->rings[i]));
		ptr_ring_cleanup(&queue->rings[i], purge ? __skb_array_destroy_skb : NULL);
	}
	kfree(queue->rings);
	queue->rings = NULL;
}

struct wg_ring_init_args {
	struct ptr_ring *ring;
	unsigned int size;
};

static long wg_ring_init_fn(void *ptr)
{
	struct wg_ring_init_args *args = ptr;

	return ptr_ring_init(args->ring, args->size, GFP_KERNEL);
}

enum { WG_MIN_PER_CPU_RING = MAX_QUEUED_PACKETS_TX_PER_PEER / 8 };

/* With per_cpu, len is the total capacity, split over one ring per CPU online
 * now; those CPUs are assumed to stay online. Each ring is allocated by a worker
 * on its CPU, so it lands on that CPU's NUMA node.
 */
int wg_packet_queue_init(struct crypt_queue *queue, work_func_t function,
			 unsigned int len, bool per_cpu)
{
	const unsigned int max_ring = KMALLOC_MAX_SIZE / sizeof(void *);
	struct wg_ring_init_args args;
	unsigned int cpu;
	long ret;

	memset(queue, 0, sizeof(*queue));
	queue->last_cpu = -1;
	queue->nr_rings = per_cpu ? nr_cpu_ids : 1;
	queue->rings = kcalloc(queue->nr_rings, sizeof(*queue->rings), GFP_KERNEL);
	if (!queue->rings)
		return -ENOMEM;
	if (per_cpu) {
		for_each_possible_cpu(cpu) {
			spin_lock_init(&queue->rings[cpu].producer_lock);
			spin_lock_init(&queue->rings[cpu].consumer_lock);
		}
		args.size = clamp_t(unsigned int, DIV_ROUND_UP(len, num_online_cpus()),
				    WG_MIN_PER_CPU_RING, max_ring);
		for_each_online_cpu(cpu) {
			args.ring = &queue->rings[cpu];
			ret = work_on_cpu(cpu, wg_ring_init_fn, &args);
			if (ret)
				goto err;
		}
	} else {
		ret = ptr_ring_init(&queue->rings[0], len, GFP_KERNEL);
		if (ret)
			goto err;
	}
	queue->worker = wg_packet_percpu_multicore_worker_alloc(function, queue);
	if (!queue->worker) {
		ret = -ENOMEM;
		goto err;
	}
	return 0;

err:
	wg_packet_queue_free_rings(queue, false);
	return ret;
}

void wg_packet_queue_free(struct crypt_queue *queue, bool purge)
{
	unsigned int cpu;

	if (queue->worker) {
		for_each_possible_cpu(cpu)
			kfree(per_cpu_ptr(queue->worker, cpu)->batch);
	}
	free_percpu(queue->worker);
	wg_packet_queue_free_rings(queue, purge);
}

#define NEXT(skb) ((skb)->prev)
#define STUB(queue) ((struct sk_buff *)&queue->empty)

void wg_prev_queue_init(struct prev_queue *queue)
{
	NEXT(STUB(queue)) = NULL;
	queue->head = queue->tail = STUB(queue);
	queue->peeked = NULL;
	atomic_set(&queue->count, 0);
	queue->shared_count = NULL;
	BUILD_BUG_ON(
		offsetof(struct sk_buff, next) != offsetof(struct prev_queue, empty.next) -
							offsetof(struct prev_queue, empty) ||
		offsetof(struct sk_buff, prev) != offsetof(struct prev_queue, empty.prev) -
							 offsetof(struct prev_queue, empty));
}

static void __wg_prev_queue_enqueue(struct prev_queue *queue, struct sk_buff *skb)
{
	WRITE_ONCE(NEXT(skb), NULL);
	WRITE_ONCE(NEXT(xchg_release(&queue->head, skb)), skb);
}

/* A TX entry is a list of skbs; count packets rather than lists.
 */
bool wg_prev_queue_enqueue(struct prev_queue *queue, struct sk_buff *skb, unsigned int packets)
{
	atomic_t *count_ptr = queue->shared_count ? queue->shared_count : &queue->count;
	int count = atomic_read(count_ptr);

	do {
		if (packets > MAX_QUEUED_PACKETS_TX_PER_PEER - count)
			return false;
	} while (!atomic_try_cmpxchg(count_ptr, &count, count + packets));
	PACKET_CB(skb)->queued = packets;
	__wg_prev_queue_enqueue(queue, skb);
	return true;
}

struct sk_buff *wg_prev_queue_dequeue(struct prev_queue *queue)
{
	atomic_t *count_ptr = queue->shared_count ? queue->shared_count : &queue->count;
	struct sk_buff *tail = queue->tail, *next = smp_load_acquire(&NEXT(tail));

	if (tail == STUB(queue)) {
		if (!next)
			return NULL;
		queue->tail = next;
		tail = next;
		next = smp_load_acquire(&NEXT(next));
	}
	if (next) {
		queue->tail = next;
		atomic_sub(PACKET_CB(tail)->queued, count_ptr);
		return tail;
	}
	if (tail != READ_ONCE(queue->head))
		return NULL;
	__wg_prev_queue_enqueue(queue, STUB(queue));
	next = smp_load_acquire(&NEXT(tail));
	if (next) {
		queue->tail = next;
		atomic_sub(PACKET_CB(tail)->queued, count_ptr);
		return tail;
	}
	return NULL;
}

#undef NEXT
#undef STUB
