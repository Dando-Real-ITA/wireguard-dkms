// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include "queueing.h"
#include <linux/skb_array.h>

struct multicore_worker __percpu *
wg_packet_percpu_multicore_worker_alloc(work_func_t function, void *ptr)
{
	int cpu;
	struct multicore_worker __percpu *worker = alloc_percpu(struct multicore_worker);

	if (!worker)
		return NULL;

	for_each_possible_cpu(cpu) {
		per_cpu_ptr(worker, cpu)->ptr = ptr;
		per_cpu_ptr(worker, cpu)->cpu = cpu;
		INIT_WORK(&per_cpu_ptr(worker, cpu)->work, function);
	}
	return worker;
}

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

enum { WG_MIN_PER_CPU_RING = MAX_QUEUED_PACKETS / 8 };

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

/* An entry is one skb on RX and a list of skbs on TX; count packets, so the
 * limit bounds memory in both directions.
 */
bool wg_prev_queue_enqueue(struct prev_queue *queue, struct sk_buff *skb, unsigned int packets)
{
	int count = atomic_read(&queue->count);

	do {
		if (packets > MAX_QUEUED_PACKETS - count)
			return false;
	} while (!atomic_try_cmpxchg(&queue->count, &count, count + packets));
	PACKET_CB(skb)->queued = packets;
	__wg_prev_queue_enqueue(queue, skb);
	return true;
}

struct sk_buff *wg_prev_queue_dequeue(struct prev_queue *queue)
{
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
		atomic_sub(PACKET_CB(tail)->queued, &queue->count);
		return tail;
	}
	if (tail != READ_ONCE(queue->head))
		return NULL;
	__wg_prev_queue_enqueue(queue, STUB(queue));
	next = smp_load_acquire(&NEXT(tail));
	if (next) {
		queue->tail = next;
		atomic_sub(PACKET_CB(tail)->queued, &queue->count);
		return tail;
	}
	return NULL;
}

#undef NEXT
#undef STUB
