// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include "queueing.h"
#include <linux/init.h>
#include <linux/moduleparam.h>
#include <linux/skb_array.h>
#include <linux/sysfs.h>
#include <linux/tick.h>
#include <linux/topology.h>

DEFINE_PER_CPU_SHARED_ALIGNED(struct wg_cpu_load, wg_cpu_load);

unsigned int wg_busy_spread_pct = 90;
module_param_named(busy_spread_pct, wg_busy_spread_pct, uint, 0644);
MODULE_PARM_DESC(busy_spread_pct,
		 "Busy percent at which a CPU counts as saturated: RX hands off part of its own decryption, TX inline encryption part of its jobs, and crypt cursors moving on skip it (0: only queue depth decides)");

bool wg_tx_inline = true;
module_param_named(tx_inline, wg_tx_inline, bool, 0644);
MODULE_PARM_DESC(tx_inline,
		 "Encrypt small jobs transmitted from softirq (forwarding, ACK-clocked TCP) on that CPU while it is not saturated, instead of handing them to a crypt worker");

bool wg_rx_inline = true;
module_param_named(rx_inline, wg_rx_inline, bool, 0644);
MODULE_PARM_DESC(rx_inline,
		 "Decrypt in the receiving softirq when RX would queue the job to that same CPU, instead of waking its crypt worker");

static int wg_cpu_busy_get(char *buffer, const struct kernel_param *kp)
{
	int cpu, len = 0;

	for_each_online_cpu(cpu)
		len += sysfs_emit_at(buffer, len, "%s%u", len ? " " : "",
				     READ_ONCE(per_cpu(wg_cpu_load, cpu).busy));
	len += sysfs_emit_at(buffer, len, "\n");
	return len;
}

static const struct kernel_param_ops wg_cpu_busy_ops = {
	.get = wg_cpu_busy_get,
};
module_param_cb(cpu_busy, &wg_cpu_busy_ops, NULL, 0444);
MODULE_PARM_DESC(cpu_busy,
		 "Last sampled busy percent per online CPU, as used by busy_spread_pct (sampled only while traffic asks)");

/* Takes a new sample when stamp is still the last one; a racing caller that
 * lost the cmpxchg returns the previous value. The first sample, or one after
 * a long gap, only sets the baseline.
 */
unsigned int wg_cpu_load_refresh(int cpu, struct wg_cpu_load *load, unsigned long stamp)
{
	unsigned long now = jiffies;
	u64 idle, iowait, wall, d_idle, d_wall;
	unsigned int busy = 0;

	if (cmpxchg(&load->stamp, stamp, now) != stamp)
		return READ_ONCE(load->busy);
	idle = get_cpu_idle_time_us(cpu, &wall);
	if (idle == (u64)-1)
		goto out;
	iowait = get_cpu_iowait_time_us(cpu, NULL);
	if (iowait != (u64)-1)
		idle += iowait;
	d_idle = idle - load->idle_us;
	d_wall = wall - load->wall_us;
	load->idle_us = idle;
	load->wall_us = wall;
	if (now - stamp > 8 * WG_CPU_LOAD_PERIOD || !d_wall)
		goto out;
	busy = d_idle >= d_wall ? 0 : 100 - div64_u64(d_idle * 100, d_wall);
	busy = (READ_ONCE(load->busy) + busy + 1) / 2;
out:
	WRITE_ONCE(load->busy, busy);
	return busy;
}

static struct multicore_worker __percpu *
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
		w->self_spill = 0;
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
static struct sk_buff *__init wg_prev_queue_dequeue(struct prev_queue *queue)
{
	struct sk_buff *skb = wg_prev_queue_take(queue);

	if (skb)
		wg_prev_queue_uncount(queue, skb);
	return skb;
}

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

static bool __init wg_prev_queue_cursor_selftest(void)
{
	struct prev_queue_cursor cur;
	struct prev_queue queue;
	struct sk_buff *skbs;
	bool success = false;
	unsigned int i;

	skbs = kcalloc(7, sizeof(*skbs), GFP_KERNEL);
	if (!skbs)
		return false;
	wg_prev_queue_init(&queue);
	for (i = 0; i < 4; ++i)
		wg_prev_queue_enqueue(&queue, &skbs[i], 1);

	/* Behind the peeked 0: 1, 2; 3 is the producers' tail and stays. */
	if (wg_prev_queue_peek(&queue) != &skbs[0])
		goto out;
	wg_prev_queue_cursor_init(&queue, &cur);
	if (cur.entry != &skbs[1])
		goto out;
	wg_prev_queue_cursor_advance(&queue, &cur);
	if (cur.entry != &skbs[2] ||
	    wg_prev_queue_cursor_unlink(&queue, &cur) != &skbs[2] || cur.entry)
		goto out;
	wg_prev_queue_uncount(&queue, &skbs[2]);
	wg_prev_queue_drop_peeked(&queue);
	wg_prev_queue_uncount(&queue, &skbs[0]);
	if (wg_prev_queue_dequeue(&queue) != &skbs[1] ||
	    wg_prev_queue_dequeue(&queue) != &skbs[3] ||
	    wg_prev_queue_dequeue(&queue))
		goto out;

	/* The stub now leads the queue: unlink right after it. */
	for (i = 4; i < 7; ++i)
		wg_prev_queue_enqueue(&queue, &skbs[i], 1);
	wg_prev_queue_cursor_init(&queue, &cur);
	if (cur.entry != &skbs[4] ||
	    wg_prev_queue_cursor_unlink(&queue, &cur) != &skbs[4] ||
	    cur.entry != &skbs[5])
		goto out;
	wg_prev_queue_uncount(&queue, &skbs[4]);
	wg_prev_queue_cursor_advance(&queue, &cur);
	if (cur.entry || wg_prev_queue_dequeue(&queue) != &skbs[5] ||
	    wg_prev_queue_dequeue(&queue) != &skbs[6] ||
	    wg_prev_queue_dequeue(&queue) || atomic_read(&queue.count))
		goto out;
	success = true;
out:
	kfree(skbs);
	if (!success)
		pr_err("TX queue cursor self-test: FAIL\n");
	return success;
}

static bool __init wg_self_spill_selftest(void)
{
	unsigned int spill = 0, i;

	/* Saturated: one more eighth per step, capped; dead band holds. */
	for (i = 0; i < WG_SELF_SPILL_STEPS + 2; ++i)
		spill = wg_self_spill_step(spill, 95, 90);
	if (spill != WG_SELF_SPILL_STEPS ||
	    wg_self_spill_step(spill, 80, 90) != spill ||
	    wg_self_spill_step(spill, 74, 90) != spill - 1 ||
	    wg_self_spill_step(0, 10, 90) || wg_self_spill_step(5, 100, 0)) {
		pr_err("crypt queue self spill self-test: FAIL\n");
		return false;
	}
	return true;
}

static bool __init wg_crypt_queue_prefer_self_selftest(void)
{
	struct crypt_queue queue = { .last_cpu = -1 };
	unsigned int i, ring_count = 0;
	int self, cpu;
	unsigned int spread_pct = wg_busy_spread_pct;
	bool success = false;

	/* The queue-depth rules alone; the load of the test CPU is unknown. */
	wg_busy_spread_pct = 0;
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
	wg_busy_spread_pct = spread_pct;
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

	if (!wg_self_spill_selftest() || !wg_crypt_queue_prefer_self_selftest())
		return false;
	if (!wg_prev_queue_shared_count_selftest() ||
	    !wg_prev_queue_cursor_selftest())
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

/* Like dequeue, but the entry stays accounted until wg_prev_queue_uncount(). */
struct sk_buff *wg_prev_queue_take(struct prev_queue *queue)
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
		return tail;
	}
	if (tail != READ_ONCE(queue->head))
		return NULL;
	__wg_prev_queue_enqueue(queue, STUB(queue));
	next = smp_load_acquire(&NEXT(tail));
	if (next) {
		queue->tail = next;
		return tail;
	}
	return NULL;
}

void wg_prev_queue_uncount(struct prev_queue *queue, struct sk_buff *skb)
{
	atomic_sub(PACKET_CB(skb)->queued,
		   queue->shared_count ? queue->shared_count : &queue->count);
}

/* Single consumer. The cursor walks the entries after the peeked one in queue
 * order, skipping the stub. It stops before an entry without a successor: that
 * is the producers' tail, which a producer may be linking after, so it must
 * stay in place. Any entry before it can be unlinked, as producers only write
 * the link of the tail.
 */
static void wg_prev_queue_cursor_settle(struct prev_queue *queue,
					struct prev_queue_cursor *cur)
{
	struct sk_buff *next;

	while (cur->entry) {
		next = smp_load_acquire(&NEXT(cur->entry));
		if (!next) {
			cur->entry = NULL;
			return;
		}
		if (cur->entry != STUB(queue)) {
			cur->next = next;
			return;
		}
		cur->prev = cur->entry;
		cur->entry = next;
	}
}

void wg_prev_queue_cursor_init(struct prev_queue *queue,
			       struct prev_queue_cursor *cur)
{
	cur->prev = NULL;
	cur->entry = queue->tail;
	wg_prev_queue_cursor_settle(queue, cur);
}

void wg_prev_queue_cursor_advance(struct prev_queue *queue,
				  struct prev_queue_cursor *cur)
{
	cur->prev = cur->entry;
	cur->entry = cur->next;
	wg_prev_queue_cursor_settle(queue, cur);
}

/* Unlinks the cursor's entry, still accounted, and moves to the next one. */
struct sk_buff *wg_prev_queue_cursor_unlink(struct prev_queue *queue,
					    struct prev_queue_cursor *cur)
{
	struct sk_buff *skb = cur->entry;

	if (cur->prev)
		NEXT(cur->prev) = cur->next;
	else
		queue->tail = cur->next;
	cur->entry = cur->next;
	wg_prev_queue_cursor_settle(queue, cur);
	return skb;
}

#undef NEXT
#undef STUB
