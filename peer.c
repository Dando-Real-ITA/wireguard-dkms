// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include "peer.h"
#include "device.h"
#include "queueing.h"
#include "timers.h"
#include "peerlookup.h"
#include "noise.h"
#include "socket.h"

#include <linux/lockdep.h>
#include <linux/rcupdate.h>
#include <linux/list.h>
#include <linux/cpu.h>
#include <linux/log2.h>

static struct kmem_cache *peer_cache;

static void peer_release(struct percpu_ref *ref);
static atomic64_t peer_counter = ATOMIC64_INIT(0);

static void peer_rx_shards_maybe_enable(struct wg_peer *peer)
{
	lockdep_assert_held(&peer->rx_queue_lock);
	if (peer->rx_shards_prepared && !peer->rx_active &&
	    !atomic_read(&peer->rx_shard0.queue_count))
		smp_store_release(&peer->rx_shard_count,
				  peer->rx_shard_target_count);
}

static void peer_rx_shard_worker(struct work_struct *work)
{
	struct wg_peer *peer = container_of(work, struct wg_peer, rx_shard_work);
	struct wg_rx_shard *shards;
	unsigned int i;

	if (unlikely(READ_ONCE(peer->is_dead)))
		return;

	shards = kcalloc(peer->rx_shard_target_count - 1, sizeof(*shards),
			 GFP_KERNEL);
	if (unlikely(!shards)) {
		spin_lock_bh(&peer->rx_queue_lock);
		peer->rx_shards_pending = false;
		peer->rx_shards_failed = true;
		spin_unlock_bh(&peer->rx_queue_lock);
		netdev_warn(peer->device->dev,
			    "Unable to allocate RX shards for peer %llu\n",
			    peer->internal_id);
		return;
	}

	for (i = 1; i < peer->rx_shard_target_count; ++i) {
		struct wg_rx_shard *shard = &shards[i - 1];

		shard->peer = peer;
		skb_queue_head_init(&shard->queue);
		atomic_set(&shard->queue_count, 0);
		u64_stats_init(&shard->rx_bytes_syncp);
		u64_stats_set(&shard->rx_bytes, 0);
		set_bit(NAPI_STATE_NO_BUSY_POLL, &shard->napi.state);
		netif_napi_add(peer->device->dev, &shard->napi, wg_packet_rx_poll);
		napi_enable(&shard->napi);
	}

	spin_lock_bh(&peer->rx_queue_lock);
	peer->rx_shards_extra = shards;
	peer->rx_shards_prepared = true;
	peer->rx_shards_pending = false;
	peer_rx_shards_maybe_enable(peer);
	spin_unlock_bh(&peer->rx_queue_lock);
}

/* Before activation only shard 0 can poll, with one batch in flight.
 * Once activated no shard needs this peer-wide lock on completion.
 */
void wg_peer_rx_batch_done(struct wg_peer *peer)
{
	spin_lock_bh(&peer->rx_queue_lock);
	peer->rx_active = false;
	peer_rx_shards_maybe_enable(peer);
	spin_unlock_bh(&peer->rx_queue_lock);
}

struct wg_peer *wg_peer_create(struct wg_device *wg,
			       const u8 public_key[NOISE_PUBLIC_KEY_LEN],
			       const u8 preshared_key[NOISE_SYMMETRIC_KEY_LEN])
{
	struct wg_peer *peer;
	unsigned int i;
	int ret = -ENOMEM;

	lockdep_assert_held(&wg->device_update_lock);

	if (wg->num_peers >= MAX_PEERS_PER_DEVICE)
		return ERR_PTR(ret);

	peer = kmem_cache_zalloc(peer_cache, GFP_KERNEL);
	if (unlikely(!peer))
		return ERR_PTR(ret);
	peer->tx_shard_count = rounddown_pow_of_two(min_t(unsigned int,
							 WG_TX_MAX_SHARDS,
							 num_online_cpus()));
	peer->tx_shards = kcalloc(peer->tx_shard_count,
				  sizeof(*peer->tx_shards), GFP_KERNEL);
	if (unlikely(!peer->tx_shards))
		goto err;
	if (unlikely(percpu_ref_init(&peer->refcount, peer_release, 0,
				     GFP_KERNEL)))
		goto err_shards;
	peer->rx_shard_target_count =
		rounddown_pow_of_two(min_t(unsigned int, WG_RX_MAX_SHARDS,
					   num_online_cpus()));
	peer->endpoint_cache_count = wg_socket_src_port_count();

	peer->device = wg;
	peer->rx_shard0.peer = peer;
	peer->rx_shard_count = 1;
	u64_stats_init(&peer->rx_shard0.rx_bytes_syncp);
	u64_stats_set(&peer->rx_shard0.rx_bytes, 0);
	atomic_set(&peer->rx_shard0.queue_count, 0);
	spin_lock_init(&peer->rx_queue_lock);
	spin_lock_init(&peer->rx_endpoint_lock);
	INIT_WORK(&peer->rx_shard_work, peer_rx_shard_worker);
	wg_noise_handshake_init(&peer->handshake, &wg->static_identity,
				public_key, preshared_key, peer);
	peer->internal_id = atomic64_inc_return(&peer_counter);
	wg_cookie_init(&peer->latest_cookie);
	wg_timers_init(peer);
	wg_cookie_checker_precompute_peer_keys(peer);
	spin_lock_init(&peer->keypairs.keypair_update_lock);
	INIT_WORK(&peer->transmit_handshake_work, wg_packet_handshake_send_worker);
	atomic_set(&peer->tx_queue_count, 0);
	atomic64_set(&peer->control_tx_bytes, 0);
	atomic64_set(&peer->control_rx_bytes, 0);
	spin_lock_init(&peer->endpoint_lock);
	for (i = 0; i < peer->tx_shard_count; ++i) {
		struct wg_tx_shard *shard = &peer->tx_shards[i];
		unsigned int cpu_index = (peer->internal_id + i) % num_online_cpus();

		shard->peer = peer;
		shard->cpu = cpumask_nth(cpu_index, cpu_online_mask);
		shard->crypt_cpu = shard->cpu;
		shard->crypt_batch = 0;
		u64_stats_init(&shard->tx_bytes_syncp);
		u64_stats_set(&shard->tx_bytes, 0);
		wg_prev_queue_init(&shard->queue);
		shard->queue.shared_count = &peer->tx_queue_count;
		shard->flows_seen = 0;
		spin_lock_init(&shard->send_lock);
		INIT_WORK(&shard->work, wg_packet_tx_worker);
		skb_queue_head_init(&peer->staged_packet_queues[i]);
	}
	skb_queue_head_init(&peer->rx_shard0.queue);
	wg_noise_reset_last_sent_handshake(&peer->last_sent_handshake);
	set_bit(NAPI_STATE_NO_BUSY_POLL, &peer->rx_shard0.napi.state);
	netif_napi_add(wg->dev, &peer->rx_shard0.napi, wg_packet_rx_poll);
	napi_enable(&peer->rx_shard0.napi);
	list_add_tail(&peer->peer_list, &wg->peer_list);
	INIT_LIST_HEAD(&peer->allowedips_list);
	INIT_LIST_HEAD(&peer->allowedroutes_list);
	wg_pubkey_hashtable_add(wg->peer_hashtable, peer);
	++wg->num_peers;
	atomic_inc(&wg->peers_alive);
	pr_debug("%s: Peer %llu created\n", wg->dev->name, peer->internal_id);
	return peer;

err_shards:
	kfree(peer->tx_shards);
err:
	kmem_cache_free(peer_cache, peer);
	return ERR_PTR(ret);
}

struct wg_peer *wg_peer_get_maybe_zero(struct wg_peer *peer)
{
	RCU_LOCKDEP_WARN(!rcu_read_lock_bh_held(),
			 "Taking peer reference without holding the RCU read lock");
	if (unlikely(!peer || !percpu_ref_tryget(&peer->refcount)))
		return NULL;
	return peer;
}

static void peer_make_dead(struct wg_peer *peer)
{
	/* Remove from configuration-time lookup structures. */
	list_del_init(&peer->peer_list);
	wg_allowedips_remove_by_peer(&peer->device->peer_allowedips, peer,
				     &peer->device->device_update_lock);
	wg_allowedroutes_remove_by_peer(&peer->device->peer_allowedroutes, peer,
					  &peer->device->device_update_lock);
	wg_pubkey_hashtable_remove(peer->device->peer_hashtable, peer);

	/* Mark as dead, so that we don't allow jumping contexts after. */
	WRITE_ONCE(peer->is_dead, true);

	/* The caller must now synchronize_net() for this to take effect. */
}

static void peer_remove_after_dead(struct wg_peer *peer)
{
	WARN_ON(!peer->is_dead);

	/* No more keypairs can be created for this peer, since is_dead protects
	 * add_new_keypair, so we can now destroy existing ones.
	 */
	wg_noise_keypairs_clear(&peer->keypairs);

	/* Destroy all ongoing timers that were in-flight at the beginning of
	 * this function.
	 */
	wg_timers_stop(peer);
	cancel_work_sync(&peer->rx_shard_work);

	/* The transition between packet encryption/decryption queues isn't
	 * guarded by is_dead, but each reference's life is strictly bounded by
	 * two generations: once for parallel crypto and once for serial
	 * ingestion (across the TX workers or RX NAPIs), so flushing twice
	 * drains references in those queues.
	 */

	/* a) For encrypt/decrypt. */
	flush_workqueue(peer->device->packet_crypt_wq);
	/* b.1) For all TX shard workers (but not receive, since that's NAPI). */
	flush_workqueue(peer->device->packet_crypt_wq);
	/* b.2) For receive (but not send, since that's a workqueue). */
	napi_disable(&peer->rx_shard0.napi);
	if (peer->rx_shards_extra) {
		unsigned int i;

		for (i = 1; i < peer->rx_shard_target_count; ++i)
			napi_disable(&peer->rx_shards_extra[i - 1].napi);
	}
	/* b.3) It's now safe to remove the NAPI structs, which must be done
	 * here from process context.
	 */
	netif_napi_del(&peer->rx_shard0.napi);
	if (peer->rx_shards_extra) {
		unsigned int i;

		for (i = 1; i < peer->rx_shard_target_count; ++i)
			netif_napi_del(&peer->rx_shards_extra[i - 1].napi);
		kfree(peer->rx_shards_extra);
		peer->rx_shards_extra = NULL;
	}

	/* Ensure any workstructs we own (like transmit_handshake_work or
	 * clear_peer_work) no longer are in use.
	 */
	flush_workqueue(peer->device->handshake_send_wq);

	/* After the above flushes, a peer might still be active in a few
	 * different contexts: 1) from xmit(), before hitting is_dead and
	 * returning, 2) from wg_packet_consume_data(), before hitting is_dead
	 * and returning, 3) from wg_receive_handshake_packet() after a point
	 * where it has processed an incoming handshake packet, but where
	 * all calls to pass it off to timers fails because of is_dead. We won't
	 * have new references in (1) eventually, because we're removed from
	 * allowedips; we won't have new references in (2) eventually, because
	 * wg_index_hashtable_lookup will always return NULL, since we removed
	 * all existing keypairs and no more can be created; we won't have new
	 * references in (3) eventually, because we're removed from the pubkey
	 * hash table, which allows for a maximum of one handshake response,
	 * via the still-uncleared index hashtable entry, but not more than one,
	 * and in wg_cookie_message_consume, the lookup eventually gets a peer
	 * with a refcount of zero, so no new reference is taken.
	 */

	--peer->device->num_peers;
	/* Drops the base reference; peer_release() runs once the per-CPU
	 * counts are folded and every other reference is gone.
	 */
	percpu_ref_kill(&peer->refcount);
}

/* We have a separate "remove" function make sure that all active places where
 * a peer is currently operating will eventually come to an end and not pass
 * their reference onto another context.
 */
void wg_peer_remove(struct wg_peer *peer)
{
	if (unlikely(!peer))
		return;
	lockdep_assert_held(&peer->device->device_update_lock);

	peer_make_dead(peer);
	synchronize_net();
	peer_remove_after_dead(peer);
}

void wg_peer_remove_all(struct wg_device *wg)
{
	struct wg_peer *peer, *temp;
	LIST_HEAD(dead_peers);

	lockdep_assert_held(&wg->device_update_lock);

	/* Avoid having to traverse individually for each one. */
	wg_allowedips_free(&wg->peer_allowedips, &wg->device_update_lock);

	list_for_each_entry_safe(peer, temp, &wg->peer_list, peer_list) {
		peer_make_dead(peer);
		list_add_tail(&peer->peer_list, &dead_peers);
	}
	synchronize_net();
	list_for_each_entry_safe(peer, temp, &dead_peers, peer_list)
		peer_remove_after_dead(peer);
}

static void rcu_release(struct rcu_head *rcu)
{
	struct wg_peer *peer = container_of(rcu, struct wg_peer, rcu);
	struct wg_device *wg = peer->device;
	struct wg_endpoint_state *endpoint_state;
	unsigned int i;

	endpoint_state = rcu_dereference_protected(peer->endpoint_state, 1);
	wg_socket_endpoint_state_free(endpoint_state);
	for (i = 0; i < peer->tx_shard_count; ++i)
		WARN_ON(wg_prev_queue_peek(&peer->tx_shards[i].queue));
	WARN_ON(!skb_queue_empty(&peer->rx_shard0.queue));
	if (peer->rx_shards_extra) {
		for (i = 1; i < peer->rx_shard_target_count; ++i)
			WARN_ON(!skb_queue_empty(
				&peer->rx_shards_extra[i - 1].queue));
		kfree(peer->rx_shards_extra);
	}
	kfree(peer->tx_shards);
	percpu_ref_exit(&peer->refcount);

	/* The final zeroing takes care of clearing any remaining handshake key
	 * material and other potentially sensitive information.
	 */
	memzero_explicit(peer, sizeof(*peer));
	kmem_cache_free(peer_cache, peer);
	if (atomic_dec_and_test(&wg->peers_alive))
		wake_up_var(&wg->peers_alive);
}

/* Can run from an RCU callback after percpu_ref_kill(), so it may outlive
 * peer removal; wg_destruct() waits for peers_alive before freeing the device.
 */
static void peer_release(struct percpu_ref *ref)
{
	struct wg_peer *peer = container_of(ref, struct wg_peer, refcount);
	struct endpoint endpoint;

	wg_socket_get_peer_endpoint(peer, &endpoint);
	pr_debug("%s: Peer %llu (%pISpfsc) destroyed\n",
		 peer->device->dev->name, peer->internal_id,
		 &endpoint.addr);

	/* Remove ourself from dynamic runtime lookup structures, now that the
	 * last reference is gone.
	 */
	wg_index_hashtable_remove(peer->device->index_hashtable,
				  &peer->handshake.entry);

	/* Remove any lingering packets that didn't have a chance to be
	 * transmitted.
	 */
	wg_packet_purge_staged_packets(peer);

	/* Free the memory used. */
	call_rcu(&peer->rcu, rcu_release);
}

void wg_peer_put(struct wg_peer *peer)
{
	if (unlikely(!peer))
		return;
	percpu_ref_put(&peer->refcount);
}

void wg_peer_put_many(struct wg_peer *peer, unsigned int count)
{
	if (unlikely(!peer || !count))
		return;
	percpu_ref_put_many(&peer->refcount, count);
}

int __init wg_peer_init(void)
{
	peer_cache = KMEM_CACHE(wg_peer, 0);
	return peer_cache ? 0 : -ENOMEM;
}

void wg_peer_uninit(void)
{
	kmem_cache_destroy(peer_cache);
}
