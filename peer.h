/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#ifndef _WG_PEER_H
#define _WG_PEER_H

#include "device.h"
#include "noise.h"
#include "cookie.h"

#include <linux/types.h>
#include <linux/netfilter.h>
#include <linux/spinlock.h>
#include <linux/percpu-refcount.h>
#include <linux/rcupdate.h>
#include <linux/u64_stats_sync.h>
#include <net/dst_cache.h>

struct wg_device;
struct wg_peer;

enum {
	WG_TX_MAX_SHARDS = 16,
	WG_RX_MAX_SHARDS = 16
};

struct wg_rx_shard {
	struct wg_peer *peer;
	struct sk_buff_head queue;
	struct napi_struct napi;
	atomic_t queue_count;
	struct u64_stats_sync rx_bytes_syncp;
	u64_stats_t rx_bytes;
};

struct wg_tx_shard {
	struct wg_peer *peer;
	struct prev_queue queue;
	/* Flow masks of the jobs enqueued since the worker last found the
	 * queue empty: a hint for whether looking past the head can help.
	 */
	u32 flows_seen;
	struct work_struct work;
	/* Fixed send CPU, spread over shards and peers at creation. */
	int cpu;
	/* Encrypt CPU cursor for this shard's jobs; a lockless hint. */
	int crypt_cpu;
	unsigned int crypt_batch;
	/* Orders splice, nonce reservation and queue insertion for this shard. */
	spinlock_t send_lock;
	struct u64_stats_sync tx_bytes_syncp;
	u64_stats_t tx_bytes;
};

struct endpoint {
	union {
		struct sockaddr_inet addr;     /* Large enough for both address families */
		struct sockaddr_in addr4;
		struct sockaddr_in6 addr6;
	};
	union {
		struct {
			struct in_addr src4;
			/* Essentially the same as addr6->scope_id */
			int src_if4;
		};
		struct in6_addr src6;
	};
};

struct wg_endpoint_state {
	struct rcu_head rcu;
	struct endpoint endpoint;
	struct dst_cache **caches;
	unsigned int cache_count;
	spinlock_t cache_lock;
	atomic_t src4_disabled;
	atomic_t src6_disabled;
};

/* Jiffies of the latest authenticated packet events, for timer coalescing. */
struct wg_timer_stamps {
	unsigned long tx, rx, data_tx, data_rx, traversal;
};

#define WG_TX_SINGLE_PORT_RETRY 600

struct wg_peer {
	struct wg_device *device;
	struct wg_tx_shard *tx_shards;
	unsigned int tx_shard_count;
	atomic_t tx_queue_count;
	struct wg_rx_shard rx_shard0;
	struct wg_rx_shard *rx_shards_extra;
	unsigned int rx_shard_count;
	unsigned int rx_shard_target_count;
	spinlock_t rx_queue_lock;
	struct work_struct rx_shard_work;
	u32 rx_first_hash;
	bool rx_first_hash_valid;
	bool rx_second_hash_seen;
	bool rx_shards_pending;
	bool rx_shards_prepared;
	bool rx_shards_failed;
	bool rx_active;
	spinlock_t rx_endpoint_lock;
	u64 rx_endpoint_keypair_id;
	u64 rx_endpoint_counter;
	struct sk_buff_head staged_packet_queues[WG_TX_MAX_SHARDS];
	bool is_dead;
	struct noise_keypairs keypairs;
	struct wg_endpoint_state __rcu *endpoint_state;
	unsigned int endpoint_cache_count;
	/* Set once the peer sends data to one of our extra source ports, as
	 * stock WireGuard does after roaming to them. Spraying such a peer's
	 * single stream over our ports would reorder it, so use only port 0.
	 * Cleared when userspace sets the endpoint, or at a new session once no
	 * such data arrived for WG_TX_SINGLE_PORT_RETRY seconds (jiffies of the
	 * latest one in tx_single_port_seen), so a transient rewrite of our
	 * port does not disable multi-port sending for the peer's lifetime.
	 */
	bool tx_single_port;
	unsigned long tx_single_port_seen;
	spinlock_t endpoint_lock;
	struct noise_handshake handshake;
	atomic64_t last_sent_handshake;
	struct work_struct transmit_handshake_work, clear_peer_work;
	struct cookie latest_cookie;
	struct hlist_node pubkey_hash;
	atomic64_t control_rx_bytes;
	atomic64_t control_tx_bytes;
	struct timer_list timer_retransmit_handshake, timer_send_keepalive;
	struct timer_list timer_new_handshake, timer_zero_key_material;
	struct timer_list timer_persistent_keepalive;
	struct timer_list timer_coalesce;
	spinlock_t timer_lock;
	unsigned long timer_events, timer_flags, timer_next_update;
	struct wg_timer_stamps timer_stamps;
	unsigned long timer_new_handshake_anchor;
	unsigned int timer_handshake_attempts;
	u16 persistent_keepalive_interval;
	bool timer_need_another_keepalive;
	bool sent_lastminute_handshake;
	struct timespec64 walltime_last_handshake;
	/* Per-CPU while live, so packet paths take and drop references without
	 * sharing a cache line; peer removal kills it (see peer.c).
	 */
	struct percpu_ref refcount;
	struct rcu_head rcu;
	struct list_head peer_list;
	struct list_head allowedips_list;
	struct list_head allowedroutes_list;
	u64 internal_id;
};

struct wg_peer *wg_peer_create(struct wg_device *wg,
			       const u8 public_key[NOISE_PUBLIC_KEY_LEN],
			       const u8 preshared_key[NOISE_SYMMETRIC_KEY_LEN]);

struct wg_peer *__must_check wg_peer_get_maybe_zero(struct wg_peer *peer);
static inline struct wg_peer *wg_peer_get(struct wg_peer *peer)
{
	percpu_ref_get(&peer->refcount);
	return peer;
}
void wg_peer_put(struct wg_peer *peer);
void wg_peer_put_many(struct wg_peer *peer, unsigned int count);
void wg_peer_remove(struct wg_peer *peer);
void wg_peer_remove_all(struct wg_device *wg);
void wg_peer_rx_batch_done(struct wg_peer *peer);

int wg_peer_init(void);
void wg_peer_uninit(void);

#endif /* _WG_PEER_H */
