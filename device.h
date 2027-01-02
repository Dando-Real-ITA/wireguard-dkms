/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#ifndef _WG_DEVICE_H
#define _WG_DEVICE_H

#include "noise.h"
#include "allowedips.h"
#include "allowedroutes.h"
#include "peerlookup.h"
#include "cookie.h"

#include <linux/types.h>
#include <linux/netdevice.h>
#include <linux/workqueue.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/ptr_ring.h>
#include <linux/llist.h>
#include <linux/smp.h>

struct wg_device;
struct sock;

enum {
	WG_MAX_SRC_PORTS = 64
};

struct wg_socket_pool {
	unsigned int count;
	struct sock *sock4[WG_MAX_SRC_PORTS];
	struct sock *sock6[WG_MAX_SRC_PORTS];
};

struct multicore_worker {
	void *ptr;
	struct work_struct work;
};

struct crypt_queue {
	struct ptr_ring ring;
	struct multicore_worker __percpu *worker;
	int last_cpu;
};

/* RX channel of one CPU (see receive.c). Other CPUs add packets to remote and
 * account them in remote_queued; the rest is this CPU's, with BH disabled.
 */
struct wg_rx_channel {
	/* Packets received on other CPUs, as received. */
	struct llist_head remote;
	/* Packets in remote and in backlog. */
	atomic_t remote_queued;
	/* Schedules napi from the CPU that took its scheduled state. */
	call_single_data_t csd;
	/* Data packets received here for this channel, not yet processed. */
	struct sk_buff_head queue ____cacheline_aligned_in_smp;
	/* Packets taken from remote, in order, not yet processed. */
	struct sk_buff_head backlog;
	struct napi_struct napi;
	struct wg_device *wg;
	int cpu;
	/* Packets received here for other channels, in order, until napi
	 * hands them over.
	 */
	struct sk_buff *staged, **staged_tail;
	unsigned int staged_count;
};

/* TX channel of one CPU (see send.c). Any CPU adds packets to list and
 * accounts them in queued; the rest is this CPU's, with BH disabled.
 */
struct wg_tx_channel {
	struct llist_head list;
	atomic_t queued;
	/* Schedules napi from the CPU that took its scheduled state. */
	call_single_data_t csd;
	/* Packets taken from list and not yet sent, in order. */
	struct sk_buff_head backlog ____cacheline_aligned_in_smp;
	struct napi_struct napi;
	struct wg_device *wg;
	int cpu;
	/* Forwarded packets produced on this CPU, for any channel, in order,
	 * until napi hands them over.
	 */
	struct sk_buff *staged, **staged_tail;
	unsigned int staged_count;
};

struct wg_device {
	struct net_device *dev;
	struct wg_rx_channel __percpu *rx_channels;
	struct wg_tx_channel __percpu *tx_channels;
	/* Owns the channel NAPIs: never threaded, so they run in the softirq of
	 * their CPU.
	 */
	struct net_device *napi_dev;
	struct crypt_queue handshake_queue;
	struct wg_socket_pool __rcu *socket_pool;
	struct net __rcu *creating_net;
	struct noise_static_identity static_identity;
	struct workqueue_struct *handshake_receive_wq, *handshake_send_wq;
	struct cookie_checker cookie_checker;
	struct pubkey_hashtable *peer_hashtable;
	struct index_hashtable *index_hashtable;
	struct allowedips peer_allowedips;
	struct allowedroutes peer_allowedroutes;
	struct mutex device_update_lock, socket_update_lock;
	struct list_head device_list, peer_list;
	atomic_t handshake_queue_len;
	/* Peers not yet freed; wg_destruct() waits for zero. */
	atomic_t peers_alive;
	unsigned int num_peers, device_update_gen;
	u32 fwmark;
	u16 incoming_port;
};

int wg_device_init(void);
void wg_device_uninit(void);

#endif /* _WG_DEVICE_H */
