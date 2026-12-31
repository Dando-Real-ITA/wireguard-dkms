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
	struct sk_buff **batch;
	unsigned int cpu;
	/* RX: jobs this CPU queued to its own ring since that ring was last seen
	 * empty; written only by this CPU's softirq.
	 */
	unsigned int self_batch;
	/* Eighths of this CPU's own jobs diverted while it is saturated, the
	 * jiffies of the last adjustment, and a job counter to apply it: RX
	 * prefer-self, and TX inline encryption (tx_inline).
	 */
	unsigned int self_spill;
	unsigned int self_spill_seq;
	unsigned long self_spill_stamp;
};

struct crypt_queue {
	/* One ring per CPU id, owned by that CPU's worker, or a single shared ring. */
	struct ptr_ring *rings;
	unsigned int nr_rings;
	struct multicore_worker __percpu *worker;
	int last_cpu;
	unsigned int batch;
};

struct prev_queue {
	struct sk_buff *head, *tail, *peeked;
	struct { struct sk_buff *next, *prev; } empty; // Match first 2 members of struct sk_buff.
	atomic_t count;
	atomic_t *shared_count; /* Optional peer-wide packet cap across TX shards. */
};

struct wg_device {
	struct net_device *dev;
	struct crypt_queue encrypt_queue, decrypt_queue, handshake_queue;
	struct wg_socket_pool __rcu *socket_pool;
	struct net __rcu *creating_net;
	struct noise_static_identity static_identity;
	struct workqueue_struct *packet_crypt_wq,*handshake_receive_wq, *handshake_send_wq;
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
