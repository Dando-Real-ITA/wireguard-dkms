/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#ifndef _WG_QUEUEING_H
#define _WG_QUEUEING_H

#include "peer.h"
#include <linux/percpu.h>
#include <linux/types.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/smp.h>
#include <linux/cpumask.h>
#include <linux/kernel.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <net/ip_tunnels.h>

struct wg_device;
struct wg_peer;
struct multicore_worker;
struct crypt_queue;
struct ptr_ring;
struct sk_buff;

/* queueing.c APIs: */
int wg_packet_queue_init(struct crypt_queue *queue, work_func_t function,
			 unsigned int len);
void wg_packet_queue_free(struct crypt_queue *queue, bool purge);
unsigned int wg_packet_consume_batch_bh(struct ptr_ring *ring,
					struct sk_buff **batch);

/* receive.c APIs: */
void wg_packet_receive(struct wg_device *wg, struct sk_buff *skb);
void wg_packet_handshake_receive_worker(struct work_struct *work);
int wg_rx_channels_init(struct wg_device *wg);
void wg_rx_channels_free(struct wg_device *wg);
/* Workqueue worker: */

/* send.c APIs: */
void wg_packet_send_queued_handshake_initiation(struct wg_peer *peer,
						bool is_retry);
void wg_packet_send_handshake_response(struct wg_peer *peer);
void wg_packet_send_handshake_cookie(struct wg_device *wg,
				     struct sk_buff *initiating_skb,
				     __le32 sender_index);
void wg_packet_send_keepalive(struct wg_peer *peer);
void wg_packet_purge_staged_packets(struct wg_peer *peer);
void wg_packet_send_staged_packets(struct wg_peer *peer);
void wg_packet_send_uninit(void);
int wg_tx_channel_enqueue(struct wg_device *wg, struct sk_buff *skb);
int wg_tx_channels_init(struct wg_device *wg);
void wg_tx_channels_free(struct wg_device *wg);
/* Workqueue worker: */
void wg_packet_handshake_send_worker(struct work_struct *work);

enum packet_state {
	PACKET_STATE_UNCRYPTED,
	PACKET_STATE_CRYPTED,
	PACKET_STATE_DEAD
};

struct packet_cb {
	u64 nonce;
	struct noise_keypair *keypair;
	/* TX channels: a reference to the peer, taken in wg_xmit(). */
	struct wg_peer *tx_peer;
	atomic_t state;
	/* Before GSO segmentation, which reuses the rest of the block. */
	u32 mtu;
	u8 ds;
	union {
		/* RX channels: the CPU whose channel a staged packet goes to. */
		u16 rx_cpu;
		/* TX channels: the packets, GSO segments included, accounted
		 * to the channel, and its CPU.
		 */
		struct {
			u16 tx_segs;
			u16 tx_cpu;
		};
	};
};

static_assert(sizeof(struct packet_cb) <= sizeof_field(struct sk_buff, cb));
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

/* RX and TX channels: the IPI, on the channel's CPU, for the NAPI the waker
 * took. The csd of an async call is free before this runs; it is only reused
 * once the poll it schedules has completed.
 */
static inline void wg_channel_kick(void *napi)
{
	__napi_schedule_irqoff(napi);
}

/* After adding packets to the empty remote list of a channel, with BH
 * disabled. Taking the NAPI's scheduled state first, as RPS does with its
 * backlog, costs no IPI if the NAPI is already scheduled or running: it is
 * only marked to poll again. local: the channel is this CPU's.
 */
static inline void wg_channel_wake(struct napi_struct *napi, call_single_data_t *csd,
				   int cpu, bool local)
{
	if (!napi_schedule_prep(napi))
		return;
	if (local || unlikely(smp_call_function_single_async(cpu, csd)))
		/* Here, or offline: a NAPI is not bound to a CPU. */
		__napi_schedule(napi);
}

/* RX and TX channels: the CPU whose channel handles the flow of hash, as RSS
 * maps a NIC's flows to CPUs, or -1 while the online CPUs change under us.
 */
static inline int wg_channel_cpu(u32 hash)
{
	unsigned int cpu = cpumask_nth(reciprocal_scale(hash, num_online_cpus()),
				       cpu_online_mask);

	return cpu < nr_cpu_ids ? cpu : -1;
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

#ifdef DEBUG
bool wg_packet_counter_selftest(void);
bool wg_packet_tx_sequence_selftest(void);
#endif

#endif /* _WG_QUEUEING_H */
