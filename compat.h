/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Build support for Linux 6.8 (Ubuntu 24.04). Linux 7.0 and newer are the main
 * target, and this header defines nothing for them. Force-included by Makefile.
 */

#ifndef _WG_COMPAT_H
#define _WG_COMPAT_H

#include <linux/version.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 0, 0)
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 8, 0) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 9, 0)
#error "This module builds on Linux 6.8 or Linux 7.0 and newer"
#endif

#include <linux/in6.h>
#include <linux/slab.h>
#include <linux/timer.h>
#include <linux/workqueue.h>
#include <crypto/blake2s.h>

struct sockaddr_inet {
	unsigned short sa_family;
	char sa_data[sizeof(struct sockaddr_in6) - sizeof(unsigned short)];
};

#define kvmalloc_obj(var) kvmalloc(sizeof(var), GFP_KERNEL)
#define kvzalloc_objs(var, n) kvcalloc(n, sizeof(var), GFP_KERNEL)
#define kzalloc_obj(var) kzalloc(sizeof(var), GFP_KERNEL)
#define kzalloc_objs(var, n) kcalloc(n, sizeof(var), GFP_KERNEL)

#define timer_container_of from_timer

/* Bound per-CPU workqueues are the default before WQ_PERCPU exists. */
#define WQ_PERCPU 0

/* alloc_netdev_dummy() arrived in 6.10; a 6.8 dummy device is plain memory. */
#define alloc_netdev_dummy(sizeof_priv) ({ \
	struct net_device *__dummy = kzalloc(sizeof(*__dummy), GFP_KERNEL); \
	if (__dummy) \
		init_dummy_netdev(__dummy); \
	__dummy; \
})
#define wg_free_netdev_dummy(dev) kfree(dev)

/* GRO state moved from the NAPI into a gro_node in 6.15. */
#define napi_gro_node(napi) (napi)

/* 7.0 renamed the context and reordered the one-shot arguments. */
#define blake2s_ctx blake2s_state
#define blake2s(key, keylen, in, inlen, out, outlen) \
	blake2s(out, in, key, outlen, inlen, keylen)

#endif

#endif /* _WG_COMPAT_H */
