// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

#include "timers.h"
#include "device.h"
#include "peer.h"
#include "queueing.h"
#include "socket.h"

/*
 * - Timer for retransmitting the handshake if we don't hear back after
 * `REKEY_TIMEOUT + jitter` ms.
 *
 * - Timer for sending empty packet if we have received a packet but after have
 * not sent one for `KEEPALIVE_TIMEOUT` ms.
 *
 * - Timer for initiating new handshake if we have sent a packet but after have
 * not received one (even empty) for `(KEEPALIVE_TIMEOUT + REKEY_TIMEOUT) +
 * jitter` ms.
 *
 * - Timer for zeroing out all ephemeral keys after `(REJECT_AFTER_TIME * 3)` ms
 * if no new keys have been received.
 *
 * - Timer for, if enabled, sending an empty authenticated packet every user-
 * specified seconds.
 */

#define TIMER_COALESCE_JIFFIES \
	max_t(unsigned long, 1, msecs_to_jiffies(TIMER_COALESCE_MS))

/* Per-packet hooks only record a timestamp and an event bit. At most once per
 * TIMER_COALESCE_JIFFIES, one caller claims all pending events and applies the
 * stock timer rules to them; a deferred timer flushes events recorded while the
 * window is closed.
 */
enum {
	TIMER_EVENT_TX,
	TIMER_EVENT_RX,
	TIMER_EVENT_DATA_TX,
	TIMER_EVENT_DATA_RX,
	TIMER_EVENT_TRAVERSAL
};

enum { TIMER_FLAG_FLUSH_PENDING };

enum {
	TIMER_ACTION_PERSISTENT_ARM = BIT(0),
	TIMER_ACTION_KEEPALIVE_DELETE = BIT(1),
	TIMER_ACTION_KEEPALIVE_ARM = BIT(2),
	TIMER_ACTION_KEEPALIVE_ANOTHER = BIT(3),
	TIMER_ACTION_HANDSHAKE_DELETE = BIT(4),
	TIMER_ACTION_HANDSHAKE_ARM = BIT(5)
};

static inline bool mod_peer_timer(struct wg_peer *peer,
				  struct timer_list *timer,
				  unsigned long expires)
{
	bool modified = false;

	rcu_read_lock_bh();
	if (likely(netif_running(peer->device->dev) &&
		   !READ_ONCE(peer->is_dead))) {
		mod_timer(timer, expires);
		modified = true;
	}
	rcu_read_unlock_bh();
	return modified;
}

/* Whether @event in this batch came after @other. An @other event from an
 * earlier batch is older; events in the same jiffy count as answered.
 */
static bool timer_event_after(unsigned long events, unsigned int event,
			      unsigned long event_time, unsigned int other,
			      unsigned long other_time)
{
	if (!(events & BIT(event)))
		return false;
	return !(events & BIT(other)) || time_after(event_time, other_time);
}

/* Like the stock hooks, a pending keepalive or new-handshake timer is never
 * pushed back, so one-way traffic cannot postpone it indefinitely.
 */
static unsigned int timer_actions(unsigned long events,
				  const struct wg_timer_stamps *stamps,
				  bool keepalive_pending, bool handshake_pending)
{
	unsigned int actions = 0;

	if (events & BIT(TIMER_EVENT_TRAVERSAL))
		actions |= TIMER_ACTION_PERSISTENT_ARM;
	if (events & BIT(TIMER_EVENT_TX)) {
		actions |= TIMER_ACTION_KEEPALIVE_DELETE;
		keepalive_pending = false;
	}
	if (timer_event_after(events, TIMER_EVENT_DATA_RX, stamps->data_rx,
			      TIMER_EVENT_TX, stamps->tx))
		actions |= keepalive_pending ? TIMER_ACTION_KEEPALIVE_ANOTHER :
					       TIMER_ACTION_KEEPALIVE_ARM;
	if (events & BIT(TIMER_EVENT_RX)) {
		actions |= TIMER_ACTION_HANDSHAKE_DELETE;
		handshake_pending = false;
	}
	if (!handshake_pending &&
	    timer_event_after(events, TIMER_EVENT_DATA_TX, stamps->data_tx,
			      TIMER_EVENT_RX, stamps->rx))
		actions |= TIMER_ACTION_HANDSHAKE_ARM;
	return actions;
}

/* Whether @next lies inside the current window, (@now, @now + window]. A
 * stale value that wrapped around after a long idle period counts as open.
 */
static bool timer_window_closed(unsigned long next, unsigned long now)
{
	return time_after(next, now) &&
	       !time_after(next, now + TIMER_COALESCE_JIFFIES);
}

static bool timer_claim_update_window(unsigned long *next_update,
				      unsigned long now)
{
	unsigned long next = READ_ONCE(*next_update);

	if (timer_window_closed(next, now))
		return false;
	return cmpxchg(next_update, next, now + TIMER_COALESCE_JIFFIES) == next;
}

static void wg_timers_apply(struct wg_peer *peer)
{
	struct wg_timer_stamps stamps;
	unsigned long events;
	unsigned int actions;
	u16 interval;

	spin_lock_bh(&peer->timer_lock);
	/* Fully ordered; pairs with smp_mb() in wg_timers_record(). */
	events = xchg(&peer->timer_events, 0);
	if (!events)
		goto out;
	stamps.tx = READ_ONCE(peer->timer_stamps.tx);
	stamps.rx = READ_ONCE(peer->timer_stamps.rx);
	stamps.data_tx = READ_ONCE(peer->timer_stamps.data_tx);
	stamps.data_rx = READ_ONCE(peer->timer_stamps.data_rx);
	stamps.traversal = READ_ONCE(peer->timer_stamps.traversal);
	actions = timer_actions(events, &stamps,
				timer_pending(&peer->timer_send_keepalive),
				timer_pending(&peer->timer_new_handshake));

	interval = READ_ONCE(peer->persistent_keepalive_interval);
	if ((actions & TIMER_ACTION_PERSISTENT_ARM) && interval)
		mod_peer_timer(peer, &peer->timer_persistent_keepalive,
			       stamps.traversal + interval * HZ);
	if (actions & TIMER_ACTION_KEEPALIVE_DELETE)
		timer_delete(&peer->timer_send_keepalive);
	if (actions & TIMER_ACTION_KEEPALIVE_ARM)
		mod_peer_timer(peer, &peer->timer_send_keepalive,
			       stamps.data_rx + KEEPALIVE_TIMEOUT * HZ);
	if (actions & TIMER_ACTION_KEEPALIVE_ANOTHER)
		peer->timer_need_another_keepalive = true;
	if (actions & TIMER_ACTION_HANDSHAKE_DELETE)
		timer_delete(&peer->timer_new_handshake);
	if (actions & TIMER_ACTION_HANDSHAKE_ARM) {
		peer->timer_new_handshake_anchor = stamps.data_tx;
		mod_peer_timer(peer, &peer->timer_new_handshake,
			stamps.data_tx + (KEEPALIVE_TIMEOUT + REKEY_TIMEOUT) * HZ +
			get_random_u32_below(REKEY_TIMEOUT_JITTER_MAX_JIFFIES));
	}
out:
	spin_unlock_bh(&peer->timer_lock);
}

static void wg_timers_schedule_flush(struct wg_peer *peer)
{
	unsigned long expires;

	if (test_bit(TIMER_FLAG_FLUSH_PENDING, &peer->timer_flags) ||
	    test_and_set_bit(TIMER_FLAG_FLUSH_PENDING, &peer->timer_flags))
		return;
	expires = READ_ONCE(peer->timer_next_update);
	if (!timer_window_closed(expires, jiffies))
		expires = jiffies + 1;
	if (!mod_peer_timer(peer, &peer->timer_coalesce, expires)) {
		/* As with the stock hooks, events are dropped while the device
		 * is down or the peer is dead.
		 */
		xchg(&peer->timer_events, 0);
		clear_bit(TIMER_FLAG_FLUSH_PENDING, &peer->timer_flags);
	}
}

static void wg_timers_maybe_apply(struct wg_peer *peer)
{
	if (timer_claim_update_window(&peer->timer_next_update, jiffies))
		wg_timers_apply(peer);
	else
		wg_timers_schedule_flush(peer);
}

static void wg_timers_record(struct wg_peer *peer, unsigned long *stamp,
			     unsigned int event)
{
	unsigned long now = jiffies;

	if (READ_ONCE(*stamp) != now) {
		WRITE_ONCE(*stamp, now);
		/* Pairs with the xchg() in wg_timers_apply(): if the event bit
		 * is still seen as set, the batch claiming it reads this time.
		 */
		smp_mb();
	}
	if (test_bit(event, &peer->timer_events))
		return;
	set_bit(event, &peer->timer_events);
	/* Pairs with wg_expired_timer_coalesce(): either it sees this event,
	 * or the flush-pending flag is seen as clear and a flush is scheduled.
	 */
	smp_mb__after_atomic();
	wg_timers_maybe_apply(peer);
}

static void wg_expired_timer_coalesce(struct timer_list *timer)
{
	struct wg_peer *peer = timer_container_of(peer, timer, timer_coalesce);

	clear_bit(TIMER_FLAG_FLUSH_PENDING, &peer->timer_flags);
	smp_mb__after_atomic();
	if (READ_ONCE(peer->timer_events))
		wg_timers_maybe_apply(peer);
}

static void wg_expired_retransmit_handshake(struct timer_list *timer)
{
	struct wg_peer *peer = timer_container_of(peer, timer,
						  timer_retransmit_handshake);
	struct endpoint endpoint;

	wg_socket_get_peer_endpoint(peer, &endpoint);
	if (peer->timer_handshake_attempts > MAX_TIMER_HANDSHAKES) {
		pr_debug("%s: Handshake for peer %llu (%pISpfsc) did not complete after %d attempts, giving up\n",
			 peer->device->dev->name, peer->internal_id,
			 &endpoint.addr, (int)MAX_TIMER_HANDSHAKES + 2);

		timer_delete(&peer->timer_send_keepalive);
		/* We drop all packets without a keypair and don't try again,
		 * if we try unsuccessfully for too long to make a handshake.
		 */
		wg_packet_purge_staged_packets(peer);

		/* We set a timer for destroying any residue that might be left
		 * of a partial exchange.
		 */
		if (!timer_pending(&peer->timer_zero_key_material))
			mod_peer_timer(peer, &peer->timer_zero_key_material,
				       jiffies + REJECT_AFTER_TIME * 3 * HZ);
	} else {
		++peer->timer_handshake_attempts;
		pr_debug("%s: Handshake for peer %llu (%pISpfsc) did not complete after %d seconds, retrying (try %d)\n",
			 peer->device->dev->name, peer->internal_id,
			 &endpoint.addr, (int)REKEY_TIMEOUT,
			 peer->timer_handshake_attempts + 1);

		/* We clear the endpoint address src address, in case this is
		 * the cause of trouble.
		 */
		wg_socket_clear_peer_endpoint_src(peer);

		wg_packet_send_queued_handshake_initiation(peer, true);
	}
}

static void wg_expired_send_keepalive(struct timer_list *timer)
{
	struct wg_peer *peer = timer_container_of(peer, timer,
						  timer_send_keepalive);
	bool another;

	spin_lock_bh(&peer->timer_lock);
	/* A send since the triggering receive answers it, even if its batch
	 * has not run yet; a pending timer was re-armed by a newer batch.
	 */
	if (timer_pending(timer) ||
	    time_after_eq(READ_ONCE(peer->timer_stamps.tx),
			  timer->expires - KEEPALIVE_TIMEOUT * HZ)) {
		spin_unlock_bh(&peer->timer_lock);
		return;
	}
	another = peer->timer_need_another_keepalive;
	peer->timer_need_another_keepalive = false;
	spin_unlock_bh(&peer->timer_lock);

	wg_packet_send_keepalive(peer);
	if (another)
		mod_peer_timer(peer, &peer->timer_send_keepalive,
			       jiffies + KEEPALIVE_TIMEOUT * HZ);
}

static void wg_expired_new_handshake(struct timer_list *timer)
{
	struct wg_peer *peer = timer_container_of(peer, timer,
						  timer_new_handshake);
	struct endpoint endpoint;
	bool answered;

	/* Any receive since the triggering send answers it, even if its batch
	 * has not run yet; a pending timer was re-armed by a newer batch.
	 */
	spin_lock_bh(&peer->timer_lock);
	answered = timer_pending(timer) ||
		   time_after_eq(READ_ONCE(peer->timer_stamps.rx),
				 peer->timer_new_handshake_anchor);
	spin_unlock_bh(&peer->timer_lock);
	if (answered)
		return;

	wg_socket_get_peer_endpoint(peer, &endpoint);
	pr_debug("%s: Retrying handshake with peer %llu (%pISpfsc) because we stopped hearing back after %d seconds\n",
		 peer->device->dev->name, peer->internal_id,
		 &endpoint.addr, (int)(KEEPALIVE_TIMEOUT + REKEY_TIMEOUT));
	/* We clear the endpoint address src address, in case this is the cause
	 * of trouble.
	 */
	wg_socket_clear_peer_endpoint_src(peer);
	wg_packet_send_queued_handshake_initiation(peer, false);
}

static void wg_expired_zero_key_material(struct timer_list *timer)
{
	struct wg_peer *peer = timer_container_of(peer, timer,
						  timer_zero_key_material);

	rcu_read_lock_bh();
	if (!READ_ONCE(peer->is_dead)) {
		wg_peer_get(peer);
		if (!queue_work(peer->device->handshake_send_wq,
				&peer->clear_peer_work))
			/* If the work was already on the queue, we want to drop
			 * the extra reference.
			 */
			wg_peer_put(peer);
	}
	rcu_read_unlock_bh();
}

static void wg_queued_expired_zero_key_material(struct work_struct *work)
{
	struct wg_peer *peer = container_of(work, struct wg_peer,
					    clear_peer_work);
	struct endpoint endpoint;

	wg_socket_get_peer_endpoint(peer, &endpoint);
	pr_debug("%s: Zeroing out all keys for peer %llu (%pISpfsc), since we haven't received a new one in %d seconds\n",
		 peer->device->dev->name, peer->internal_id,
		 &endpoint.addr, (int)REJECT_AFTER_TIME * 3);
	wg_noise_handshake_clear(&peer->handshake);
	wg_noise_keypairs_clear(&peer->keypairs);
	wg_peer_put(peer);
}

static void wg_expired_send_persistent_keepalive(struct timer_list *timer)
{
	struct wg_peer *peer = timer_container_of(peer, timer,
						  timer_persistent_keepalive);
	unsigned long expires;
	u16 interval;

	spin_lock_bh(&peer->timer_lock);
	interval = READ_ONCE(peer->persistent_keepalive_interval);
	if (unlikely(!interval) || timer_pending(timer)) {
		spin_unlock_bh(&peer->timer_lock);
		return;
	}
	/* Traffic whose batch has not run yet still postpones the keepalive. */
	expires = READ_ONCE(peer->timer_stamps.traversal) + interval * HZ;
	if (time_before(jiffies, expires)) {
		mod_peer_timer(peer, timer, expires);
		spin_unlock_bh(&peer->timer_lock);
		return;
	}
	spin_unlock_bh(&peer->timer_lock);

	wg_packet_send_keepalive(peer);
}

/* Should be called after an authenticated data packet is sent. */
void wg_timers_data_sent(struct wg_peer *peer)
{
	wg_timers_record(peer, &peer->timer_stamps.data_tx,
			 TIMER_EVENT_DATA_TX);
}

/* Should be called after an authenticated data packet is received. */
void wg_timers_data_received(struct wg_peer *peer)
{
	wg_timers_record(peer, &peer->timer_stamps.data_rx,
			 TIMER_EVENT_DATA_RX);
}

/* Should be called after any type of authenticated packet is sent, whether
 * keepalive, data, or handshake.
 */
void wg_timers_any_authenticated_packet_sent(struct wg_peer *peer)
{
	wg_timers_record(peer, &peer->timer_stamps.tx, TIMER_EVENT_TX);
}

/* Should be called after any type of authenticated packet is received, whether
 * keepalive, data, or handshake.
 */
void wg_timers_any_authenticated_packet_received(struct wg_peer *peer)
{
	wg_timers_record(peer, &peer->timer_stamps.rx, TIMER_EVENT_RX);
}

/* Should be called after a handshake initiation message is sent. */
void wg_timers_handshake_initiated(struct wg_peer *peer)
{
	mod_peer_timer(peer, &peer->timer_retransmit_handshake,
		       jiffies + REKEY_TIMEOUT * HZ +
		       get_random_u32_below(REKEY_TIMEOUT_JITTER_MAX_JIFFIES));
}

/* Should be called after a handshake response message is received and processed
 * or when getting key confirmation via the first data message.
 */
void wg_timers_handshake_complete(struct wg_peer *peer)
{
	timer_delete(&peer->timer_retransmit_handshake);
	peer->timer_handshake_attempts = 0;
	peer->sent_lastminute_handshake = false;
	ktime_get_real_ts64(&peer->walltime_last_handshake);
}

/* Should be called after an ephemeral key is created, which is before sending a
 * handshake response or after receiving a handshake response.
 */
void wg_timers_session_derived(struct wg_peer *peer)
{
	if (unlikely(READ_ONCE(peer->tx_single_port)) &&
	    time_after(jiffies, READ_ONCE(peer->tx_single_port_seen) +
				WG_TX_SINGLE_PORT_RETRY * HZ)) {
		WRITE_ONCE(peer->tx_single_port, false);
		net_dbg_ratelimited("%s: Peer %llu sent no data to our extra source ports for %u s; sending from all ports again\n",
				    peer->device->dev->name, peer->internal_id,
				    WG_TX_SINGLE_PORT_RETRY);
	}
	mod_peer_timer(peer, &peer->timer_zero_key_material,
		       jiffies + REJECT_AFTER_TIME * 3 * HZ);
}

/* Should be called before a packet with authentication, whether
 * keepalive, data, or handshakem is sent, or after one is received.
 */
void wg_timers_any_authenticated_packet_traversal(struct wg_peer *peer)
{
	if (READ_ONCE(peer->persistent_keepalive_interval))
		wg_timers_record(peer, &peer->timer_stamps.traversal,
				 TIMER_EVENT_TRAVERSAL);
}

void wg_timers_init(struct wg_peer *peer)
{
	timer_setup(&peer->timer_retransmit_handshake,
		    wg_expired_retransmit_handshake, 0);
	timer_setup(&peer->timer_send_keepalive, wg_expired_send_keepalive, 0);
	timer_setup(&peer->timer_new_handshake, wg_expired_new_handshake, 0);
	timer_setup(&peer->timer_zero_key_material,
		    wg_expired_zero_key_material, 0);
	timer_setup(&peer->timer_persistent_keepalive,
		    wg_expired_send_persistent_keepalive, 0);
	timer_setup(&peer->timer_coalesce, wg_expired_timer_coalesce, 0);
	INIT_WORK(&peer->clear_peer_work, wg_queued_expired_zero_key_material);
	spin_lock_init(&peer->timer_lock);
	peer->timer_events = 0;
	peer->timer_flags = 0;
	peer->timer_next_update = jiffies;
	peer->timer_stamps.tx = jiffies;
	peer->timer_stamps.rx = jiffies;
	peer->timer_stamps.data_tx = jiffies;
	peer->timer_stamps.data_rx = jiffies;
	peer->timer_stamps.traversal = jiffies;
	peer->timer_new_handshake_anchor = jiffies;
	peer->timer_handshake_attempts = 0;
	peer->sent_lastminute_handshake = false;
	peer->timer_need_another_keepalive = false;
}

void wg_timers_stop(struct wg_peer *peer)
{
	timer_delete_sync(&peer->timer_coalesce);
	/* Drop batched events so that a later wg_open() starts clean. */
	xchg(&peer->timer_events, 0);
	clear_bit(TIMER_FLAG_FLUSH_PENDING, &peer->timer_flags);
	timer_delete_sync(&peer->timer_retransmit_handshake);
	timer_delete_sync(&peer->timer_send_keepalive);
	timer_delete_sync(&peer->timer_new_handshake);
	timer_delete_sync(&peer->timer_zero_key_material);
	timer_delete_sync(&peer->timer_persistent_keepalive);
	flush_work(&peer->clear_peer_work);
}

#ifdef DEBUG
bool __init wg_timers_selftest(void)
{
#define T(e) BIT(TIMER_EVENT_##e)
#define A(a) TIMER_ACTION_##a
	static const struct {
		unsigned long events;
		struct wg_timer_stamps stamps;
		bool keepalive_pending, handshake_pending;
		unsigned int actions;
	} tests[] = {
		/* One-way sender: a pending new-handshake is not pushed back. */
		{ T(TX) | T(DATA_TX) | T(TRAVERSAL), { 100, 0, 100, 0, 100 },
		  false, true, A(PERSISTENT_ARM) | A(KEEPALIVE_DELETE) },
		{ T(TX) | T(DATA_TX), { 100, 0, 100, 0, 0 }, false, false,
		  A(KEEPALIVE_DELETE) | A(HANDSHAKE_ARM) },
		/* One-way receiver: a pending keepalive is not pushed back. */
		{ T(RX) | T(DATA_RX), { 0, 100, 0, 100, 0 }, true, false,
		  A(HANDSHAKE_DELETE) | A(KEEPALIVE_ANOTHER) },
		/* A receive answered later in the same batch. */
		{ T(RX) | T(DATA_RX) | T(TX), { 101, 100, 0, 100, 0 }, true,
		  false, A(HANDSHAKE_DELETE) | A(KEEPALIVE_DELETE) },
		/* A send and receive in the same jiffy count as answered. */
		{ T(TX) | T(RX) | T(DATA_RX), { 100, 100, 0, 100, 0 }, false,
		  false, A(KEEPALIVE_DELETE) | A(HANDSHAKE_DELETE) },
		/* A receive after the batch's last send re-arms the keepalive. */
		{ T(TX) | T(RX) | T(DATA_RX), { 100, 101, 0, 101, 0 }, true,
		  false, A(KEEPALIVE_DELETE) | A(KEEPALIVE_ARM) |
		  A(HANDSHAKE_DELETE) },
		/* A send after the batch's last receive re-arms the handshake. */
		{ T(TX) | T(RX) | T(DATA_TX), { 101, 100, 101, 0, 0 }, false,
		  true, A(KEEPALIVE_DELETE) | A(HANDSHAKE_DELETE) |
		  A(HANDSHAKE_ARM) },
	};
#undef T
#undef A
	unsigned long next = 100;
	size_t i;

	if (!timer_claim_update_window(&next, 100) ||
	    timer_claim_update_window(&next, 100) ||
	    timer_claim_update_window(&next,
				      100 + TIMER_COALESCE_JIFFIES - 1) ||
	    !timer_claim_update_window(&next,
				       100 + TIMER_COALESCE_JIFFIES))
		goto err;
	/* A window start left behind by a long idle period has wrapped. */
	next = 100UL + LONG_MAX;
	if (!timer_claim_update_window(&next, 100))
		goto err;
	for (i = 0; i < ARRAY_SIZE(tests); ++i) {
		if (timer_actions(tests[i].events, &tests[i].stamps,
				  tests[i].keepalive_pending,
				  tests[i].handshake_pending) !=
		    tests[i].actions) {
			pr_err("timer coalescing self-test %zu: FAIL\n", i + 1);
			goto err;
		}
	}

	pr_info("timer coalescing self-tests: pass\n");
	return true;
err:
	pr_err("timer coalescing self-tests: FAIL\n");
	return false;
}
#endif
