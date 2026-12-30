/*
 * DHCPv4 client state machine (RFC 2131 §4.4, figure 5; Stage 9 #8). Pure: time comes
 * in as `now` (milliseconds on a monotonic clock) and every effect goes out through a
 * struct dhcp_action. Retransmission follows §4.1: 4 s, doubled up to 64 s, without
 * the optional random jitter. While RENEWING or REBINDING a request is repeated after
 * half the time left until T2 or the lease end, but not sooner than 60 s.
 *
 * When the link comes back, the network may be another one. The client asks at once whether
 * its lease still holds (INIT-REBOOT, §3.2). A NAK ends the lease. Without an answer the
 * client starts over with a DISCOVER, but keeps the address until another lease replaces it
 * or its time is over, as §3.2 allows (slopnet-003).
 */


#include <string.h>

#include "dhcp.h"

#define FIRST_BACKOFF_MS 4000LL
#define MAX_BACKOFF_MS 64000LL
#define MIN_RENEW_RETRY_MS 60000LL
#define REQUEST_TRIES 4
#define NAK_DELAY_MS 4000LL
/* A link that comes and goes must not cause more messages than an unanswered request. */
#define LINK_PAUSE_MS FIRST_BACKOFF_MS
/* A server can keep the client busy with very short leases. So a lease below DHCP_MIN_LEASE is
 * refused, and a T1 below 5 s is not used: two renewals are at least 5 s apart (slopnet-002). */
#define MIN_T1_S 5U
#define NEVER 0x7fffffffffffffffLL

const char *dhcp_state_name(enum dhcp_state s)
{
    switch (s) {
    case DHCP_INIT: return "init";
    case DHCP_SELECTING: return "selecting";
    case DHCP_REQUESTING: return "requesting";
    case DHCP_BOUND: return "bound";
    case DHCP_RENEWING: return "renewing";
    case DHCP_REBINDING: return "rebinding";
    case DHCP_INIT_REBOOT: return "init-reboot";
    case DHCP_REBOOTING: return "rebooting";
    }
    return "?";
}

void dhcp_start(struct dhcp_client *c, const uint8_t mac[6], uint32_t xid, long long now)
{
    memset(c, 0, sizeof *c);
    memcpy(c->mac, mac, 6);
    c->xid = xid;
    c->state = DHCP_INIT;
    c->wake_ms = now;
    c->link = 1;
    c->sent_ms = now - LINK_PAUSE_MS;
}

void dhcp_set_xid(struct dhcp_client *c, uint32_t xid)
{
    c->xid = xid;
}

static long long backoff(int tries)
{
    long long ms = FIRST_BACKOFF_MS;

    for (int i = 1; i < tries && ms < MAX_BACKOFF_MS; i++)
        ms *= 2;
    return ms < MAX_BACKOFF_MS ? ms : MAX_BACKOFF_MS;
}

static uint16_t secs_since(const struct dhcp_client *c, long long now)
{
    long long s = (now - c->start_ms) / 1000;

    return s < 0 ? 0 : s > 0xffff ? 0xffff : (uint16_t)s;
}

/* Lease deadlines as absolute times; NEVER for an infinite lease. */
static long long at(const struct dhcp_client *c, uint32_t seconds)
{
    if (seconds == DHCP_INFINITE)
        return NEVER;
    return c->bound_ms + (long long)seconds * 1000LL;
}

/* The next timer: `when`, or never without a link, but always the end of the lease. */
static void set_wake(struct dhcp_client *c, long long when)
{
    if (!c->link)
        when = NEVER;
    if (c->have_lease && at(c, c->lease.lease) < when)
        when = at(c, c->lease.lease);
    c->wake_ms = when;
}

static int usable_unicast(const uint8_t a[4])
{
    if (a[0] == 0 || a[0] == 127 || a[0] >= 224)
        return 0; /* this network, loopback, multicast, reserved and broadcast */
    return 1;
}

/* Turn an OFFER or ACK into a lease; 0, or -1 if it is not usable. *too_short is the time of a lease
 * that would be usable if it were not so short, else 0. */
static int lease_from(const struct dhcp_msg *m, struct dhcp_lease *l, uint32_t *too_short)
{
    memset(l, 0, sizeof *l);
    *too_short = 0;
    if (!usable_unicast(m->yiaddr) || !m->have_server || m->lease == 0)
        return -1;
    memcpy(l->addr, m->yiaddr, 4);
    memcpy(l->server, m->server, 4);
    if (m->prefix >= 1)
        l->prefix = m->prefix;
    else if (m->prefix == 0)
        return -1;
    else /* no subnet mask: the address class decides (RFC 2131 §4.3.1 leaves it open) */
        l->prefix = m->yiaddr[0] < 128 ? 8 : m->yiaddr[0] < 192 ? 16 : 24;
    if (m->have_router && usable_unicast(m->router)) {
        l->have_router = 1;
        memcpy(l->router, m->router, 4);
    }
    l->ndns = m->ndns;
    memcpy(l->dns, m->dns, sizeof l->dns);
    l->lease = m->lease;
    if (l->lease < DHCP_MIN_LEASE) {
        *too_short = l->lease;
        return -1;
    }
    if (l->lease == DHCP_INFINITE) {
        l->t1 = l->t2 = DHCP_INFINITE;
        return 0;
    }
    /* Defaults 0.5 and 0.875 of the lease (§4.4.5); use the server's only if ordered. */
    l->t1 = l->lease / 2;
    l->t2 = (uint32_t)((uint64_t)l->lease * 7 / 8);
    if (m->t1 >= MIN_T1_S && m->t2 != 0 && m->t1 < m->t2 && m->t2 < l->lease) {
        l->t1 = m->t1;
        l->t2 = m->t2;
    } else if (m->t1 >= MIN_T1_S && m->t2 == 0 && m->t1 < l->t2) {
        l->t1 = m->t1;
    } else if (m->t2 != 0 && m->t1 == 0 && m->t2 < l->lease && l->t1 < m->t2) {
        l->t2 = m->t2;
    }
    return 0;
}

static void send_msg(struct dhcp_client *c, long long now, struct dhcp_action *a,
                     uint8_t type, const uint8_t *ciaddr, const uint8_t *requested,
                     const uint8_t *server, int broadcast)
{
    a->len = dhcp_build(a->buf, sizeof a->buf, type, c->xid, c->mac, secs_since(c, now),
                        ciaddr, requested, server);
    a->send = a->len > 0;
    a->broadcast = broadcast;
    a->unconfigured = ciaddr == NULL;
    c->sent_ms = now;
}

static void send_discover(struct dhcp_client *c, long long now, struct dhcp_action *a)
{
    send_msg(c, now, a, DHCPDISCOVER, NULL, NULL, NULL, 1);
    c->tries++;
    set_wake(c, now + backoff(c->tries));
}

static void send_select_request(struct dhcp_client *c, long long now, struct dhcp_action *a)
{
    send_msg(c, now, a, DHCPREQUEST, NULL, c->offer.addr, c->offer.server, 1);
    c->tries++;
    set_wake(c, now + backoff(c->tries));
}

/* Repeat after half the time left until `deadline`, at least 60 s, at most deadline. */
static long long renew_retry(long long now, long long deadline)
{
    long long wait;

    if (deadline == NEVER)
        return NEVER;
    wait = (deadline - now) / 2;
    if (wait < MIN_RENEW_RETRY_MS)
        wait = MIN_RENEW_RETRY_MS;
    return now + wait < deadline ? now + wait : deadline;
}

/* Go back to INIT. An address that is set stays. */
static void start_over(struct dhcp_client *c, long long now, long long delay)
{
    c->state = DHCP_INIT;
    c->tries = 0;
    set_wake(c, now + delay);
}

/* The lease is over: give the address up and go back to INIT. */
static void restart(struct dhcp_client *c, long long now, long long delay,
                    struct dhcp_action *a)
{
    if (c->have_lease) {
        a->remove = 1;
        a->removed = c->lease;
        c->have_lease = 0;
    }
    start_over(c, now, delay);
}

static void bind_lease(struct dhcp_client *c, long long now, const struct dhcp_lease *l,
                       struct dhcp_action *a)
{
    /* A new address replaces the old one; the same address is only refreshed. */
    if (c->have_lease && memcmp(c->lease.addr, l->addr, 4) != 0) {
        a->remove = 1;
        a->removed = c->lease;
    }
    c->lease = *l;
    c->have_lease = 1;
    c->bound_ms = now;
    c->state = DHCP_BOUND;
    c->tries = 0;
    set_wake(c, at(c, c->lease.t1));
    a->apply = 1;
}

void dhcp_link(struct dhcp_client *c, long long now, int up, struct dhcp_action *a)
{
    long long when = c->sent_ms + LINK_PAUSE_MS;

    memset(a, 0, sizeof *a);
    if (up == c->link)
        return;
    c->link = up;
    c->state = c->have_lease ? DHCP_INIT_REBOOT : DHCP_INIT;
    c->tries = 0;
    set_wake(c, when > now ? when : now);
    /* The kernel drops the routes of an interface that is set down. */
    a->apply = up && c->have_lease;
}

void dhcp_tick(struct dhcp_client *c, long long now, struct dhcp_action *a)
{
    memset(a, 0, sizeof *a);
    if (now < c->wake_ms)
        return;
    if (c->have_lease && now >= at(c, c->lease.lease)) {
        restart(c, now, 0, a);
        return;
    }
    if (!c->link) {
        set_wake(c, NEVER);
        return;
    }
    switch (c->state) {
    case DHCP_INIT_REBOOT:
        c->state = DHCP_REBOOTING;
        c->start_ms = now;
        send_msg(c, now, a, DHCPREQUEST, NULL, c->lease.addr, NULL, 1);
        set_wake(c, now + backoff(1));
        break;
    case DHCP_REBOOTING:
        start_over(c, now, 0); /* no answer */
        break;
    case DHCP_INIT:
        c->state = DHCP_SELECTING;
        c->tries = 0;
        c->start_ms = now;
        send_discover(c, now, a);
        break;
    case DHCP_SELECTING:
        send_discover(c, now, a);
        break;
    case DHCP_REQUESTING:
        if (c->tries >= REQUEST_TRIES) {
            start_over(c, now, 0);
            break;
        }
        send_select_request(c, now, a);
        break;
    case DHCP_BOUND:
        c->state = DHCP_RENEWING;
        c->start_ms = now;
        /* The first renewal goes out now. */
        __attribute__((fallthrough));
    case DHCP_RENEWING:
        if (now >= at(c, c->lease.t2)) {
            c->state = DHCP_REBINDING;
            send_msg(c, now, a, DHCPREQUEST, c->lease.addr, NULL, NULL, 1);
            set_wake(c, renew_retry(now, at(c, c->lease.lease)));
            break;
        }
        send_msg(c, now, a, DHCPREQUEST, c->lease.addr, NULL, NULL, 0);
        set_wake(c, renew_retry(now, at(c, c->lease.t2)));
        break;
    case DHCP_REBINDING:
        send_msg(c, now, a, DHCPREQUEST, c->lease.addr, NULL, NULL, 1);
        set_wake(c, renew_retry(now, at(c, c->lease.lease)));
        break;
    }
}

/* An ACK for a lease that is too short. If it is for the address that is set, that one is ours only for
 * a moment longer: give it up now, before the server can give it to somebody else. */
static void refuse_ack(struct dhcp_client *c, long long now, int ours, struct dhcp_action *a)
{
    if (ours)
        restart(c, now, NAK_DELAY_MS, a);
    else
        start_over(c, now, NAK_DELAY_MS);
}

void dhcp_receive(struct dhcp_client *c, long long now, const uint8_t *buf, size_t len,
                  struct dhcp_action *a)
{
    struct dhcp_msg m;
    struct dhcp_lease l;

    memset(a, 0, sizeof *a);
    if (c->state == DHCP_INIT || c->state == DHCP_INIT_REBOOT || c->state == DHCP_BOUND)
        return;
    if (dhcp_parse(buf, len, c->xid, c->mac, &m) != DHCP_OK)
        return;
    switch (c->state) {
    case DHCP_SELECTING:
        /* The first usable offer wins (§4.4.1 allows any choice). */
        if (m.type != DHCPOFFER || lease_from(&m, &l, &a->too_short) < 0)
            return;
        c->offer = l;
        c->state = DHCP_REQUESTING;
        c->tries = 0;
        send_select_request(c, now, a);
        return;
    case DHCP_REQUESTING:
        if (!m.have_server || memcmp(m.server, c->offer.server, 4) != 0)
            return; /* another server's answer: not the one we asked */
        if (m.type == DHCPNAK) {
            start_over(c, now, NAK_DELAY_MS); /* the offer is off, not a lease we have */
            return;
        }
        if (m.type != DHCPACK)
            return;
        if (lease_from(&m, &l, &a->too_short) < 0) {
            if (a->too_short != 0)
                refuse_ack(c, now, c->have_lease && memcmp(c->lease.addr, l.addr, 4) == 0, a);
            return;
        }
        bind_lease(c, now, &l, a);
        return;
    case DHCP_RENEWING:
    case DHCP_REBINDING:
    case DHCP_REBOOTING:
        /* While renewing only the leasing server may answer; otherwise any server. */
        if (c->state == DHCP_RENEWING &&
            (!m.have_server || memcmp(m.server, c->lease.server, 4) != 0))
            return;
        if (m.type == DHCPNAK) {
            /* In another network a NAK is the normal answer: ask for an address at once. */
            restart(c, now, c->state == DHCP_REBOOTING ? 0 : NAK_DELAY_MS, a);
            return;
        }
        if (m.type != DHCPACK)
            return;
        if (lease_from(&m, &l, &a->too_short) < 0) {
            if (a->too_short != 0)
                refuse_ack(c, now, 1, a);
            return;
        }
        bind_lease(c, now, &l, a);
        return;
    default:
        return;
    }
}
