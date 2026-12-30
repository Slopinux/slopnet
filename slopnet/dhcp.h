#ifndef SLOPNET_DHCP_H
#define SLOPNET_DHCP_H

/*
 * DHCPv4 client (RFC 2131, options from RFC 2132; Stage 9 #8).
 *
 * The message codec and the client state machine are pure: the state machine gets
 * the time and received messages from its caller and returns what to send, apply or
 * remove, so the lease logic is tested with a simulated clock and server (dhcp-test).
 * dhcp_io.c (`slopnet dhcp`) is the only part that touches sockets and netlink.
 *
 * Not supported: option overload (52), relay agents, DHCPINFORM,
 * DHCPDECLINE (no address conflict detection), more than one router.
 */

#include <stddef.h>
#include <stdint.h>

#define DHCP_SERVER_PORT 67
#define DHCP_CLIENT_PORT 68
#define DHCP_FIXED       236   /* op .. file, before the magic cookie */
#define DHCP_MIN_LEN     (DHCP_FIXED + 4)
#define DHCP_MAX_LEN     576   /* what a client must accept (RFC 2131 §2) */
#define DHCP_MAX_DNS     3
#define DHCP_INFINITE    0xffffffffU
#define DHCP_MIN_LEASE   10U   /* a lease of fewer seconds is not used (slopnet-002) */

enum dhcp_type {
    DHCPDISCOVER = 1,
    DHCPOFFER = 2,
    DHCPREQUEST = 3,
    DHCPDECLINE = 4,
    DHCPACK = 5,
    DHCPNAK = 6,
    DHCPRELEASE = 7,
};

/* A parsed server message: addresses in network byte order as 4 bytes. */
struct dhcp_msg {
    uint8_t type;
    uint32_t xid;
    uint8_t yiaddr[4];
    int have_server;
    uint8_t server[4];      /* option 54 */
    int prefix;             /* from option 1; -1 if absent */
    int have_router;
    uint8_t router[4];      /* first address of option 3 */
    int ndns;
    uint8_t dns[DHCP_MAX_DNS][4];
    uint32_t lease;         /* option 51, seconds; 0 if absent */
    uint32_t t1;            /* option 58; 0 if absent */
    uint32_t t2;            /* option 59; 0 if absent */
};

enum dhcp_parse_result {
    DHCP_OK,
    DHCP_NOT_OURS,     /* not a reply to this client (op, xid, chaddr): ignore */
    DHCP_BAD,          /* malformed, or missing a required option */
};

/*
 * A client message. `ciaddr` and `requested`/`server` may be NULL. `secs` is the time
 * since the exchange started. Returns the length, or 0 if size is below DHCP_MAX_LEN.
 */
size_t dhcp_build(uint8_t *buf, size_t size, uint8_t type, uint32_t xid,
                  const uint8_t mac[6], uint16_t secs, const uint8_t *ciaddr,
                  const uint8_t *requested, const uint8_t *server);

#define DHCP_PACKET_HEAD 28 /* the IPv4 and UDP headers */
/*
 * The whole IPv4 packet of a client message, from 0.0.0.0 to 255.255.255.255. Returns its
 * length, or 0 if it does not fit.
 */
size_t dhcp_packet(uint8_t *out, size_t size, const uint8_t *msg, size_t len);

enum dhcp_parse_result dhcp_parse(const uint8_t *buf, size_t len, uint32_t xid,
                                  const uint8_t mac[6], struct dhcp_msg *msg);

/* ---- Client state machine ---- */

enum dhcp_state {
    DHCP_INIT,
    DHCP_SELECTING,
    DHCP_REQUESTING,
    DHCP_BOUND,
    DHCP_RENEWING,
    DHCP_REBINDING,
    DHCP_INIT_REBOOT,          /* the link is back: ask whether the lease still holds */
    DHCP_REBOOTING,
};

struct dhcp_lease {
    uint8_t addr[4];
    int prefix;
    uint8_t server[4];
    int have_router;
    uint8_t router[4];
    int ndns;
    uint8_t dns[DHCP_MAX_DNS][4];
    uint32_t lease;   /* seconds, at least DHCP_MIN_LEASE, or DHCP_INFINITE */
    uint32_t t1;
    uint32_t t2;
};

struct dhcp_client {
    enum dhcp_state state;
    uint8_t mac[6];
    uint32_t xid;
    long long start_ms;        /* when the current exchange began (for `secs`) */
    long long bound_ms;        /* when the lease was acknowledged */
    long long wake_ms;         /* next timer: retransmit or a lease deadline */
    int link;                  /* the interface has a carrier; nothing is sent without */
    long long sent_ms;         /* when the last message was sent */
    int tries;                 /* transmissions in this state */
    int have_lease;            /* an address is applied, also while asking for a new one */
    struct dhcp_lease offer;   /* in SELECTING/REQUESTING */
    struct dhcp_lease lease;   /* if have_lease */
};

/* What the caller must do after a step, in this order: remove, apply, send. */
struct dhcp_action {
    int remove;            /* remove `removed` (lease ended or NAK) */
    struct dhcp_lease removed;
    int apply;             /* apply c->lease (new or renewed) */
    int send;              /* send buf[0..len) */
    int broadcast;         /* to 255.255.255.255, else unicast to c->lease.server */
    int unconfigured;      /* from 0.0.0.0, even if the interface has an address */
    uint32_t too_short;    /* the server gives a lease of so many seconds: not used */
    uint8_t buf[DHCP_MAX_LEN];
    size_t len;
};

/* Start in INIT; the first DISCOVER goes out at the first dhcp_tick. */
void dhcp_start(struct dhcp_client *c, const uint8_t mac[6], uint32_t xid, long long now);
/* Call when now >= c->wake_ms. */
void dhcp_tick(struct dhcp_client *c, long long now, struct dhcp_action *a);
/* Call for every datagram received on the client port. */
void dhcp_receive(struct dhcp_client *c, long long now, const uint8_t *buf, size_t len,
                  struct dhcp_action *a);
/* Call when the link is lost (up 0) or comes back (up 1). */
void dhcp_link(struct dhcp_client *c, long long now, int up, struct dhcp_action *a);
/* A new transaction ID is needed in INIT and INIT_REBOOT; the caller supplies them. */
void dhcp_set_xid(struct dhcp_client *c, uint32_t xid);

const char *dhcp_state_name(enum dhcp_state s);

#endif
