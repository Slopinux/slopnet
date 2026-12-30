/*
 * slopnet netlink and DHCP parser and DHCP state-machine tests (Stage 9 criteria 3
 * and 7; D-069). The DNS parser moved to sloplibc with the resolver and is tested by
 * tests/sloplibc/resolv-test.c (D-074).
 * Built with UBSan traps, so undefined behaviour stops the program.
 *
 *   slopnet-parser-test unit        hand-made inputs, DHCP lease scenarios and the
 *                                   directory the resolv.conf writer syncs
 *   slopnet-parser-test fuzz N      N generated inputs for each parser, and N runs of the
 *                                   DHCP client against a server that answers at random
 *   slopnet-parser-test write-resolv PATH [ADDR...]
 *                                   call net_write_resolv_file() on a scratch PATH,
 *                                   for tests/slopnet/test_slopnet.py (exit 0, or 1
 *                                   with the error text)
 *   slopnet-parser-test config-nameservers DIR
 *                                   print net_config_nameservers_dir() for DIR, one
 *                                   address per line, for tests/slopnet/test_slopnet.py
 *
 * The fuzz mode is deterministic (fixed seed): each input is a valid message with
 * bytes flipped, cut, extended, or overwritten with compression pointers and length
 * fields, or plain random bytes; every other input is parsed from an odd address.
 * Prints one FAIL line per failed check and a summary; exit 0 only if all passed.
 */

#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#include "dhcp.h"
#include "netlink.h"
#include "slopnet.h"

#define NAME "slopnet-parser-test"

static int failures;
static int checks;

static void expect(int ok, const char *what)
{
    checks++;
    if (!ok) {
        failures++;
        (void)printf("%s: FAIL: %s\n", NAME, what);
    }
}

/* -------------------------------------------------------------- helpers */

struct msg {
    uint8_t b[2048];
    size_t len;
};

static void put(struct msg *m, const void *data, size_t n)
{
    memcpy(m->b + m->len, data, n);
    m->len += n;
}

/* -------------------------------------------------------------- netlink */

struct nl_count {
    int messages;
    int attrs;
    int bad_attrs;
};

static int count_cb(const struct nlmsg *msg, void *ctx)
{
    struct nl_count *n = ctx;
    struct slop_cursor body = msg->body;
    struct ifinfomsg info;
    struct nlattr attr;
    int ret;

    n->messages++;
    slop_cur_bytes(&body, &info, sizeof info);
    if (body.failed)
        return -EBADMSG;
    while ((ret = nl_attr_next(&body, &attr)) == 1)
        n->attrs++;
    if (ret < 0) {
        n->bad_attrs++;
        return -EBADMSG;
    }
    return 0;
}

static void nl_put_hdr(struct msg *m, uint32_t len, uint16_t type, uint16_t flags,
                       uint32_t seq, uint32_t pid)
{
    put(m, &len, 4);
    put(m, &type, 2);
    put(m, &flags, 2);
    put(m, &seq, 4);
    put(m, &pid, 4);
}

static void nl_put_attr(struct msg *m, uint16_t len, uint16_t type, const void *v, size_t n)
{
    static const uint8_t zero[4];

    put(m, &len, 2);
    put(m, &type, 2);
    put(m, v, n);
    put(m, zero, ((n + 3) & ~(size_t)3) - n);
}

/* Two RTM_NEWLINK messages with attributes, then NLMSG_DONE. */
static void nl_dump(struct msg *m)
{
    struct ifinfomsg info;

    m->len = 0;
    memset(&info, 0, sizeof info);
    for (int i = 0; i < 2; i++) {
        size_t start = m->len;
        uint32_t len;

        nl_put_hdr(m, 0, RTM_NEWLINK, NLM_F_MULTI, 9, 1234);
        info.ifi_index = i + 1;
        put(m, &info, sizeof info);
        nl_put_attr(m, 7, IFLA_IFNAME, i ? "eth" : "lo\0", 3);
        nl_put_attr(m, 8, IFLA_MTU, "\xdc\x05\0\0", 4);
        len = (uint32_t)(m->len - start);
        memcpy(m->b + start, &len, 4);
    }
    nl_put_hdr(m, 20, NLMSG_DONE, NLM_F_MULTI, 9, 1234);
    put(m, "\0\0\0\0", 4);
}

static void test_netlink(void)
{
    static struct msg m;
    struct nl_count n;
    int32_t err;
    uint16_t bad_len;

    nl_dump(&m);
    memset(&n, 0, sizeof n);
    expect(nl_parse(m.b, m.len, 9, 1234, count_cb, &n) == 1 && n.messages == 2 &&
           n.attrs == 4, "a dump of two links ends with DONE");
    memset(&n, 0, sizeof n);
    expect(nl_parse(m.b, m.len, 8, 1234, count_cb, &n) == 0 && n.messages == 0,
           "messages of another sequence number are ignored");
    for (size_t cut = 1; cut < m.len; cut++) {
        int ret;

        memset(&n, 0, sizeof n);
        ret = nl_parse(m.b, cut, 9, 1234, count_cb, &n);
        if (ret == 1 || (ret != 0 && ret != -EBADMSG)) {
            expect(0, "a truncated dump never completes");
            break;
        }
    }
    memcpy(&bad_len, "\x03\x00", 2);  /* an attribute length under 4 */
    memcpy(m.b + 32, &bad_len, 2);
    memset(&n, 0, sizeof n);
    expect(nl_parse(m.b, m.len, 9, 1234, count_cb, &n) == -EBADMSG && n.bad_attrs == 1,
           "an attribute shorter than its header is malformed");
    nl_dump(&m);
    memcpy(&bad_len, "\xff\x00", 2);  /* an attribute running past its message */
    memcpy(m.b + 32, &bad_len, 2);
    memset(&n, 0, sizeof n);
    expect(nl_parse(m.b, m.len, 9, 1234, count_cb, &n) == -EBADMSG,
           "an attribute longer than its message is malformed");
    nl_dump(&m);
    m.b[0] = 15;
    expect(nl_parse(m.b, m.len, 9, 1234, count_cb, &n) == -EBADMSG,
           "a message length under the header size is malformed");
    nl_dump(&m);
    m.b[1] = 0x10;
    expect(nl_parse(m.b, m.len, 9, 1234, count_cb, &n) == -EBADMSG,
           "a message length past the datagram is malformed");

    m.len = 0;
    nl_put_hdr(&m, 36, NLMSG_ERROR, 0, 9, 1234);
    err = -EPERM;
    put(&m, &err, 4);
    put(&m, m.b, 16);
    expect(nl_parse(m.b, m.len, 9, 1234, NULL, NULL) == -EPERM, "NLMSG_ERROR gives its errno");
    err = 0;
    memcpy(m.b + 16, &err, 4);
    expect(nl_parse(m.b, m.len, 9, 1234, NULL, NULL) == 1, "error 0 is an acknowledgement");
    err = 5;
    memcpy(m.b + 16, &err, 4);
    expect(nl_parse(m.b, m.len, 9, 1234, NULL, NULL) == -EBADMSG, "a positive error is malformed");
    err = -5000;
    memcpy(m.b + 16, &err, 4);
    expect(nl_parse(m.b, m.len, 9, 1234, NULL, NULL) == -EBADMSG,
           "an error below -4095 is malformed");
    m.len = 0;
    nl_put_hdr(&m, 16, NLMSG_ERROR, 0, 9, 1234);
    expect(nl_parse(m.b, m.len, 9, 1234, NULL, NULL) == -EBADMSG,
           "NLMSG_ERROR without its code is malformed");
    m.len = 0;
    nl_put_hdr(&m, 16, 7, 0, 9, 1234);
    expect(nl_parse(m.b, m.len, 9, 1234, NULL, NULL) == -EBADMSG,
           "a reserved control type is malformed");
    expect(nl_parse(m.b, 0, 9, 1234, NULL, NULL) == 0, "an empty datagram asks for more");
}

/* What the kernel tells about a link. */
static void link_event(struct msg *m, uint8_t family, int index, uint32_t flags)
{
    struct ifinfomsg info;

    memset(&info, 0, sizeof info);
    info.ifi_family = family;
    info.ifi_index = index;
    info.ifi_flags = flags;
    /* The answer to somebody else's request has their numbers. */
    nl_put_hdr(m, sizeof(struct nlmsghdr) + sizeof info, RTM_NEWLINK, 0, 77, 4321);
    put(m, &info, sizeof info);
}

static void test_link_events(void)
{
    const uint32_t up = IFF_UP | IFF_LOWER_UP;
    static struct msg m;
    struct link_watch w = { 2, 0, 1 };

    m.len = 0;
    link_event(&m, AF_UNSPEC, 2, IFF_UP);
    link_event(&m, AF_UNSPEC, 2, up);
    expect(nl_parse_events(m.b, m.len, net_link_event, &w) == 0 && w.up && w.was_down,
           "a carrier that went and came back is noticed");
    m.len = 0;
    link_event(&m, AF_UNSPEC, 3, 0);
    link_event(&m, 7, 2, 0); /* AF_BRIDGE */
    w.was_down = 0;
    expect(nl_parse_events(m.b, m.len, net_link_event, &w) == 0 && w.up && !w.was_down,
           "another interface and another family are ignored");
    m.len = 0;
    link_event(&m, AF_UNSPEC, 2, IFF_LOWER_UP);
    expect(nl_parse_events(m.b, m.len, net_link_event, &w) == 0 && !w.up && w.was_down,
           "an interface that is set down has no link");
    expect(nl_parse_events(m.b, m.len - 1, net_link_event, &w) == -EBADMSG,
           "an event that is cut off is malformed");
}

/* ----------------------------------------------------------------- DHCP */

static const uint8_t mac[6] = { 0x52, 0x54, 0, 0x12, 0x34, 0x56 };
static const uint8_t srv_a[4] = { 10, 0, 2, 2 };
static const uint8_t srv_b[4] = { 10, 0, 2, 3 };
static const uint8_t ip15[4] = { 10, 0, 2, 15 };
static const uint8_t ip16[4] = { 10, 0, 2, 16 };

struct server_reply {
    uint8_t type;
    const uint8_t *yiaddr;
    const uint8_t *server;
    uint32_t lease;
    uint32_t t1;
    uint32_t t2;
    int mask_prefix;   /* 0: no option 1 */
};

static void opt(struct msg *m, uint8_t code, const void *v, uint8_t n)
{
    put(m, &code, 1);
    put(m, &n, 1);
    put(m, v, n);
}

static void opt32(struct msg *m, uint8_t code, uint32_t v)
{
    uint8_t b[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };

    opt(m, code, b, 4);
}

static void dhcp_reply(struct msg *m, uint32_t xid, const struct server_reply *r)
{
    static const uint8_t cookie[4] = { 99, 130, 83, 99 };
    static const uint8_t dns[12] = { 10, 0, 2, 3, 9, 9, 9, 9, 1, 1, 1, 1 };

    memset(m->b, 0, DHCP_FIXED);
    m->b[0] = 2;
    m->b[1] = 1;
    m->b[2] = 6;
    m->b[4] = (uint8_t)(xid >> 24);
    m->b[5] = (uint8_t)(xid >> 16);
    m->b[6] = (uint8_t)(xid >> 8);
    m->b[7] = (uint8_t)xid;
    if (r->yiaddr != NULL)
        memcpy(m->b + 16, r->yiaddr, 4);
    memcpy(m->b + 28, mac, 6);
    m->len = DHCP_FIXED;
    put(m, cookie, 4);
    opt(m, 53, &r->type, 1);
    if (r->server != NULL)
        opt(m, 54, r->server, 4);
    if (r->lease != 0)
        opt32(m, 51, r->lease);
    if (r->t1 != 0)
        opt32(m, 58, r->t1);
    if (r->t2 != 0)
        opt32(m, 59, r->t2);
    if (r->mask_prefix > 0)
        opt32(m, 1, 0xffffffffU << (32 - r->mask_prefix));
    opt(m, 3, srv_a, 4);
    opt(m, 6, dns, 12);
    put(m, "\xff", 1);
}

/* Find option `code` in a client message; its length, or -1. */
static int find_opt(const uint8_t *buf, size_t len, uint8_t code, const uint8_t **value)
{
    size_t pos = DHCP_FIXED + 4;

    while (pos + 1 < len && buf[pos] != 255) {
        if (buf[pos] == 0) {
            pos++;
            continue;
        }
        if (buf[pos] == code) {
            *value = buf + pos + 2;
            return buf[pos + 1];
        }
        pos += 2 + (size_t)buf[pos + 1];
    }
    return -1;
}

static int sent_type(const struct dhcp_action *a)
{
    const uint8_t *v;

    if (!a->send || find_opt(a->buf, a->len, 53, &v) != 1)
        return -1;
    return v[0];
}

static void test_dhcp_messages(void)
{
    static struct msg m;
    static struct dhcp_msg d;
    uint8_t buf[DHCP_MAX_LEN];
    const uint8_t *v;
    size_t len;
    struct server_reply r = { DHCPACK, ip15, srv_a, 3600, 0, 0, 24 };

    len = dhcp_build(buf, sizeof buf, DHCPDISCOVER, 0x01020304, mac, 3, NULL, NULL, NULL);
    expect(len == 300 && buf[0] == 1 && buf[1] == 1 && buf[2] == 6 && buf[4] == 1 &&
           buf[7] == 4 && buf[9] == 3 && buf[10] == 0x80 && memcmp(buf + 28, mac, 6) == 0 &&
           buf[236] == 99 && buf[239] == 99, "DISCOVER: fixed fields, broadcast flag, cookie");
    expect(find_opt(buf, len, 53, &v) == 1 && v[0] == DHCPDISCOVER &&
           find_opt(buf, len, 55, &v) == 6 && find_opt(buf, len, 50, &v) < 0,
           "DISCOVER options");
    len = dhcp_build(buf, sizeof buf, DHCPREQUEST, 1, mac, 0, ip15, NULL, NULL);
    expect(buf[10] == 0 && memcmp(buf + 12, ip15, 4) == 0 && find_opt(buf, len, 54, &v) < 0,
           "a renewing REQUEST has ciaddr, no broadcast flag and no server ID");
    expect(dhcp_build(buf, 300, DHCPDISCOVER, 1, mac, 0, NULL, NULL, NULL) == 0,
           "building into a short buffer fails");

    dhcp_reply(&m, 77, &r);
    expect(dhcp_parse(m.b, m.len, 77, mac, &d) == DHCP_OK && d.type == DHCPACK &&
           d.prefix == 24 && d.lease == 3600 && d.have_server && d.have_router && d.ndns == 3 &&
           memcmp(d.yiaddr, ip15, 4) == 0, "a full ACK parses");
    expect(dhcp_parse(m.b, m.len, 78, mac, &d) == DHCP_NOT_OURS, "another xid is not ours");
    m.b[33] ^= 1;
    expect(dhcp_parse(m.b, m.len, 77, mac, &d) == DHCP_NOT_OURS, "another MAC is not ours");
    m.b[33] ^= 1;
    m.b[0] = 1;
    expect(dhcp_parse(m.b, m.len, 77, mac, &d) == DHCP_NOT_OURS, "a BOOTREQUEST is not ours");
    m.b[0] = 2;
    m.b[237] = 0;
    expect(dhcp_parse(m.b, m.len, 77, mac, &d) == DHCP_BAD, "a wrong cookie is bad");
    m.b[237] = 130;
    for (size_t cut = 0; cut < DHCP_MIN_LEN; cut++) {
        if (dhcp_parse(m.b, cut, 77, mac, &d) != DHCP_BAD) {
            expect(0, "a message shorter than 240 bytes is bad");
            break;
        }
    }
    expect(dhcp_parse(m.b, m.len - 1, 77, mac, &d) == DHCP_OK, "a missing END is tolerated");
    expect(dhcp_parse(m.b, m.len - 3, 77, mac, &d) == DHCP_BAD,
           "an option cut by the end of the datagram is bad");

    m.len = DHCP_FIXED + 4;
    opt(&m, 53, "\5", 1);
    opt32(&m, 1, 0xff00ff00U);
    expect(dhcp_parse(m.b, m.len, 77, mac, &d) == DHCP_BAD, "a non-contiguous mask is bad");
    m.len = DHCP_FIXED + 4;
    opt(&m, 53, "\5\5", 2);
    expect(dhcp_parse(m.b, m.len, 77, mac, &d) == DHCP_BAD, "a 2-byte message type is bad");
    m.len = DHCP_FIXED + 4;
    opt(&m, 54, srv_a, 4);
    expect(dhcp_parse(m.b, m.len, 77, mac, &d) == DHCP_BAD, "no message type is bad");
    m.len = DHCP_FIXED + 4;
    opt(&m, 53, "\2", 1);
    opt(&m, 53, "\5", 1);
    opt(&m, 3, "\1\2\3", 3);
    expect(dhcp_parse(m.b, m.len, 77, mac, &d) == DHCP_BAD, "a 3-byte router is bad");
    m.len = DHCP_FIXED + 4;
    opt(&m, 53, "\2", 1);
    opt(&m, 53, "\5", 1);
    put(&m, "\0\0\0", 3);
    opt(&m, 52, "\3", 1);
    put(&m, "\xff", 1);
    expect(dhcp_parse(m.b, m.len, 77, mac, &d) == DHCP_OK && d.type == DHCPOFFER,
           "the first copy of an option counts; pads and overload are skipped");
}

struct sim {
    struct dhcp_client c;
    struct dhcp_action a;
    struct msg m;
    long long now;
};

static void sim_reply(struct sim *s, const struct server_reply *r)
{
    dhcp_reply(&s->m, s->c.xid, r);
    dhcp_receive(&s->c, s->now, s->m.b, s->m.len, &s->a);
}

static void sim_tick(struct sim *s, long long now)
{
    s->now = now;
    dhcp_tick(&s->c, now, &s->a);
}

/* From start to BOUND with lease `lease` from server A at address .15. */
static void sim_bind(struct sim *s, uint32_t lease, uint32_t t1, uint32_t t2)
{
    struct server_reply offer = { DHCPOFFER, ip15, srv_a, lease, t1, t2, 24 };
    struct server_reply ack = { DHCPACK, ip15, srv_a, lease, t1, t2, 24 };

    dhcp_start(&s->c, mac, 0x1234, 0);
    sim_tick(s, 0);
    sim_reply(s, &offer);
    s->now = 100;
    sim_reply(s, &ack);
}

static void test_dhcp_client(void)
{
    static struct sim s;
    struct server_reply bad_offer = { DHCPOFFER, NULL, srv_a, 3600, 0, 0, 24 };
    struct server_reply no_server = { DHCPOFFER, ip15, NULL, 3600, 0, 0, 24 };
    struct server_reply offer_a = { DHCPOFFER, ip15, srv_a, 3600, 0, 0, 24 };
    struct server_reply offer_b = { DHCPOFFER, ip16, srv_b, 3600, 0, 0, 24 };
    struct server_reply ack_a = { DHCPACK, ip15, srv_a, 3600, 0, 0, 24 };
    struct server_reply ack_b = { DHCPACK, ip16, srv_b, 3600, 0, 0, 24 };
    struct server_reply ack_a16 = { DHCPACK, ip16, srv_a, 3600, 0, 0, 24 };
    struct server_reply nak_a = { DHCPNAK, NULL, srv_a, 0, 0, 0, 0 };
    struct server_reply nak_b = { DHCPNAK, NULL, srv_b, 0, 0, 0, 0 };
    const uint8_t *v;
    static const long long discover_at[] = { 0, 4000, 12000, 28000, 60000, 124000, 188000 };

    /* No answer: DISCOVER at 0, then after 4, 8, 16, 32, 64, 64 s. */
    dhcp_start(&s.c, mac, 0x1234, 0);
    for (size_t i = 0; i < sizeof discover_at / sizeof discover_at[0]; i++) {
        sim_tick(&s, discover_at[i] - 1);
        expect(!s.a.send || i == 0, "nothing is sent before the retransmission time");
        sim_tick(&s, discover_at[i]);
        expect(sent_type(&s.a) == DHCPDISCOVER && s.a.broadcast && s.c.state == DHCP_SELECTING,
               "an unanswered DISCOVER is repeated with backoff 4, 8, 16, 32, 64 s");
    }
    expect(s.c.wake_ms == 188000 + 64000, "the backoff stops at 64 s");
    expect(s.a.buf[8] == 0 && s.a.buf[9] == 188, "secs counts from the first DISCOVER");

    /* Offer selection: unusable offers and other transactions are ignored. */
    sim_reply(&s, &bad_offer);
    expect(!s.a.send && s.c.state == DHCP_SELECTING, "an offer of 0.0.0.0 is ignored");
    sim_reply(&s, &no_server);
    expect(!s.a.send && s.c.state == DHCP_SELECTING, "an offer without a server ID is ignored");
    dhcp_reply(&s.m, s.c.xid + 1, &offer_a);
    dhcp_receive(&s.c, s.now, s.m.b, s.m.len, &s.a);
    expect(!s.a.send && s.c.state == DHCP_SELECTING, "an offer for another xid is ignored");
    sim_reply(&s, &ack_a);
    expect(!s.a.send && s.c.state == DHCP_SELECTING, "an ACK while selecting is ignored");
    sim_reply(&s, &offer_a);
    expect(sent_type(&s.a) == DHCPREQUEST && s.a.broadcast && s.c.state == DHCP_REQUESTING &&
           find_opt(s.a.buf, s.a.len, 50, &v) == 4 && memcmp(v, ip15, 4) == 0 &&
           find_opt(s.a.buf, s.a.len, 54, &v) == 4 && memcmp(v, srv_a, 4) == 0,
           "the first usable offer is requested with its address and server ID");
    sim_reply(&s, &offer_b);
    expect(!s.a.send && s.c.state == DHCP_REQUESTING, "a second offer is ignored");
    sim_reply(&s, &ack_b);
    expect(!s.a.apply && s.c.state == DHCP_REQUESTING, "an ACK from another server is ignored");
    sim_reply(&s, &nak_b);
    expect(s.c.state == DHCP_REQUESTING, "a NAK from another server is ignored");
    sim_reply(&s, &ack_a);
    expect(s.a.apply && !s.a.remove && !s.a.send && s.c.state == DHCP_BOUND &&
           memcmp(s.c.lease.addr, ip15, 4) == 0 && s.c.lease.prefix == 24 &&
           s.c.lease.have_router && s.c.lease.ndns == 3,
           "the ACK binds the lease and asks for it to be applied");
    expect(s.c.wake_ms == s.now + 1800 * 1000LL, "T1 defaults to half the lease");
    expect(s.c.lease.t2 == 3150, "T2 defaults to 7/8 of the lease");

    /* NAK while requesting restarts after a pause; no address to remove. */
    dhcp_start(&s.c, mac, 0x1234, 0);
    sim_tick(&s, 0);
    sim_reply(&s, &offer_a);
    sim_reply(&s, &nak_a);
    expect(s.c.state == DHCP_INIT && !s.a.remove && !s.a.send && s.c.wake_ms == 4000,
           "a NAK restarts configuration after 4 s");
    sim_tick(&s, 4000);
    expect(sent_type(&s.a) == DHCPDISCOVER, "after a NAK a new DISCOVER goes out");

    /* An unanswered REQUEST is sent 4 times, then the client starts over. */
    dhcp_start(&s.c, mac, 0x1234, 0);
    sim_tick(&s, 0);
    sim_reply(&s, &offer_a);
    sim_tick(&s, 4000);
    sim_tick(&s, 12000);
    sim_tick(&s, 28000);
    expect(sent_type(&s.a) == DHCPREQUEST && s.c.tries == 4, "REQUEST is repeated 4 times");
    sim_tick(&s, 60000);
    expect(s.c.state == DHCP_INIT && !s.a.send, "then the client returns to INIT");
    sim_tick(&s, 60000);
    expect(sent_type(&s.a) == DHCPDISCOVER, "and discovers again at once");

    /* Renewal at T1 (lease 1000 s, bound at 0.1 s). */
    sim_bind(&s, 1000, 0, 0);
    expect(s.c.state == DHCP_BOUND && s.c.wake_ms == 100 + 500000, "T1 is at 500 s");
    sim_tick(&s, 400000);
    expect(!s.a.send && s.c.state == DHCP_BOUND, "nothing happens before T1");
    sim_tick(&s, 500100);
    expect(sent_type(&s.a) == DHCPREQUEST && !s.a.broadcast && s.c.state == DHCP_RENEWING &&
           memcmp(s.a.buf + 12, ip15, 4) == 0 && find_opt(s.a.buf, s.a.len, 50, &v) < 0 &&
           find_opt(s.a.buf, s.a.len, 54, &v) < 0,
           "at T1 a unicast REQUEST with ciaddr renews the lease");
    expect(s.c.wake_ms == 500100 + (875100 - 500100) / 2, "renewal is repeated halfway to T2");
    sim_reply(&s, &ack_b);
    expect(!s.a.apply && s.c.state == DHCP_RENEWING,
           "while renewing an ACK from another server is ignored");
    s.now = 600000;
    sim_reply(&s, &ack_a);
    expect(s.a.apply && !s.a.remove && s.c.state == DHCP_BOUND &&
           s.c.wake_ms == 600000 + 1800 * 1000LL,
           "the renewal ACK restarts the lease clock with its own times");

    /* No answer while renewing: REBINDING at T2, then expiry removes the address. */
    sim_bind(&s, 1000, 0, 0);
    sim_tick(&s, 500100);
    sim_tick(&s, s.c.wake_ms);
    expect(sent_type(&s.a) == DHCPREQUEST && !s.a.broadcast && s.c.state == DHCP_RENEWING,
           "renewal is repeated");
    while (s.c.state == DHCP_RENEWING && s.c.wake_ms < 875100)
        sim_tick(&s, s.c.wake_ms);
    expect(s.c.wake_ms == 875100, "the last renewal timer ends at T2");
    sim_tick(&s, 875100);
    expect(sent_type(&s.a) == DHCPREQUEST && s.a.broadcast && s.c.state == DHCP_REBINDING &&
           memcmp(s.a.buf + 12, ip15, 4) == 0, "at T2 the client rebinds by broadcast");
    {
        int ticks = 0;

        while (s.c.state == DHCP_REBINDING && ticks++ < 100) {
            long long when = s.c.wake_ms;

            sim_tick(&s, when);
            /* The last wait is cut short by the end of the lease. */
            if (s.c.state == DHCP_REBINDING)
                expect(s.a.send && s.a.broadcast &&
                       (s.c.wake_ms - when >= 60000 || s.c.wake_ms == 1000100),
                       "rebinding requests are at least 60 s apart");
        }
    }
    expect(s.now == 1000100 && s.c.state == DHCP_INIT && s.a.remove &&
           memcmp(s.a.removed.addr, ip15, 4) == 0 && !s.a.apply,
           "at the end of the lease the address is removed");
    sim_tick(&s, s.now);
    expect(sent_type(&s.a) == DHCPDISCOVER, "and discovery starts again");

    /* An ACK from another server while rebinding is accepted. */
    sim_bind(&s, 1000, 0, 0);
    sim_tick(&s, 500100);
    while (s.c.state == DHCP_RENEWING)
        sim_tick(&s, s.c.wake_ms);
    sim_reply(&s, &ack_b);
    expect(s.a.apply && s.a.remove && memcmp(s.a.removed.addr, ip15, 4) == 0 &&
           memcmp(s.c.lease.addr, ip16, 4) == 0 && s.c.state == DHCP_BOUND,
           "rebinding accepts any server; a new address replaces the old one");

    /* A NAK while renewing removes the address. */
    sim_bind(&s, 1000, 0, 0);
    sim_tick(&s, 500100);
    sim_reply(&s, &nak_a);
    expect(s.a.remove && s.c.state == DHCP_INIT && !s.c.have_lease,
           "a NAK while renewing removes the address and restarts");

    /* The server moves the address while renewing. */
    sim_bind(&s, 1000, 0, 0);
    sim_tick(&s, 500100);
    sim_reply(&s, &ack_a16);
    expect(s.a.remove && s.a.apply && memcmp(s.c.lease.addr, ip16, 4) == 0,
           "a renewal with another address replaces it");

    /* Server-supplied T1 and T2, used only when ordered. */
    sim_bind(&s, 1000, 100, 200);
    expect(s.c.lease.t1 == 100 && s.c.lease.t2 == 200 && s.c.wake_ms == 100 + 100000,
           "server T1 and T2 are used");
    sim_bind(&s, 1000, 300, 200);
    expect(s.c.lease.t1 == 500 && s.c.lease.t2 == 875, "T1 after T2 falls back to defaults");
    sim_bind(&s, 1000, 0, 2000);
    expect(s.c.lease.t1 == 500 && s.c.lease.t2 == 875, "T2 after the lease is ignored");

    /* A lease of less than 10 s is never set, and asking for another one gets slower. */
    {
        struct server_reply offer_9 = { DHCPOFFER, ip15, srv_a, 9, 0, 0, 24 };
        struct server_reply ack_1 = { DHCPACK, ip15, srv_a, 1, 0, 0, 24 };
        struct server_reply other_1 = { DHCPACK, ip16, srv_a, 1, 0, 0, 24 };
        int asked = 0;

        dhcp_start(&s.c, mac, 0x1234, 0);
        for (long long now = 0; now <= 600000; now = s.c.wake_ms) {
            sim_tick(&s, now);
            asked += s.a.send;
            sim_reply(&s, &offer_9);
            if (s.a.too_short != 9 || s.a.send || s.c.have_lease)
                asked = -1000;
        }
        expect(asked >= 5 && asked <= 15, "an offer of 9 s is ignored, 15 times in 10 minutes at most");

        dhcp_start(&s.c, mac, 0x1234, 0);
        sim_tick(&s, 0);
        sim_reply(&s, &offer_a);
        s.now = 100;
        sim_reply(&s, &ack_1);
        expect(s.a.too_short == 1 && !s.a.apply && !s.c.have_lease && s.c.state == DHCP_INIT &&
               s.c.wake_ms == 100 + 4000, "a lease of 1 s after a good offer is not set");

        /* The server makes the lease that is set shorter: it ends before the new time is over. */
        sim_bind(&s, 1000, 0, 0);
        sim_tick(&s, 500100);
        sim_reply(&s, &ack_1);
        expect(s.a.remove && !s.a.apply && !s.a.send && !s.c.have_lease &&
               s.c.wake_ms == 500100 + 4000, "a renewal for 1 s removes the address at once");
        sim_bind(&s, 1000, 0, 0);
        sim_tick(&s, 500100);
        sim_reply(&s, &other_1);
        expect(s.a.remove && !s.c.have_lease, "and so does one with another address");
    }
    /* No answer any more: the address is there until the end of the lease and not longer. */
    sim_bind(&s, 10, 0, 0);
    while (s.c.wake_ms < 100 + 10000)
        sim_tick(&s, s.c.wake_ms);
    sim_tick(&s, 100 + 9999);
    expect(!s.a.remove && s.c.have_lease && s.c.wake_ms == 100 + 10000,
           "a lease of 10 s holds for 9.999 s");
    sim_tick(&s, 100 + 10000);
    expect(s.a.remove && !s.c.have_lease, "and ends after 10 s");
    /* Two requests of a renewed lease are at least 5 s apart. */
    sim_bind(&s, 10, 1, 2);
    expect(s.c.lease.lease == 10 && s.c.lease.t1 == 5 && s.c.lease.t2 == 8,
           "T1 of 1 s falls back to the defaults");
    sim_bind(&s, 3600, 4, 0);
    expect(s.c.lease.lease == 3600 && s.c.lease.t1 == 1800, "so does T1 of 4 s alone");
    sim_bind(&s, 3600, 4, 6);
    expect(s.c.lease.t1 == 1800 && s.c.lease.t2 == 3150, "and T1 of 4 s with a good T2");
    sim_bind(&s, 10, 5, 6);
    expect(s.c.lease.lease == 10 && s.c.lease.t1 == 5 && s.c.lease.t2 == 6,
           "10 s and 5 s are used as they are");

    /* An infinite lease is never renewed. */
    sim_bind(&s, DHCP_INFINITE, 0, 0);
    expect(s.c.state == DHCP_BOUND && s.c.wake_ms == 0x7fffffffffffffffLL,
           "an infinite lease sets no timer");
    sim_tick(&s, 1000000000LL);
    expect(!s.a.send && s.c.state == DHCP_BOUND, "and is never renewed");

    /* A lease without a mask gets the class default; mask 0 and lease 0 are refused. */
    {
        struct server_reply nomask = { DHCPOFFER, ip15, srv_a, 60, 0, 0, 0 };
        struct server_reply nolease = { DHCPOFFER, ip15, srv_a, 0, 0, 0, 24 };
        static const uint8_t mcast[4] = { 224, 0, 0, 1 };
        struct server_reply multicast = { DHCPOFFER, mcast, srv_a, 60, 0, 0, 24 };

        dhcp_start(&s.c, mac, 0x1234, 0);
        sim_tick(&s, 0);
        sim_reply(&s, &nolease);
        expect(s.c.state == DHCP_SELECTING, "an offer without a lease time is ignored");
        sim_reply(&s, &multicast);
        expect(s.c.state == DHCP_SELECTING, "an offer of a multicast address is ignored");
        sim_reply(&s, &nomask);
        expect(s.c.state == DHCP_REQUESTING && s.c.offer.prefix == 8,
               "an offer without a mask uses the class default (10/8)");
    }
}

static void sim_link(struct sim *s, long long now, int up)
{
    s->now = now;
    dhcp_link(&s->c, now, up, &s->a);
}

/* The link is lost and comes back (RFC 2131 §3.2, slopnet-003). */
static void test_dhcp_link(void)
{
    static struct sim s;
    struct server_reply offer_b = { DHCPOFFER, ip16, srv_b, 3600, 0, 0, 24 };
    struct server_reply ack_a = { DHCPACK, ip15, srv_a, 1000, 0, 0, 24 };
    struct server_reply ack_b = { DHCPACK, ip16, srv_b, 3600, 0, 0, 24 };
    struct server_reply nak_b = { DHCPNAK, NULL, srv_b, 0, 0, 0, 0 };
    const uint8_t *v;
    const long long never = 0x7fffffffffffffffLL;

    /* From the start without a link. */
    dhcp_start(&s.c, mac, 0x1234, 0);
    sim_link(&s, 0, 0);
    expect(s.c.wake_ms == never && !s.a.send, "without a link nothing is to be done");
    sim_link(&s, 130000, 1);
    expect(s.c.wake_ms == 130000 && !s.a.apply, "with the link the client starts at once");
    sim_tick(&s, 130000);
    expect(sent_type(&s.a) == DHCPDISCOVER && s.a.unconfigured, "with a DISCOVER");
    sim_link(&s, 130500, 0);
    sim_link(&s, 131000, 1);
    expect(s.c.wake_ms == 134000, "but not twice within 4 s");

    /* The lease still holds. */
    sim_bind(&s, 1000, 0, 0);
    sim_link(&s, 200000, 0);
    expect(s.c.have_lease && !s.a.remove && s.c.wake_ms == 1000100,
           "a lost link leaves the lease, until its end");
    sim_link(&s, 200000, 0);
    expect(!s.a.apply && s.c.wake_ms == 1000100, "to lose it twice changes nothing");
    sim_link(&s, 300000, 1);
    expect(s.a.apply && !s.a.send && s.c.wake_ms == 300000,
           "with the link the lease is set again");
    sim_tick(&s, 300000);
    expect(sent_type(&s.a) == DHCPREQUEST && s.a.broadcast && s.a.unconfigured &&
           s.c.state == DHCP_REBOOTING && memcmp(s.a.buf + 12, "\0\0\0\0", 4) == 0 &&
           (s.a.buf[10] & 0x80) != 0 && find_opt(s.a.buf, s.a.len, 54, &v) < 0 &&
           find_opt(s.a.buf, s.a.len, 50, &v) == 4 && memcmp(v, ip15, 4) == 0,
           "and a REQUEST for its address, without a server and ciaddr, is broadcast");
    sim_reply(&s, &ack_a);
    expect(s.a.apply && !s.a.remove && s.c.state == DHCP_BOUND &&
           s.c.wake_ms == 300000 + 500000, "an ACK confirms it, with new times");

    /* A NAK: the address goes and the client asks for another at once. */
    sim_link(&s, 310000, 0);
    sim_link(&s, 320000, 1);
    sim_tick(&s, 320000);
    sim_reply(&s, &nak_b);
    expect(s.a.remove && memcmp(s.a.removed.addr, ip15, 4) == 0 && !s.c.have_lease &&
           s.c.state == DHCP_INIT && s.c.wake_ms == 320000,
           "a NAK of any server ends the lease");
    sim_tick(&s, 320000);
    expect(sent_type(&s.a) == DHCPDISCOVER, "and a DISCOVER follows at once");

    /* No answer: a new start with the old address, until there is another lease. */
    sim_bind(&s, 1000, 0, 0);
    sim_link(&s, 10000, 0);
    sim_link(&s, 20000, 1);
    sim_tick(&s, 20000);
    expect(s.c.wake_ms == 24000, "an answer has 4 s");
    sim_tick(&s, 24000);
    expect(s.c.state == DHCP_INIT && s.c.have_lease && !s.a.remove && s.c.wake_ms == 24000,
           "without an answer the client starts over and keeps the address");
    sim_tick(&s, 24000);
    expect(sent_type(&s.a) == DHCPDISCOVER && s.a.unconfigured, "with a DISCOVER from 0.0.0.0");
    sim_reply(&s, &offer_b);
    sim_reply(&s, &nak_b);
    expect(s.c.have_lease && !s.a.remove && s.c.wake_ms == 28000,
           "a NAK for the offer leaves the old address");
    sim_tick(&s, 28000);
    sim_reply(&s, &offer_b);
    sim_reply(&s, &ack_b);
    expect(s.a.apply && s.a.remove && memcmp(s.a.removed.addr, ip15, 4) == 0 &&
           memcmp(s.c.lease.addr, ip16, 4) == 0, "a new lease replaces the old one");

    /* The lease ends without a link, or while the client looks for a server. */
    sim_bind(&s, 1000, 0, 0);
    sim_link(&s, 10000, 0);
    sim_tick(&s, 1000100);
    expect(s.a.remove && !s.a.send && s.c.wake_ms == never,
           "without a link the lease ends in time");
    sim_bind(&s, 1000, 0, 0);
    sim_link(&s, 10000, 0);
    sim_link(&s, 990000, 1);
    sim_tick(&s, 990000);
    sim_tick(&s, 994000);
    sim_tick(&s, 994000);
    sim_tick(&s, 998000);
    expect(sent_type(&s.a) == DHCPDISCOVER && s.c.wake_ms == 1000100,
           "the end of the lease comes before the next DISCOVER");
    sim_tick(&s, 1000100);
    expect(s.a.remove && !s.c.have_lease, "and takes the address away");

    /* While renewing. */
    sim_bind(&s, 1000, 0, 0);
    sim_tick(&s, 500100);
    sim_link(&s, 500200, 0);
    sim_link(&s, 500300, 1);
    expect(s.c.state == DHCP_INIT_REBOOT && s.c.wake_ms == 504100,
           "a link that comes back 0.2 s after a request waits for the rest of 4 s");
}

/* The packet from 0.0.0.0, against sums made by hand: the fields as 16-bit words. */
static void test_dhcp_packet(void)
{
    static uint8_t p[DHCP_PACKET_HEAD + DHCP_MAX_LEN];
    uint8_t zero[12] = { 0 };

    expect(dhcp_packet(p, sizeof p, (const uint8_t *)"\x12\x34\x56", 3) == 31 &&
           memcmp(p, "\x45\0\0\x1f\0\0\0\0\x40\x11", 10) == 0 &&
           memcmp(p + 12, "\0\0\0\0\xff\xff\xff\xff", 8) == 0 &&
           memcmp(p + 20, "\0\x44\0\x43\0\x0b", 6) == 0 &&
           memcmp(p + 28, "\x12\x34\x56", 3) == 0, "the headers of a packet");
    /* 4500 + 001f + 4011 = 8530, and ffff twice adds nothing; its complement. */
    expect(p[10] == 0x7a && p[11] == 0xcf, "the checksum of the IPv4 header");
    /* 0011 + 000b (the pseudo header) + 0044 + 0043 + 000b + 1234 + 5600 = 68e2. */
    expect(p[26] == 0x97 && p[27] == 0x1d, "the UDP checksum");
    expect(dhcp_packet(p, sizeof p, zero, 0) == 28, "an empty message");
    expect(dhcp_packet(p, 30, zero, 3) == 0 && dhcp_packet(p, 27, zero, 0) == 0 &&
           dhcp_packet(p, sizeof p, p, DHCP_MAX_LEN + 1) == 0, "what does not fit is refused");
}

/* ----------------------------------------------------------------- fuzz */

static uint64_t rng = 0x9e3779b97f4a7c15ULL;

static uint64_t next_rand(void)
{
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return rng;
}

static size_t below(size_t n)
{
    return n == 0 ? 0 : (size_t)(next_rand() % n);
}

/* Mutate seed into out (capacity cap); returns the new length. */
static size_t mutate(const uint8_t *seed, size_t len, uint8_t *out, size_t cap)
{
    size_t n = len < cap ? len : cap;
    int kind = (int)below(7);

    memcpy(out, seed, n);
    switch (kind) {
    case 0: /* random bytes */
        n = below(cap < 700 ? cap : 700);
        for (size_t i = 0; i < n; i++)
            out[i] = (uint8_t)next_rand();
        break;
    case 1: /* flip a few bytes */
        for (int k = 1 + (int)below(8); k > 0 && n > 0; k--) {
            /* Two statements: C leaves the order of two draws in one expression
             * unspecified. The value is drawn first, as GCC did before, so the
             * inputs and the counts they give stay the same. */
            uint8_t flip = (uint8_t)(1 + below(255));

            out[below(n)] ^= flip;
        }
        break;
    case 2: /* cut */
        n = below(n + 1);
        break;
    case 3: /* extend with random bytes, up to oversized */
        while (n < cap && below(64) != 0) {
            size_t more = below(cap - n < 4096 ? cap - n : 4096) + 1;

            for (size_t i = 0; i < more && n < cap; i++)
                out[n++] = (uint8_t)next_rand();
        }
        break;
    case 4: /* compression-pointer-like pairs anywhere */
        for (int k = 1 + (int)below(4); k > 1 && n > 1; k--) {
            size_t at = below(n - 1);

            out[at] = (uint8_t)(0xc0 | below(4));
            out[at + 1] = (uint8_t)next_rand();
        }
        break;
    case 5: /* overwrite a 16- or 32-bit field with an extreme value */
        if (n >= 4) {
            static const uint32_t extremes[] = { 0, 1, 3, 4, 0xff, 0xffff, 0x7fffffff,
                                                 0xffffffff, 16, 15, 17, 512, 576 };
            uint32_t v = extremes[below(sizeof extremes / sizeof extremes[0])];
            size_t at = below(n - 3);

            if (below(2))
                memcpy(out + at, &v, 4);
            else
                memcpy(out + at, &v, 2);
        }
        break;
    default: /* splice the seed's tail onto itself */
        if (n > 2) {
            size_t from = below(n);
            size_t to = below(n);
            size_t count = n - (from > to ? from : to);

            memmove(out + to, out + from, count);
        }
        break;
    }
    return n;
}

static int fuzz_nl_cb(const struct nlmsg *msg, void *ctx)
{
    struct slop_cursor body = msg->body;
    struct nlattr attr;
    uint8_t head[16];
    int ret;

    (void)ctx;
    slop_cur_bytes(&body, head, sizeof head);
    while ((ret = nl_attr_next(&body, &attr)) == 1) {
        uint8_t v[8];

        slop_cur_bytes(&attr.value, v, attr.value.len < sizeof v ? attr.value.len : sizeof v);
    }
    return ret < 0 ? -EBADMSG : 0;
}

/* What must hold after every step of the client, whatever the server says. */
static const char *client_fault(const struct dhcp_client *c)
{
    if (!c->have_lease)
        return NULL;
    if (c->lease.prefix < 1 || c->lease.prefix > 32)
        return "the client keeps a lease with a bad prefix";
    if (c->lease.lease < DHCP_MIN_LEASE)
        return "the client keeps a lease that is too short";
    if (c->lease.t1 < 5 || c->lease.t2 < c->lease.t1 || c->lease.lease < c->lease.t2)
        return "the client keeps a lease with times out of order or below 5 s";
    if (c->lease.lease != DHCP_INFINITE &&
        c->wake_ms > c->bound_ms + (long long)c->lease.lease * 1000LL)
        return "the client sleeps longer than its lease";
    return NULL;
}

static void fuzz(long count)
{
    static uint8_t space[70001];
    static struct msg seed;
    static struct dhcp_msg d;
    static struct sim s;
    long bad_nl = 0;
    long bad_dhcp = 0;

    for (long i = 0; i < count; i++) {
        uint8_t *buf = space + (i & 1); /* every other input starts at an odd address */
        size_t cap = sizeof space - 1;
        size_t len;
        int ret;

        nl_dump(&seed);
        len = mutate(seed.b, seed.len, buf, cap < 40000 ? cap : 40000);
        ret = nl_parse(buf, len, 9, 1234, fuzz_nl_cb, NULL);
        if (ret > 1 || ret < -4095) {
            expect(0, "nl_parse returns 1, 0 or a negative errno");
            break;
        }
        bad_nl += ret < 0;
        checks++;
        {
            struct link_watch watch = { 2, 0, 1 };

            ret = nl_parse_events(buf, len, net_link_event, &watch);
            if ((ret != 0 && ret != -EBADMSG) || (!watch.up && !watch.was_down)) {
                expect(0, "nl_parse_events returns 0 or -EBADMSG and a sensible link");
                break;
            }
        }
    }
    {
        struct server_reply r = { DHCPACK, ip15, srv_a, 3600, 1000, 2000, 24 };

        dhcp_reply(&seed, 0x1234, &r);
    }
    for (long i = 0; i < count; i++) {
        uint8_t *buf = space + (i & 1);
        size_t len = mutate(seed.b, seed.len, buf, 2048);
        enum dhcp_parse_result pr = dhcp_parse(buf, len, 0x1234, mac, &d);

        if ((int)pr < DHCP_OK || pr > DHCP_BAD || d.ndns > DHCP_MAX_DNS || d.prefix > 32) {
            expect(0, "dhcp_parse returns a defined result with bounded fields");
            break;
        }
        bad_dhcp += pr == DHCP_BAD;
        checks++;
        /* A confirmation after the link came back. */
        sim_bind(&s, 1000, 0, 0);
        sim_link(&s, 200, 0);
        sim_link(&s, 5000, 1);
        sim_tick(&s, 5000);
        dhcp_receive(&s.c, s.now, buf, len, &s.a);
        if (client_fault(&s.c) != NULL) {
            expect(0, client_fault(&s.c));
            break;
        }
        /* Feed the same bytes to the client in each state that reads messages. */
        sim_bind(&s, 1000, 0, 0);
        dhcp_receive(&s.c, s.now, buf, len, &s.a);
        dhcp_start(&s.c, mac, 0x1234, 0);
        sim_tick(&s, 0);
        dhcp_receive(&s.c, 1, buf, len, &s.a);
        if (s.c.state == DHCP_REQUESTING)
            dhcp_receive(&s.c, 2, buf, len, &s.a);
        if (s.c.have_lease && (s.c.lease.prefix < 1 || s.c.lease.prefix > 32)) {
            expect(0, "a lease from fuzzed input has a valid prefix");
            break;
        }
    }
    (void)printf("%s: fuzz: %ld inputs per parser (netlink %ld rejected, DHCP %ld bad)\n",
                 NAME, count, bad_nl, bad_dhcp);
}

/* One of a list of values, or any other. */
static uint32_t some_seconds(void)
{
    static const uint32_t values[] = { 0, 1, 2, 4, 5, 9, 10, 11, 60, 3600, 0x7fffffff,
                                       DHCP_INFINITE - 1, DHCP_INFINITE };
    size_t i = below(sizeof values / sizeof values[0] + 1);

    return i < sizeof values / sizeof values[0] ? values[i] : (uint32_t)next_rand();
}

/* A server that answers, or not, with any type, address, mask and times. */
static void fuzz_client(long count)
{
    static const uint8_t types[] = { DHCPOFFER, DHCPOFFER, DHCPACK, DHCPACK, DHCPACK, DHCPNAK };
    static struct sim s;

    for (long i = 0; i < count; i++) {
        long long bound = -1; /* when a lease was acknowledged, if the link stayed since */
        long long sent = -1;  /* the last message */
        int back = 0;         /* the link came back, and nothing was sent since */
        const char *fault = NULL;

        dhcp_start(&s.c, mac, 0x1234, 0);
        s.now = 0;
        for (int step = 0; step < 60 && fault == NULL; step++) {
            if (below(8) == 0) {
                s.now += (long long)below(3000);
                sim_link(&s, s.now, !s.c.link);
                bound = -1;
                back = s.c.link;
            } else if (below(2) == 0) {
                struct server_reply r = { types[below(sizeof types)],
                                          below(4) ? ip15 : ip16, below(4) ? srv_a : srv_b,
                                          some_seconds(), some_seconds(), some_seconds(),
                                          (int)below(33) };

                s.now += (long long)below(3000);
                sim_reply(&s, &r);
                if (s.a.apply)
                    bound = s.now;
                if (s.a.send)
                    sent = s.now;
            } else if (s.c.wake_ms != 0x7fffffffffffffffLL) {
                sim_tick(&s, s.c.wake_ms > s.now ? s.c.wake_ms : s.now);
                if (s.a.send && bound >= 0 && s.now - bound < 5000)
                    fault = "the client asks again within 5 s of a lease";
                if (s.a.send && back && sent >= 0 && s.now - sent < 4000)
                    fault = "the client asks within 4 s because of the link";
                if (s.a.send && !s.c.link)
                    fault = "the client sends without a link";
                if (s.a.send)
                    sent = s.now;
                if (s.a.send || s.a.remove)
                    back = 0; /* the end of a lease is a reason of its own to ask */
            }
            if (fault == NULL)
                fault = client_fault(&s.c);
        }
        checks++;
        if (fault != NULL) {
            expect(0, fault);
            break;
        }
    }
}

/* -------------------------------------------------------------- resolv.conf */

/* The directory the resolv.conf writer syncs after its rename (D-086). */
static void test_resolv_dir(void)
{
    static const struct {
        const char *path;
        const char *dir;
    } cases[] = {
        { "/etc/resolv.conf", "/etc" },
        { "resolv.conf", "." },
        { "/resolv.conf", "/" },
        { "a/b/resolv.conf", "a/b" },
        { "./resolv.conf", "." },
        { "/etc//resolv.conf", "/etc/" },
    };
    char dir[16];
    char path[64];
    char what[96];

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        (void)memset(dir, 'x', sizeof dir);
        (void)snprintf(what, sizeof what, "the directory of %s is %s", cases[i].path,
                       cases[i].dir);
        expect(net_resolv_dir(cases[i].path, dir, sizeof dir) == 0 &&
               strcmp(dir, cases[i].dir) == 0, what);
    }
    /* 15 characters and the NUL fill the buffer exactly; one more does not fit. */
    (void)memset(path, 'd', sizeof path);
    path[15] = '/';
    (void)memcpy(path + 16, "resolv.conf", sizeof "resolv.conf");
    expect(net_resolv_dir(path, dir, sizeof dir) == 0 && strlen(dir) == 15 &&
           dir[0] == 'd' && dir[14] == 'd', "a directory name that just fits");
    path[15] = 'd';
    path[16] = '/';
    (void)memcpy(path + 17, "resolv.conf", sizeof "resolv.conf");
    (void)memset(dir, 'x', sizeof dir);
    expect(net_resolv_dir(path, dir, sizeof dir) == -ENAMETOOLONG,
           "a directory name one byte too long is ENAMETOOLONG");
    expect(dir[0] == 'x', "nothing is written for a name that does not fit");
}

#define USAGE "usage: %s unit | fuzz COUNT | write-resolv PATH [ADDR...] | " \
    "config-nameservers DIR\n"
#define WRITE_MAX_ADDRS 16

/* Print the nameservers read from a configuration directory; tests/slopnet/test_slopnet.py
 * checks the configured fallback that `slopnet dhcp` restores on lease end or stop. */
static int config_nameservers(int argc, char **argv)
{
    struct slop_addr ns[DHCP_MAX_DNS];
    char text[INET6_ADDRSTRLEN];
    int count;

    if (argc != 3) {
        (void)fprintf(stderr, USAGE, argv[0]);
        return 2;
    }
    count = net_config_nameservers_dir(argv[2], ns, DHCP_MAX_DNS);
    if (count < 0)
        return 1;
    for (int i = 0; i < count; i++)
        (void)printf("%s\n", net_addr_text(&ns[i], text));
    return 0;
}

/* Replace PATH through slopnet's resolv.conf writer; more addresses than slopnet
 * ever has are allowed so the writer's own size limit can be reached. */
static int write_resolv(int argc, char **argv)
{
    struct slop_addr ns[WRITE_MAX_ADDRS];
    int count = argc - 3;
    int ret;

    if (count > WRITE_MAX_ADDRS) {
        (void)fprintf(stderr, USAGE, argv[0]);
        return 2;
    }
    for (int i = 0; i < count; i++) {
        if (net_parse_addr(argv[3 + i], &ns[i]) < 0) {
            (void)fprintf(stderr, "%s: bad address '%s'\n", NAME, argv[3 + i]);
            return 2;
        }
    }
    ret = net_write_resolv_file(argv[2], ns, count);
    if (ret < 0) {
        (void)fprintf(stderr, "%s: write %s: %s\n", NAME, argv[2], strerror(-ret));
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "write-resolv") == 0)
        return write_resolv(argc, argv);
    if (argc >= 3 && strcmp(argv[1], "config-nameservers") == 0)
        return config_nameservers(argc, argv);
    if (argc == 2 && strcmp(argv[1], "unit") == 0) {
        test_netlink();
        test_dhcp_messages();
        test_dhcp_client();
        test_dhcp_link();
        test_dhcp_packet();
        test_link_events();
        test_resolv_dir();
    } else if (argc == 3 && strcmp(argv[1], "fuzz") == 0) {
        long count = 0;
        const char *d = argv[2];

        for (; *d >= '0' && *d <= '9' && count <= 10000000; d++)
            count = count * 10 + (*d - '0');
        if (*d != '\0' || d == argv[2] || count < 1 || count > 10000000) {
            (void)fprintf(stderr, USAGE, argv[0]);
            return 2;
        }
        fuzz(count);
        fuzz_client(count);
    } else {
        (void)fprintf(stderr, USAGE, argv[0]);
        return 2;
    }
    if (failures != 0) {
        (void)printf("%s: FAIL (%d of %d checks)\n", NAME, failures, checks);
        return 1;
    }
    (void)printf("%s: PASS (%d checks)\n", NAME, checks);
    return 0;
}
