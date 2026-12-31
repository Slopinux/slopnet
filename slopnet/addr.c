/*
 * slopnet addr: list, add and delete interface addresses (Stage 9 #3).
 *
 * Output, one line per address:
 *   IFACE inet|inet6 ADDR/LEN scope=global|link|host|site|N
 */

#include <errno.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#include "netlink.h"
#include "slopnet.h"

#define ADDR_USAGE "addr [show [IFACE]] | addr add|del ADDR/LEN dev IFACE"

struct addr_show {
    unsigned int only;
};

static const char *scope_name(uint8_t scope, char *buf)
{
    switch (scope) {
    case RT_SCOPE_UNIVERSE: return "global";
    case 200: return "site";
    case RT_SCOPE_LINK: return "link";
    case RT_SCOPE_HOST: return "host";
    default:
        (void)snprintf(buf, 8, "%u", scope);
        return buf;
    }
}

/* An address of an interface, as the kernel reports it. */
struct address {
    unsigned int index;
    int prefix;
    uint8_t scope;
    uint8_t protocol; /* who has set it */
    struct slop_addr addr;
};

/* 1 with the address in a, 0 for any other message, -EBADMSG if it is malformed. */
static int read_address(const struct nlmsg *msg, struct address *a)
{
    struct slop_cursor body = msg->body;
    struct ifaddrmsg info;
    struct nlattr attr;
    struct slop_addr local;
    struct slop_addr address;
    int have_local = 0;
    int have_address = 0;
    int ret;

    if (msg->type != RTM_NEWADDR)
        return 0;
    slop_cur_bytes(&body, &info, sizeof info);
    if (body.failed)
        return -EBADMSG;
    if (info.ifa_family != AF_INET && info.ifa_family != AF_INET6)
        return 0;
    memset(a, 0, sizeof *a);
    memset(&local, 0, sizeof local);
    memset(&address, 0, sizeof address);
    local.family = address.family = info.ifa_family;
    while ((ret = nl_attr_next(&body, &attr)) == 1) {
        if (attr.type == IFA_PROTO && attr.value.len == 1)
            slop_cur_bytes(&attr.value, &a->protocol, 1);
        if (attr.value.len != net_addr_len(info.ifa_family))
            continue;
        if (attr.type == IFA_LOCAL) {
            slop_cur_bytes(&attr.value, local.bytes, attr.value.len);
            have_local = 1;
        } else if (attr.type == IFA_ADDRESS) {
            slop_cur_bytes(&attr.value, address.bytes, attr.value.len);
            have_address = 1;
        }
    }
    if (ret < 0)
        return -EBADMSG;
    if (!have_local && !have_address)
        return 0;
    a->index = info.ifa_index;
    a->prefix = info.ifa_prefixlen;
    a->scope = info.ifa_scope;
    /* IFA_LOCAL is the interface's own address; IFA_ADDRESS is the peer on
     * point-to-point links, so the local one counts when both exist. */
    a->addr = have_local ? local : address;
    return 1;
}

static int show_one(const struct nlmsg *msg, void *ctx)
{
    struct addr_show *show = ctx;
    struct address a;
    char name[IF_NAMESIZE];
    char text[INET6_ADDRSTRLEN];
    char scope[8];
    int ret = read_address(msg, &a);

    if (ret <= 0)
        return ret;
    if (show->only != 0 && a.index != show->only)
        return 0;
    if (if_indextoname(a.index, name) == NULL)
        (void)snprintf(name, sizeof name, "if%u", a.index);
    (void)printf("%s %s %s/%d scope=%s\n", name, a.addr.family == AF_INET ? "inet" : "inet6",
                 net_addr_text(&a.addr, text), a.prefix, scope_name(a.scope, scope));
    return 0;
}

/* Ask for every address; fn sees each message. 0 or a negative errno. */
static int dump_addresses(nl_msg_fn fn, void *ctx)
{
    struct nl nl;
    struct nlreq req;
    struct ifaddrmsg info;
    int ret = nl_open(&nl);

    if (ret < 0)
        return ret;
    memset(&info, 0, sizeof info);
    info.ifa_family = AF_UNSPEC;
    nlreq_init(&req, RTM_GETADDR, NLM_F_DUMP);
    nlreq_put(&req, &info, sizeof info);
    ret = nl_talk(&nl, &req, fn, ctx);
    nl_close(&nl);
    return ret;
}

static int addr_show(const char *only)
{
    struct addr_show show = { 0 };
    int ret;

    if (only != NULL) {
        show.only = net_ifindex(only);
        if (show.only == 0)
            return NET_FAIL;
    }
    ret = dump_addresses(show_one, &show);
    if (ret < 0) {
        net_error("listing addresses: %s", strerror(-ret));
        return NET_FAIL;
    }
    if (net_flush_stdout() != NET_OK)
        return NET_FAIL;
    return NET_OK;
}

static int change(uint16_t type, uint16_t flags, const struct slop_addr *addr, int prefix,
                  unsigned int index, int protocol)
{
    uint8_t mark = (uint8_t)protocol;
    struct nl nl;
    struct nlreq req;
    struct ifaddrmsg info;
    size_t len = net_addr_len(addr->family);
    int ret = nl_open(&nl);

    if (ret < 0)
        return ret;
    memset(&info, 0, sizeof info);
    info.ifa_family = (uint8_t)addr->family;
    info.ifa_prefixlen = (uint8_t)prefix;
    info.ifa_index = index;
    nlreq_init(&req, type, (uint16_t)(NLM_F_ACK | flags));
    nlreq_put(&req, &info, sizeof info);
    nlreq_attr(&req, IFA_LOCAL, addr->bytes, len);
    nlreq_attr(&req, IFA_ADDRESS, addr->bytes, len);
    if (mark != RTPROT_UNSPEC)
        nlreq_attr(&req, IFA_PROTO, &mark, sizeof mark);
    ret = nl_talk(&nl, &req, NULL, NULL);
    nl_close(&nl);
    return ret;
}

int net_addr_change(int add, const struct slop_addr *addr, int prefix, unsigned int index,
                    int protocol)
{
    if (add)
        return change(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, addr, prefix, index, protocol);
    return change(RTM_DELADDR, 0, addr, prefix, index, RTPROT_UNSPEC);
}

struct addr_clean {
    net_stale_addr_fn stale;
    const void *ctx;
    int found; /* NET_ADDR_* */
    struct address first;
};

static int find_stale(const struct nlmsg *msg, void *ctx)
{
    struct addr_clean *clean = ctx;
    struct address a;
    int ret = read_address(msg, &a);

    if (ret <= 0)
        return ret;
    if (clean->found == NET_ADDR_KEEP && (a.protocol == RTPROT_STATIC || a.protocol == RTPROT_DHCP)) {
        clean->found = clean->stale(clean->ctx, a.index, &a.addr, a.prefix, a.protocol);
        clean->first = a;
    }
    return 0;
}

int net_addr_clean(net_stale_addr_fn stale, const void *ctx)
{
    struct addr_clean clean = { stale, ctx, NET_ADDR_KEEP, { 0 } };
    const struct address *a = &clean.first;
    int ret;

    /* One at a time: with an address the kernel may remove others of its subnet. */
    for (;;) {
        clean.found = NET_ADDR_KEEP;
        ret = dump_addresses(find_stale, &clean);
        if (ret < 0 || clean.found == NET_ADDR_KEEP)
            return ret;
        if (clean.found == NET_ADDR_TAKE) {
            /* The kernel changes the mark of the address that is there. Nothing else is lost. */
            ret = change(RTM_NEWADDR, NLM_F_REPLACE, &a->addr, a->prefix, a->index, RTPROT_STATIC);
            if (ret < 0)
                return ret;
            continue;
        }
        ret = net_addr_change(0, &a->addr, a->prefix, a->index, RTPROT_UNSPEC);
        if (ret < 0 && ret != -EADDRNOTAVAIL) /* somebody else was faster */
            return ret;
    }
}

int cmd_addr(int argc, char **argv)
{
    struct slop_addr addr;
    unsigned int index;
    int prefix;
    int add;
    int ret;

    if (argc == 1)
        return addr_show(NULL);
    if (strcmp(argv[1], "show") == 0) {
        if (argc > 3)
            return net_usage(ADDR_USAGE);
        return addr_show(argc == 3 ? argv[2] : NULL);
    }
    if (strcmp(argv[1], "add") == 0)
        add = 1;
    else if (strcmp(argv[1], "del") == 0)
        add = 0;
    else
        return net_usage(ADDR_USAGE);
    if (argc != 5 || strcmp(argv[3], "dev") != 0)
        return net_usage(ADDR_USAGE);
    if (net_parse_prefix(argv[2], &addr, &prefix) < 0 || prefix < 0 ||
        strcmp(argv[2], "default") == 0) {
        net_error("%s: expected ADDRESS/LENGTH", argv[2]);
        return NET_USAGE;
    }
    index = net_ifindex(argv[4]);
    if (index == 0)
        return NET_FAIL;
    ret = net_addr_change(add, &addr, prefix, index, RTPROT_UNSPEC);
    if (ret < 0) {
        net_error("%s %s on %s: %s", add ? "add" : "del", argv[2], argv[4], strerror(-ret));
        return NET_FAIL;
    }
    return NET_OK;
}
