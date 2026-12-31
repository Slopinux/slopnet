#ifndef SLOPNET_H
#define SLOPNET_H

/* Shared declarations of the slopnet commands (Stage 9). Exit codes follow SSI. */

#include <netinet/in.h>
#include <slopresolv.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define NET_OK    0
#define NET_FAIL  1
#define NET_USAGE 2

/* Addresses are sloplibc's struct slop_addr (family and 16 bytes). */

void net_error(const char *format, ...) __attribute__((format(printf, 1, 2)));
int net_usage(const char *usage);
/* Flush stdout; on a write error print it and return NET_FAIL, else NET_OK. */
int net_flush_stdout(void);

/* Parse "ADDR" (prefix -1) or "ADDR/LEN" ("default" is 0.0.0.0/0). 0 or -1. */
int net_parse_prefix(const char *text, struct slop_addr *addr, int *prefix);
int net_parse_addr(const char *text, struct slop_addr *addr);
size_t net_addr_len(int family);
/* Text form of an address into a buffer of at least 46 bytes. */
const char *net_addr_text(const struct slop_addr *addr, char *buf);
/* Decimal parser for counts and timeouts; rejects signs, junk and overflow. */
int net_parse_uint(const char *text, unsigned long max, unsigned long *value);
/*
 * Turn a command-line host into one address with slop_resolve(): a numeric address,
 * else the first address from /etc/hosts, else from DNS (IPv4 first; lookup.c).
 * Prints an error and returns -1 if there is none.
 */
int net_resolve_one(const char *host, struct slop_addr *addr);
/* A socket address for addr and port; returns its length. */
socklen_t net_sockaddr(const struct slop_addr *addr, unsigned int port,
                       struct sockaddr_storage *out);
/* Interface index by name; prints an error and returns 0 if there is none. */
unsigned int net_ifindex(const char *name);
/* Copy a kernel-supplied name, replacing anything but printable ASCII with '?'. */
void net_clean_name(const uint8_t *in, size_t len, char *out, size_t size);
/* The Internet checksum (RFC 1071), to be stored with its high byte first. */
uint16_t net_checksum(const uint8_t *data, size_t len);

/* Operations shared by the commands, the boot configuration and DHCP. Each returns
 * 0 or a negative errno and prints nothing. */
int net_link_set_up(unsigned int index, int up);
/* The link-layer address of an interface: its length, or a negative errno. */
int net_link_mac(unsigned int index, uint8_t *mac, size_t size);
/* 1 if an interface is up and has a carrier, 0 if not, or a negative errno. */
int net_link_ready(unsigned int index);
/* `protocol` marks a new address with who has set it, as in a route (RTPROT_*, slopnet-004). */
int net_addr_change(int add, const struct slop_addr *addr, int prefix, unsigned int index,
                    int protocol);
/* What to do with an address that has one of slopnet's marks: nothing, remove it, or make it one of
 * `slopnet up`, because DHCP has left the same address that is now in a file. */
enum { NET_ADDR_KEEP, NET_ADDR_REMOVE, NET_ADDR_TAKE };
typedef int (*net_stale_addr_fn)(const void *ctx, unsigned int index,
                                 const struct slop_addr *addr, int prefix, int protocol);
/* Do that with all addresses. The kernel removes the routes of a removed one with it. */
int net_addr_clean(net_stale_addr_fn stale, const void *ctx);
/* The same for default routes without a metric of our own. */
typedef int (*net_stale_route_fn)(const void *ctx, unsigned int index,
                                  const struct slop_addr *gateway, int protocol);
int net_route_clean(net_stale_route_fn stale, const void *ctx);
/* A route is removed only if it has this protocol, or with RTPROT_UNSPEC any. */
int net_route_change(int add, const struct slop_addr *dst, int dst_len,
                     const struct slop_addr *gateway, unsigned int index,
                     unsigned int metric, int protocol);
/* Make `gateway` the IPv4 default route of `slopnet dhcp` (proto dhcp). It replaces an
 * older one of the same interface, and may be outside the subnet. -EEXIST if somebody
 * else has set one, also through the same router. */
int net_dhcp_route_set(const struct slop_addr *gateway, unsigned int index);

#define NET_RESOLV_CONF "/etc/resolv.conf"
/* Replace the resolv.conf file `path` with these nameservers: PATH.slopnet is
 * created with mode 0644 whatever the umask, written, synced and renamed over it, so
 * a reader never sees a half-written file, and then the directory is synced. If the
 * file is exactly that already, nothing is written. 0 or a
 * negative errno (resolvfile.c). An error from the directory sync comes after the
 * rename: the new file is then in place but might not survive a crash. */
int net_write_resolv_file(const char *path, const struct slop_addr *ns, int count);
/* The directory that holds `path`, into dir: the part before the last slash, "/" for
 * a file in the root, "." for a name without a slash. 0, or -ENAMETOOLONG if it does
 * not fit in `size` bytes (it is never cut short). */
int net_resolv_dir(const char *path, char *dir, size_t size);
/* The same for /etc/resolv.conf. */
int net_write_resolv(const struct slop_addr *ns, int count);
/* The one interface configured with method = dhcp: 1 found, 0 none, -1 error. */
int net_config_dhcp_iface(char *name, size_t size);
/* The nameservers in /etc/slop/slopnet: at most max copied to ns, their count
 * returned (0 if none), or -1 on an error (configuration errors are printed). */
int net_config_nameservers(struct slop_addr *ns, int max);
/* The same reading directory `dir` (used by tests). */
int net_config_nameservers_dir(const char *dir, struct slop_addr *ns, int max);

int cmd_link(int argc, char **argv);
int cmd_addr(int argc, char **argv);
int cmd_route(int argc, char **argv);
int cmd_ping(int argc, char **argv);
int cmd_connect(int argc, char **argv);
int cmd_up(int argc, char **argv);
int cmd_lookup(int argc, char **argv);
int cmd_check(int argc, char **argv);
int cmd_dhcp(int argc, char **argv);

#endif
