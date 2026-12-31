/*
 * Converts AutoBlockIP rows into networks that nginx understands.
 * Pure functions without system access, see net_rules_selftest.c.
 *
 * Row formats of DSM 6 and 7:
 *   Type 0: IP is one address, Meta is ignored
 *   Type 2: IP is the first and Meta the last address of a range
 *   Type 3: IP is a network, Meta its netmask (IPv4) or prefix length (IPv6)
 * Any other type is unknown and therefore rejected.
 */
#ifndef AUTOBAN_NET_RULES_H
#define AUTOBAN_NET_RULES_H

#include <stddef.h>

struct net {
    unsigned char a[16]; /* IPv4 uses the first four bytes */
    unsigned char v6;
    unsigned char bits;
};

struct net_rule {
    struct net n;
    unsigned char own;  /* 1 = keep first when the list has to be shortened */
    unsigned int count; /* entries of the block list behind this rule */
    long long expire;   /* 0 = never */
};

struct net_list {
    struct net_rule *v;
    size_t n;
    size_t cap;
};

/* All functions return 0 on success and -1 on bad input or lack of memory. */
int net_parse(const char *text, struct net *out);      /* address or address/bits */
int net_format(const struct net *n, char *dst, size_t len);
int net_add(struct net_list *l, const struct net *n, long long expire);
int net_add_row(struct net_list *l, int type, const char *ip, const char *meta, long long expire);
int net_cmp(const struct net *a, const struct net *b);
int net_covers(const struct net *outer, const struct net *n);
int net_contains(const struct net_list *l, const struct net *n);
void net_sort_unique(struct net_list *l);
/* Fewer rules for exactly the same addresses. The list must be sorted and stays sorted. */
void net_merge(struct net_list *l);
/* Copies the "keep" most useful rules of a merged list to dst, sorted. */
int net_pick(const struct net_list *l, size_t keep, struct net_list *dst);
/*
 * 1 if a network of "old" is no longer covered by "cur" although it has not
 * expired at "now", so somebody unblocked it. "cur" must be merged.
 */
int net_unblocked(const struct net_list *old, const struct net_list *cur, long long now);
void net_free(struct net_list *l);

#endif
