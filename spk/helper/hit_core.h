/*
 * Parts of the hit counter without system access, see hit_selftest.c.
 */
#ifndef AUTOBAN_HIT_CORE_H
#define AUTOBAN_HIT_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "net_rules.h"

/* Bytes of a packet that hit_parse needs at most: IPv4 header with options + TCP. */
#define HIT_SNAP 80

struct hit_syn {
    struct net src; /* as a single address */
    unsigned char dst[16];
    uint16_t sport;
    uint16_t dport;
};

/* A new TCP connection (SYN without ACK) starting at the IP header. 0 = ok, -1 = something else. */
int hit_parse(const unsigned char *p, size_t len, int v6, struct hit_syn *out);

/* Recognises repeated packets of the same attempt. All zero is the empty state. */
#define HIT_SLOTS 4096
#define HIT_REPEAT_S 120
struct hit_seen {
    uint64_t key[HIT_SLOTS];
    long long when[HIT_SLOTS];
};
int hit_is_new(struct hit_seen *seen, const struct hit_syn *s, long long now);

/* Fast lookup in a list that net_sort_unique has sorted. */
struct hit_index {
    const struct net_list *l;
    unsigned char used[2][129]; /* prefix lengths that occur, IPv4 and IPv6 */
};
void hit_index_build(struct hit_index *x, const struct net_list *l);
/* 1 if a network covers the address and has not expired at "now". */
int hit_index_match(const struct hit_index *x, const struct net *a, long long now);

/*
 * Takes the ports of the DSM interface out of "web", conf is the main nginx config.
 * With an own domain for DSM the interface also answers on 80 and 443, but it shares
 * them with the websites. So only ports where it is the default server count.
 */
void hit_dsm_ports(FILE *conf, unsigned char web[65536]);

enum hit_group { HIT_WEB_OPEN, HIT_WEB_DENIED, HIT_OTHER, HIT_GROUPS };

struct hit_sums {
    long long hour; /* Unix time of the full hour */
    long n[HIT_GROUPS];
};

/* The text always has the same length, so that it can be overwritten in place. */
#define HIT_LIVE_MAX 160
int hit_live_format(const struct hit_sums *s, char *dst, size_t len);
int hit_live_parse(const char *text, struct hit_sums *s);

#endif
