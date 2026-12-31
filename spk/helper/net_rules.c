#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "addr.h"
#include "net_rules.h"

static int width(const struct net *n)
{
    return n->v6 ? 128 : 32;
}

/* Clears all bits after the prefix. */
static void clear_host(struct net *n)
{
    int i;
    for (i = 0; i < 16; i++) {
        int keep = n->bits - i * 8;
        if (keep <= 0)
            n->a[i] = 0;
        else if (keep < 8)
            n->a[i] &= (unsigned char)(0xff << (8 - keep));
    }
}

static int parse_host(const char *text, struct net *out)
{
    unsigned int g[8];
    int i;

    memset(out, 0, sizeof *out);
    if (text == NULL)
        return -1;
    if (strchr(text, ':') == NULL) {
        if (!addr_ipv4(text, out->a))
            return -1;
        out->bits = 32;
        return 0;
    }
    if (!addr_parse_v6(text, g))
        return -1;
    if (addr_mapped(g)) {
        out->a[0] = (unsigned char)(g[6] >> 8);
        out->a[1] = (unsigned char)(g[6] & 0xff);
        out->a[2] = (unsigned char)(g[7] >> 8);
        out->a[3] = (unsigned char)(g[7] & 0xff);
        out->bits = 32;
        return 0;
    }
    for (i = 0; i < 8; i++) {
        out->a[i * 2] = (unsigned char)(g[i] >> 8);
        out->a[i * 2 + 1] = (unsigned char)(g[i] & 0xff);
    }
    out->v6 = 1;
    out->bits = 128;
    return 0;
}

/* Plain decimal number without sign or spaces. */
static int parse_bits(const char *s, int max)
{
    int v = 0;
    int digits = 0;
    if (s == NULL)
        return -1;
    for (; *s >= '0' && *s <= '9'; s++) {
        v = v * 10 + (*s - '0');
        if (++digits > 3)
            return -1;
    }
    return *s == '\0' && digits > 0 && v <= max ? v : -1;
}

/* Prefix length of a netmask, -1 if the mask has gaps. */
static int mask_bits(const char *s)
{
    unsigned char o[4];
    unsigned long m;
    int bits = 0;
    if (!addr_ipv4(s, o))
        return -1;
    m = ((unsigned long)o[0] << 24) | ((unsigned long)o[1] << 16) | ((unsigned long)o[2] << 8) | o[3];
    while (bits < 32 && (m & (0x80000000UL >> bits)))
        bits++;
    if (bits < 32 && (m & (0xffffffffUL >> bits)))
        return -1;
    return bits;
}

int net_parse(const char *text, struct net *out)
{
    char host[64];
    const char *slash;
    int bits;

    if (text == NULL)
        return -1;
    slash = strchr(text, '/');
    if (slash == NULL)
        return parse_host(text, out);
    if ((size_t)(slash - text) >= sizeof host)
        return -1;
    memcpy(host, text, (size_t)(slash - text));
    host[slash - text] = '\0';
    if (parse_host(host, out) != 0)
        return -1;
    bits = parse_bits(slash + 1, width(out));
    if (bits < 0)
        return -1;
    out->bits = (unsigned char)bits;
    clear_host(out);
    return 0;
}

int net_format(const struct net *n, char *dst, size_t len)
{
    char ip[64];
    int wrote;
    if (n->v6) {
        unsigned int g[8];
        int i;
        for (i = 0; i < 8; i++)
            g[i] = ((unsigned int)n->a[i * 2] << 8) | n->a[i * 2 + 1];
        addr_compress(g, ip, sizeof ip);
    } else {
        addr_v4_text(n->a, ip, sizeof ip);
    }
    if (n->bits == width(n))
        wrote = snprintf(dst, len, "%s", ip);
    else
        wrote = snprintf(dst, len, "%s/%d", ip, n->bits);
    return wrote > 0 && (size_t)wrote < len ? 0 : -1;
}

int net_add(struct net_list *l, const struct net *n, long long expire)
{
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 1024;
        struct net_rule *v = realloc(l->v, cap * sizeof *v);
        if (v == NULL)
            return -1;
        l->v = v;
        l->cap = cap;
    }
    l->v[l->n].n = *n;
    l->v[l->n].own = 0;
    l->v[l->n].count = 1;
    l->v[l->n].expire = expire;
    l->n++;
    return 0;
}

/* Last address of the network that starts at n. */
static void last_addr(const struct net *n, unsigned char out[16])
{
    int bytes = width(n) / 8;
    int i;
    memcpy(out, n->a, 16);
    for (i = 0; i < bytes; i++) {
        int keep = n->bits - i * 8;
        if (keep <= 0)
            out[i] = 0xff;
        else if (keep < 8)
            out[i] |= (unsigned char)(0xff >> keep);
    }
}

/* Splits first..last into the smallest set of networks. */
static int add_range(struct net_list *l, const struct net *first, const struct net *last, long long expire)
{
    struct net cur = *first;
    int w = width(first);
    int bytes = w / 8;

    if (first->v6 != last->v6 || memcmp(first->a, last->a, (size_t)bytes) > 0)
        return -1;
    for (;;) {
        unsigned char end[16];
        int i;
        cur.bits = (unsigned char)w;
        /* widen while cur stays the start of the network and the end fits */
        while (cur.bits > 0) {
            struct net wider = cur;
            struct net start;
            wider.bits--;
            start = wider;
            clear_host(&start);
            last_addr(&wider, end);
            if (memcmp(start.a, cur.a, (size_t)bytes) != 0 || memcmp(end, last->a, (size_t)bytes) > 0)
                break;
            cur = wider;
        }
        if (net_add(l, &cur, expire) != 0)
            return -1;
        last_addr(&cur, end);
        if (memcmp(end, last->a, (size_t)bytes) == 0)
            return 0;
        memcpy(cur.a, end, 16);
        for (i = bytes - 1; i >= 0 && ++cur.a[i] == 0; i--)
            ;
    }
}

int net_add_row(struct net_list *l, int type, const char *ip, const char *meta, long long expire)
{
    struct net n;
    struct net last;
    int bits;

    if (parse_host(ip, &n) != 0)
        return -1;
    switch (type) {
    case 0:
        return net_add(l, &n, expire);
    case 2:
        if (parse_host(meta, &last) != 0)
            return -1;
        return add_range(l, &n, &last, expire);
    case 3:
        bits = parse_bits(meta, width(&n));
        if (bits < 0 && !n.v6 && meta != NULL)
            bits = mask_bits(meta);
        if (bits < 0)
            return -1;
        n.bits = (unsigned char)bits;
        clear_host(&n);
        return net_add(l, &n, expire);
    default:
        return -1;
    }
}

int net_cmp(const struct net *a, const struct net *b)
{
    int c;
    if (a->v6 != b->v6)
        return a->v6 ? 1 : -1;
    c = memcmp(a->a, b->a, 16);
    return c != 0 ? c : (int)a->bits - (int)b->bits;
}

int net_covers(const struct net *outer, const struct net *n)
{
    struct net t = *n;
    if (outer->v6 != n->v6 || outer->bits > n->bits)
        return 0;
    t.bits = outer->bits;
    clear_host(&t);
    return memcmp(t.a, outer->a, 16) == 0;
}

/* 1 if one network of the list covers n completely. */
int net_contains(const struct net_list *l, const struct net *n)
{
    size_t i;
    for (i = 0; i < l->n; i++)
        if (net_covers(&l->v[i].n, n))
            return 1;
    return 0;
}

static int rule_cmp(const void *a, const void *b)
{
    return net_cmp(&((const struct net_rule *)a)->n, &((const struct net_rule *)b)->n);
}

void net_sort_unique(struct net_list *l)
{
    size_t i, out = 0;
    if (l->n == 0)
        return;
    qsort(l->v, l->n, sizeof *l->v, rule_cmp);
    for (i = 1; i < l->n; i++) {
        struct net_rule *keep = &l->v[out];
        if (net_cmp(&keep->n, &l->v[i].n) != 0) {
            l->v[++out] = l->v[i];
            continue;
        }
        if (keep->expire != 0 && (l->v[i].expire == 0 || l->v[i].expire > keep->expire))
            keep->expire = l->v[i].expire;
        keep->own |= l->v[i].own;
        keep->count += l->v[i].count;
    }
    l->n = out + 1;
}

/* 1 if a and b are the two halves of one network. */
static int halves(const struct net *a, const struct net *b)
{
    struct net p = *a;
    if (a->v6 != b->v6 || a->bits != b->bits || a->bits == 0)
        return 0;
    p.bits--;
    clear_host(&p);
    return net_covers(&p, b) && memcmp(p.a, a->a, 16) == 0 && memcmp(a->a, b->a, 16) != 0;
}

/*
 * Halves are only joined if they expire together. Otherwise the end of one
 * could not be told from the unblocking of the other, see net_unblocked.
 */
void net_merge(struct net_list *l)
{
    size_t i, out = 0; /* rules 0..out-1 are done and do not overlap */
    for (i = 0; i < l->n; i++) {
        struct net_rule r = l->v[i];
        if (out > 0 && net_covers(&l->v[out - 1].n, &r.n)) {
            l->v[out - 1].own |= r.own;
            l->v[out - 1].count += r.count;
            continue;
        }
        while (out > 0 && l->v[out - 1].expire == r.expire && halves(&l->v[out - 1].n, &r.n)) {
            out--;
            r.n = l->v[out].n;
            r.n.bits--;
            r.own |= l->v[out].own;
            r.count += l->v[out].count;
        }
        l->v[out++] = r;
    }
    l->n = out;
}

/* A fixed number for every network, so that the choice is fair and stays the same. */
static uint64_t lot(const struct net *n)
{
    uint64_t a, b;
    memcpy(&a, n->a, 8);
    memcpy(&b, n->a + 8, 8);
    a = (a ^ (b * 0x9e3779b97f4a7c15ULL) ^ n->bits) * 0xbf58476d1ce4e5b9ULL;
    a = (a ^ a >> 31) * 0x94d049bb133111ebULL;
    return a ^ a >> 29;
}

/* Own blocks of the device first, then the networks with the most addresses. */
static int pick_cmp(const void *a, const void *b)
{
    const struct net_rule *x = a, *y = b;
    int wx = width(&x->n) - x->n.bits, wy = width(&y->n) - y->n.bits;
    uint64_t lx, ly;
    if (x->own != y->own)
        return (int)y->own - (int)x->own;
    if (wx != wy)
        return wy - wx;
    lx = lot(&x->n);
    ly = lot(&y->n);
    return lx != ly ? (lx < ly ? -1 : 1) : net_cmp(&x->n, &y->n);
}

int net_pick(const struct net_list *l, size_t keep, struct net_list *dst)
{
    dst->v = malloc((l->n ? l->n : 1) * sizeof *dst->v);
    if (dst->v == NULL)
        return -1;
    dst->n = dst->cap = l->n;
    if (l->n > 0)
        memcpy(dst->v, l->v, l->n * sizeof *dst->v);
    if (keep >= l->n)
        return 0;
    qsort(dst->v, dst->n, sizeof *dst->v, pick_cmp);
    dst->n = keep;
    qsort(dst->v, dst->n, sizeof *dst->v, rule_cmp);
    return 0;
}

int net_unblocked(const struct net_list *old, const struct net_list *cur, long long now)
{
    size_t i, j = 0;
    for (i = 0; i < old->n; i++) {
        const struct net *n = &old->v[i].n;
        /* cur has no overlaps, so only the last network that starts at or before n can cover it */
        while (j + 1 < cur->n && net_cmp(&cur->v[j + 1].n, n) <= 0)
            j++;
        if (j < cur->n && net_covers(&cur->v[j].n, n))
            continue;
        if (old->v[i].expire == 0 || old->v[i].expire > now)
            return 1;
    }
    return 0;
}

void net_free(struct net_list *l)
{
    free(l->v);
    l->v = NULL;
    l->n = l->cap = 0;
}
