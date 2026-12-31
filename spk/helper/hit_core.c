#include <stdio.h>
#include <string.h>

#include "hit_core.h"

#define SUM_MAX 999999999L

int hit_parse(const unsigned char *p, size_t len, int v6, struct hit_syn *out)
{
    size_t tcp;
    memset(out, 0, sizeof *out);
    if (v6) {
        /* Extension headers in front of TCP are not used by real clients. */
        if (len < 40 + 14 || p[0] >> 4 != 6 || p[6] != 6)
            return -1;
        tcp = 40;
        out->src.v6 = 1;
        out->src.bits = 128;
        memcpy(out->src.a, p + 8, 16);
        memcpy(out->dst, p + 24, 16);
    } else {
        if (len < 20 || p[0] >> 4 != 4 || p[9] != 6 || ((p[6] & 0x1f) | p[7]) != 0)
            return -1;
        tcp = (size_t)(p[0] & 0x0f) * 4;
        if (tcp < 20 || len < tcp + 14)
            return -1;
        out->src.bits = 32;
        memcpy(out->src.a, p + 12, 4);
        memcpy(out->dst, p + 16, 4);
    }
    if ((p[tcp + 13] & 0x12) != 0x02)
        return -1;
    out->sport = (uint16_t)(p[tcp] << 8 | p[tcp + 1]);
    out->dport = (uint16_t)(p[tcp + 2] << 8 | p[tcp + 3]);
    return 0;
}

static uint64_t mix(uint64_t h, const unsigned char *p, size_t n)
{
    while (n-- > 0)
        h = (h ^ *p++) * 1099511628211ULL;
    return h;
}

int hit_is_new(struct hit_seen *seen, const struct hit_syn *s, long long now)
{
    unsigned char ports[4] = {(unsigned char)(s->sport >> 8), (unsigned char)s->sport,
                              (unsigned char)(s->dport >> 8), (unsigned char)s->dport};
    uint64_t h = mix(mix(mix(14695981039346656037ULL, s->src.a, 16), s->dst, 16), ports, 4);
    size_t i = (size_t)((h ^ h >> 32) % HIT_SLOTS);
    int is_new = seen->key[i] != h || now - seen->when[i] >= HIT_REPEAT_S || now < seen->when[i];
    seen->key[i] = h;
    seen->when[i] = now;
    return is_new;
}

void hit_index_build(struct hit_index *x, const struct net_list *l)
{
    size_t i;
    memset(x, 0, sizeof *x);
    x->l = l;
    for (i = 0; i < l->n; i++)
        if (l->v[i].n.bits <= 128)
            x->used[l->v[i].n.v6 != 0][l->v[i].n.bits] = 1;
}

int hit_index_match(const struct hit_index *x, const struct net *a, long long now)
{
    struct net t = *a;
    int bits;
    for (bits = a->bits; bits >= 0; bits--) {
        size_t lo = 0, hi = x->l->n;
        if (bits < a->bits)
            t.a[bits / 8] &= (unsigned char)~(0x80 >> bits % 8); /* one bit shorter */
        if (!x->used[a->v6 != 0][bits])
            continue;
        t.bits = (unsigned char)bits;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            int c = net_cmp(&t, &x->l->v[mid].n);
            if (c == 0) {
                long long expire = x->l->v[mid].expire;
                if (expire == 0 || expire > now)
                    return 1;
                break;
            }
            if (c < 0)
                hi = mid;
            else
                lo = mid + 1;
        }
    }
    return 0;
}

int hit_live_format(const struct hit_sums *s, char *dst, size_t len)
{
    long n[HIT_GROUPS];
    int i, w;
    for (i = 0; i < HIT_GROUPS; i++)
        n[i] = s->n[i] < 0 ? 0 : s->n[i] > SUM_MAX ? SUM_MAX : s->n[i];
    w = snprintf(dst, len, "hour=%012lld\nweb_open=%09ld\nweb_denied=%09ld\nother=%09ld\n",
                 s->hour, n[HIT_WEB_OPEN], n[HIT_WEB_DENIED], n[HIT_OTHER]);
    return w > 0 && (size_t)w < len ? w : -1;
}

int hit_live_parse(const char *text, struct hit_sums *s)
{
    int i;
    memset(s, 0, sizeof *s);
    if (sscanf(text, "hour=%lld web_open=%ld web_denied=%ld other=%ld", &s->hour, &s->n[HIT_WEB_OPEN],
               &s->n[HIT_WEB_DENIED], &s->n[HIT_OTHER]) != 4
        || s->hour <= 0 || s->hour % 3600 != 0) {
        memset(s, 0, sizeof *s);
        return -1;
    }
    for (i = 0; i < HIT_GROUPS; i++)
        if (s->n[i] < 0 || s->n[i] > SUM_MAX) {
            memset(s, 0, sizeof *s);
            return -1;
        }
    return 0;
}

void hit_dsm_ports(FILE *conf, unsigned char web[65536])
{
    char line[512];
    int ports[64], count = 0, i, v;
    while (fgets(line, sizeof line, conf) != NULL) {
        const char *p = line + strspn(line, " \t");
        if (strncmp(p, "server {", 8) == 0)
            count = 0;
        else if (sscanf(p, "listen %d", &v) == 1 && v > 0 && v < 65536 && count < 64
                 && strstr(p, "default_server") != NULL)
            ports[count++] = v;
        else if (strncmp(p, "include conf.d/dsm.*.conf;", 26) == 0)
            for (i = 0; i < count; i++)
                web[ports[i]] = 0;
    }
}
