/* cc -Wall hit_selftest.c hit_core.c net_rules.c -o /tmp/hit_selftest && /tmp/hit_selftest */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "hit_core.h"

static int bad;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); bad = 1; } } while (0)

static size_t v4(unsigned char *p, int options, int flags)
{
    size_t h = 20 + (size_t)options;
    memset(p, 0, 80);
    p[0] = (unsigned char)(0x40 | h / 4);
    p[9] = 6;
    memcpy(p + 12, "\xcb\x00\x71\x09\xc0\xa8\x01\x02", 8);
    p[h] = 0x9c; p[h + 1] = 0x40; p[h + 2] = 0x01; p[h + 3] = 0xbb;
    p[h + 13] = (unsigned char)flags;
    return h + 20;
}

static struct net addr(const char *s)
{
    struct net n;
    if (net_parse(s, &n) != 0)
        abort();
    return n;
}

static void add(struct net_list *l, const char *s, long long expire)
{
    struct net n = addr(s);
    if (net_add(l, &n, expire) != 0)
        abort();
}

int main(void)
{
    unsigned char p[80];
    struct hit_syn s, o;
    static struct hit_seen seen;
    struct net_list l = {0};
    struct hit_index x;
    struct hit_sums a = {1798729200, {1, 22, 333}}, b;
    struct net n;
    char text[HIT_LIVE_MAX], text2[HIT_LIVE_MAX];
    size_t len;
    int i;

    /* packets */
    len = v4(p, 0, 0x02);
    CHECK(hit_parse(p, len, 0, &s) == 0 && s.sport == 40000 && s.dport == 443);
    n = addr("203.0.113.9");
    CHECK(net_cmp(&s.src, &n) == 0);
    CHECK(hit_parse(p, 33, 0, &s) != 0 && hit_parse(p, 10, 0, &s) != 0 && hit_parse(p, 0, 0, &s) != 0);
    CHECK(hit_parse(p, len, 1, &s) != 0);
    len = v4(p, 40, 0xc2); /* options and ECN flags */
    CHECK(hit_parse(p, len, 0, &s) == 0 && s.dport == 443);
    CHECK(hit_parse(p, 60, 0, &s) != 0);
    len = v4(p, 0, 0x12);
    CHECK(hit_parse(p, len, 0, &s) != 0);
    len = v4(p, 0, 0x10);
    CHECK(hit_parse(p, len, 0, &s) != 0);
    len = v4(p, 0, 0x02); p[9] = 17;
    CHECK(hit_parse(p, len, 0, &s) != 0);
    len = v4(p, 0, 0x02); p[7] = 1;
    CHECK(hit_parse(p, len, 0, &s) != 0);
    len = v4(p, 0, 0x02); p[0] = 0x41;
    CHECK(hit_parse(p, len, 0, &s) != 0);
    memset(p, 0, 80);
    p[0] = 0x60; p[6] = 6; p[8] = 0x20; p[9] = 0x01; p[23] = 7; p[43] = 80; p[53] = 2;
    CHECK(hit_parse(p, 60, 1, &s) == 0 && s.dport == 80 && s.src.v6 && s.src.bits == 128 && s.src.a[15] == 7);
    CHECK(hit_parse(p, 53, 1, &s) != 0);

    /* repeated packets */
    len = v4(p, 0, 0x02);
    hit_parse(p, len, 0, &s);
    CHECK(hit_is_new(&seen, &s, 1000));
    CHECK(!hit_is_new(&seen, &s, 1001) && !hit_is_new(&seen, &s, 1063));
    o = s; o.sport++;
    CHECK(hit_is_new(&seen, &o, 1063));
    CHECK(hit_is_new(&seen, &s, 1063 + HIT_REPEAT_S));

    /* lookup */
    add(&l, "203.0.113.9", 0); add(&l, "198.51.100.0/24", 0); add(&l, "198.51.100.7", 500);
    add(&l, "192.0.2.5", 500); add(&l, "2001:db8::/32", 0); add(&l, "2a00::1", 0);
    net_sort_unique(&l);
    hit_index_build(&x, &l);
#define IN(ip, now) (n = addr(ip), hit_index_match(&x, &n, now))
    CHECK(IN("203.0.113.9", 1000) && !IN("203.0.113.8", 1000) && !IN("203.0.113.10", 1000));
    CHECK(IN("198.51.100.0", 1000) && IN("198.51.100.255", 1000) && !IN("198.51.101.0", 1000));
    CHECK(IN("198.51.100.7", 1000)); /* expired itself, but the network still counts */
    CHECK(IN("192.0.2.5", 499) && !IN("192.0.2.5", 500));
    CHECK(IN("2001:db8:ffff::1", 1000) && !IN("2001:db9::1", 1000) && IN("2a00::1", 1000) && !IN("2a00::2", 1000));
    net_free(&l);
    hit_index_build(&x, &l);
    CHECK(!IN("203.0.113.9", 1000));

    /* the fast lookup must agree with net_contains */
    srand(1);
    for (i = 0; i < 3000; i++) {
        snprintf(text, sizeof text, "%d.%d.%d.%d/%d", rand() % 8, rand() % 4, rand() % 256, rand() % 256, 8 + rand() % 25);
        add(&l, text, 0);
    }
    net_sort_unique(&l);
    hit_index_build(&x, &l);
    for (i = 0; i < 3000; i++) {
        snprintf(text, sizeof text, "%d.%d.%d.%d", rand() % 12, rand() % 8, rand() % 256, rand() % 256);
        n = addr(text);
        if (hit_index_match(&x, &n, 1000) != net_contains(&l, &n)) {
            printf("FAIL lookup of %s\n", text);
            bad = 1;
        }
    }
    net_free(&l);

    /* ports of the DSM interface, with an own domain for DSM on 80 and 443 */
    {
        static unsigned char web[65536];
        FILE *f = tmpfile();
        if (f == NULL)
            abort();
        fputs("    server {\n        listen 5000 default_server;\n        listen [::]:5000 default_server;\n"
              "        include /usr/syno/share/nginx/conf.d/dsm.*.conf;\n        include conf.d/dsm.*.conf;\n    }\n"
              "    server {\n        listen 80;\n        server_name nas.example.com;\n        include conf.d/dsm.*.conf;\n    }\n"
              "    server {\n        listen 5001 default_server ssl http2 reuseport;\n        include conf.d/dsm.*.conf;\n    }\n"
              "    server {\n        listen 443 ssl http2;\n        server_name nas.example.com;\n        include conf.d/dsm.*.conf;\n    }\n"
              "    server {\n        listen 80 default_server;\n        listen 8443 default_server ssl;\n        include conf.d/www.*.conf;\n    }\n", f);
        rewind(f);
        web[80] = web[443] = web[5000] = web[5001] = web[8443] = 1;
        hit_dsm_ports(f, web);
        fclose(f);
        CHECK(web[80] && web[443] && web[8443] && !web[5000] && !web[5001]);
    }

    /* live file */
    CHECK(hit_live_format(&a, text, sizeof text) > 0 && hit_live_parse(text, &b) == 0);
    CHECK(b.hour == a.hour && b.n[0] == 1 && b.n[1] == 22 && b.n[2] == 333);
    a.n[0] = 2000000000L; /* too large, gets capped */
    CHECK(hit_live_format(&a, text2, sizeof text2) == (int)strlen(text));
    CHECK(hit_live_parse("", &b) != 0 && b.hour == 0);
    CHECK(hit_live_parse("hour=1\nweb_open=1\nweb_denied=1\nother=1\n", &b) != 0);
    CHECK(hit_live_parse("hour=3600\nweb_open=-1\nweb_denied=1\nother=1\n", &b) != 0 && b.n[1] == 0);

    /* speed with a large list */
    for (i = 0; i < 300000; i++) {
        memset(&n, 0, sizeof n);
        n.bits = 32;
        n.a[0] = (unsigned char)(1 + rand() % 220); n.a[1] = (unsigned char)rand(); n.a[2] = (unsigned char)rand(); n.a[3] = (unsigned char)rand();
        if (net_add(&l, &n, 0) != 0)
            abort();
    }
    net_sort_unique(&l);
    hit_index_build(&x, &l);
    {
        clock_t t = clock();
        int hits = 0;
        for (i = 0; i < 1000000; i++) {
            n.a[0] = (unsigned char)i; n.a[1] = (unsigned char)(i >> 8); n.a[2] = (unsigned char)(i >> 3);
            hits += hit_index_match(&x, &n, 1000);
        }
        printf("%.2f us per lookup in %zu entries (%d hits)\n", (double)(clock() - t) / CLOCKS_PER_SEC, l.n, hits);
    }
    net_free(&l);
    puts(bad ? "FAILED" : "ok");
    return bad;
}
