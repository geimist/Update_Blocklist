/* cc -Wall net_rules_selftest.c net_rules.c -o /tmp/net_rules_selftest && /tmp/net_rules_selftest */
#include <stdio.h>
#include <string.h>

#include "net_rules.h"

static int failures;

/* want: networks separated by one space, NULL = the row must be rejected */
static void row(int type, const char *ip, const char *meta, const char *want)
{
    struct net_list l = {0};
    char got[4096] = "";
    size_t i;
    int rc = net_add_row(&l, type, ip, meta, 0);
    for (i = 0; i < l.n; i++) {
        char one[80];
        if (net_format(&l.v[i].n, one, sizeof one) != 0)
            strcpy(one, "FORMAT");
        if (i)
            strcat(got, " ");
        strcat(got, one);
    }
    if ((want == NULL) != (rc != 0) || (want != NULL && strcmp(got, want) != 0)) {
        fprintf(stderr, "fail type %d %s %s -> rc %d \"%s\"\n", type, ip ? ip : "NULL", meta ? meta : "NULL", rc, got);
        failures++;
    }
    net_free(&l);
}

static void covers(const char *list, const char *addr, int want)
{
    struct net_list l = {0};
    struct net a, b;
    if (net_parse(list, &a) != 0 || net_parse(addr, &b) != 0 || net_add(&l, &a, 0) != 0
        || net_contains(&l, &b) != want) {
        fprintf(stderr, "fail contains %s %s\n", list, addr);
        failures++;
    }
    net_free(&l);
}

static void rejects(const char *text)
{
    struct net n;
    if (net_parse(text, &n) == 0) {
        fprintf(stderr, "accepted %s\n", text);
        failures++;
    }
}

static void text(const struct net_list *l, char *dst)
{
    size_t i;
    dst[0] = '\0';
    for (i = 0; i < l->n; i++) {
        char one[120], ip[80];
        net_format(&l->v[i].n, ip, sizeof ip);
        snprintf(one, sizeof one, "%s%s#%lld*%u%s", i ? " " : "", ip, l->v[i].expire, l->v[i].count, l->v[i].own ? "!" : "");
        strcat(dst, one);
    }
}

static void is(const char *name, const char *got, const char *want)
{
    if (strcmp(got, want) != 0) {
        fprintf(stderr, "fail %s: %s\n", name, got);
        failures++;
    }
}

static void put(struct net_list *l, const char *net, long long expire)
{
    struct net n;
    if (net_parse(net, &n) != 0 || net_add(l, &n, expire) != 0)
        failures++;
}

/* old and cur: networks separated by one space, all of old expire at 100 */
static void unblocked(const char *old, const char *cur, long long now, int want)
{
    struct net_list a = {0}, b = {0};
    char copy[256], *p;
    snprintf(copy, sizeof copy, "%s", old);
    for (p = strtok(copy, " "); p != NULL; p = strtok(NULL, " "))
        put(&a, p, 100);
    snprintf(copy, sizeof copy, "%s", cur);
    for (p = strtok(copy, " "); p != NULL; p = strtok(NULL, " "))
        put(&b, p, 100);
    net_sort_unique(&a);
    net_sort_unique(&b);
    net_merge(&b);
    if (net_unblocked(&a, &b, now) != want) {
        fprintf(stderr, "fail unblocked \"%s\" -> \"%s\" at %lld\n", old, cur, now);
        failures++;
    }
    net_free(&a);
    net_free(&b);
}

static void merging(void)
{
    struct net_list l = {0}, p = {0};
    char s[1024];
    size_t i;

    put(&l, "9.9.9.0/24", 7);
    put(&l, "9.9.9.77", 0); /* inside, although it stays longer */
    put(&l, "1.0.0.3", 5);
    put(&l, "1.0.0.1", 5);
    put(&l, "1.0.0.0", 5);
    put(&l, "1.0.0.2", 5);
    put(&l, "1.0.0.4", 5);
    put(&l, "1.0.0.5", 6); /* expires at another time */
    put(&l, "2.0.0.1", 5); /* neighbours, but not halves of one network */
    put(&l, "2.0.0.2", 5);
    put(&l, "2001:db8::", 5);
    put(&l, "2001:db8::1", 5);
    net_sort_unique(&l);
    for (i = 0; i < l.n; i++)
        l.v[i].own = l.v[i].n.a[3] == 2; /* 1.0.0.2 and 2.0.0.2 */
    net_merge(&l);
    text(&l, s);
    is("merge", s, "1.0.0.0/30#5*4! 1.0.0.4#5*1 1.0.0.5#6*1 2.0.0.1#5*1 2.0.0.2#5*1! 9.9.9.0/24#7*2 2001:db8::/127#5*2");
    net_pick(&l, 4, &p);
    text(&p, s);
    is("pick", s, "1.0.0.0/30#5*4! 2.0.0.2#5*1! 9.9.9.0/24#7*2 2001:db8::/127#5*2");
    net_free(&p);
    net_pick(&l, 99, &p);
    if (p.n != l.n)
        failures++;
    net_free(&p);
    net_free(&l);

    put(&l, "0.0.0.0/1", 0);
    put(&l, "128.0.0.0/1", 0);
    net_merge(&l);
    text(&l, s);
    is("merge everything", s, "0.0.0.0/0#0*2");
    net_free(&l);
    net_merge(&l);

    unblocked("1.0.0.0 1.0.0.1", "1.0.0.0 1.0.0.1", 50, 0);
    unblocked("1.0.0.0", "1.0.0.0 1.0.0.1", 50, 0);     /* joined with a new neighbour */
    unblocked("1.0.0.0/31", "1.0.0.0", 50, 1);          /* half of it unblocked */
    unblocked("1.0.0.0/31", "1.0.0.1", 50, 1);
    unblocked("1.0.0.0/31", "1.0.0.0", 100, 0);         /* expired */
    unblocked("1.0.0.7", "1.0.0.0/24 1.0.2.0", 50, 0);
    unblocked("1.0.0.7 1.0.1.0", "1.0.0.0/24 1.0.2.0", 50, 1);
    unblocked("1.0.0.7", "", 50, 1);
    unblocked("", "1.0.0.7", 50, 0);
    unblocked("2001:db8::1", "1.0.0.0 255.0.0.0/8", 50, 1);
    unblocked("1.0.0.0 2001:db8::1", "1.0.0.0 2001:db8::/32", 50, 0);
}

/* Random lists in a small address space: merging must never change who is blocked. */
static void random_lists(void)
{
    unsigned int seed = 1;
    int round, bad = 0;
    for (round = 0; round < 3000; round++) {
        struct net_list a = {0}, b = {0}, p = {0}, prev = {0};
        unsigned int total = 0, i, k;
        int rules, removed, gone = 0;
        seed = seed * 1103515245u + 12345u;
        rules = 1 + (int)(seed >> 16) % 60;
        for (i = 0; i < (unsigned int)rules; i++) {
            char t[40];
            seed = seed * 1103515245u + 12345u;
            snprintf(t, sizeof t, "10.0.0.%u/%u", seed >> 16 & 63, seed >> 24 & 7 ? 32 : 29 + (seed >> 28 & 3));
            put(&a, t, 100 + (seed >> 22 & 1));
        }
        net_sort_unique(&a);
        net_pick(&a, a.n, &b);
        net_merge(&b);
        net_pick(&b, b.n / 2, &p);
        for (i = 0; i < b.n; i++)
            total += b.v[i].count;
        for (i = 1; i < b.n; i++)
            bad += net_covers(&b.v[i - 1].n, &b.v[i].n) || net_cmp(&b.v[i - 1].n, &b.v[i].n) >= 0;
        for (k = 0; k < 64; k++) {
            struct net n;
            char t[40];
            snprintf(t, sizeof t, "10.0.0.%u", k);
            net_parse(t, &n);
            bad += net_contains(&a, &n) != net_contains(&b, &n);
            bad += net_contains(&p, &n) && !net_contains(&b, &n);
        }
        bad += total != (unsigned int)rules || p.n != b.n / 2;
        bad += net_unblocked(&p, &b, 0) || net_unblocked(&b, &b, 0);
        /* take one row away: noticed exactly if an address is free now */
        net_pick(&a, a.n, &prev);
        removed = (int)(seed >> 8) % (int)prev.n;
        memmove(prev.v + removed, prev.v + removed + 1, (prev.n - (size_t)removed - 1) * sizeof *prev.v);
        prev.n--;
        net_merge(&prev);
        for (k = 0; k < 64; k++) {
            struct net n;
            char t[40];
            snprintf(t, sizeof t, "10.0.0.%u", k);
            net_parse(t, &n);
            gone |= net_contains(&b, &n) && !net_contains(&prev, &n);
        }
        if (gone && !net_unblocked(&b, &prev, 0))
            bad++;
        net_free(&a);
        net_free(&b);
        net_free(&p);
        net_free(&prev);
    }
    if (bad) {
        fprintf(stderr, "fail random lists: %d\n", bad);
        failures++;
    }
}

int main(void)
{
    struct net_list l = {0};
    char s[80];

    /* the rows DSM 6 and 7 really wrote */
    row(0, "198.51.100.7", "", "198.51.100.7");
    row(3, "198.51.100.0", "255.255.255.0", "198.51.100.0/24");
    row(3, "2001:db8::", "32", "2001:db8::/32");
    row(2, "198.51.100.20", "198.51.100.30", "198.51.100.20/30 198.51.100.24/30 198.51.100.28/31 198.51.100.30");

    row(0, "1.2.3.4", "any text; deny all", "1.2.3.4");
    row(0, "::ffff:1.2.3.4", NULL, "1.2.3.4");
    row(0, "2001:DB8:0:0::1", "", "2001:db8::1");
    row(3, "192.0.2.77", "255.255.255.0", "192.0.2.0/24");
    row(3, "192.0.2.77", "24", "192.0.2.0/24");
    row(3, "192.0.2.77", "255.255.255.255", "192.0.2.77");
    row(3, "192.0.2.77", "0.0.0.0", "0.0.0.0/0");
    row(3, "2001:db8:ffff::1", "33", "2001:db8:8000::/33");
    row(2, "1.2.3.4", "1.2.3.4", "1.2.3.4");
    row(2, "0.0.0.0", "255.255.255.255", "0.0.0.0/0");
    row(2, "10.0.0.255", "10.0.1.0", "10.0.0.255 10.0.1.0");
    row(2, "255.255.255.254", "255.255.255.255", "255.255.255.254/31");
    row(2, "2001:db8::fffe", "2001:db8::1:1", "2001:db8::fffe/127 2001:db8::1:0/127");
    row(2, "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::/0");

    /* unreadable rows */
    row(1, "1.2.3.4", "", NULL);
    row(4, "1.2.3.4", "", NULL);
    row(-1, "1.2.3.4", "", NULL);
    row(0, "", "", NULL);
    row(0, NULL, "", NULL);
    row(0, "1.2.3.4;", "", NULL);
    row(0, "1.2.3.4\ndeny all", "", NULL);
    row(0, "1.2.3.0/24", "", NULL);
    row(0, "example.com", "", NULL);
    row(3, "192.0.2.0", "", NULL);
    row(3, "192.0.2.0", NULL, NULL);
    row(3, "192.0.2.0", "255.0.255.0", NULL);
    row(3, "192.0.2.0", "33", NULL);
    row(3, "2001:db8::", "129", NULL);
    row(3, "2001:db8::", "255.255.0.0", NULL);
    row(3, "192.0.2.0", "-1", NULL);
    row(3, "192.0.2.0", "24 ", NULL);
    row(2, "192.0.2.9", "192.0.2.1", NULL);
    row(2, "192.0.2.9", "2001:db8::1", NULL);
    row(2, "192.0.2.9", "", NULL);

    covers("198.51.100.0/24", "198.51.100.255", 1);
    covers("198.51.100.0/24", "198.51.101.0", 0);
    covers("198.51.100.0/24", "198.51.0.0/16", 0);
    covers("2001:db8::/32", "2001:db8:ffff::1", 1);
    covers("0.0.0.0/0", "::1", 0);
    rejects("1.2.3.4/33");
    rejects("1.2.3.4/");
    rejects("/24");

    net_add_row(&l, 0, "2001:db8::1", "", 0);
    net_add_row(&l, 0, "9.9.9.9", "", 50);
    net_add_row(&l, 0, "1.1.1.1", "", 5);
    net_add_row(&l, 0, "9.9.9.9", "", 70);
    net_add_row(&l, 0, "1.1.1.1", "", 0);
    net_sort_unique(&l);
    net_format(&l.v[0].n, s, sizeof s);
    if (l.n != 3 || strcmp(s, "1.1.1.1") != 0 || l.v[0].expire != 0 || l.v[1].expire != 70 || !l.v[2].n.v6) {
        fprintf(stderr, "fail sort\n");
        failures++;
    }
    net_free(&l);
    merging();
    random_lists();
    return failures == 0 ? 0 : 1;
}
