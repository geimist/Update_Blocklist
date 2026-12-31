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
    return failures == 0 ? 0 : 1;
}
