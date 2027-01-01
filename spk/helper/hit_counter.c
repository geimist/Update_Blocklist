#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <time.h>
#include <unistd.h>

#include "hit_core.h"
#include "hit_counter.h"
#include "nginx_guard.h"

/* From the kernel headers, which are not available for every target. */
#define ETH_IPV4 0x0800
#define ETH_IPV6 0x86DD
#define SO_ATTACH 26
struct bpf_op {
    uint16_t code;
    uint8_t jt, jf;
    uint32_t k;
};
struct bpf_prog {
    unsigned short len;
    struct bpf_op *op;
};
struct packet_addr {
    unsigned short family;
    uint16_t protocol;
    int ifindex;
    unsigned short hatype;
    unsigned char pkttype, halen, addr[8];
};

/* More packets per second are dropped, so a flood cannot use up the CPU. */
#define MAX_PER_SECOND 2000
#define CHECK_LIST_S 60
#define MAX_AGE_S (6 * 3600)

static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
    (void)sig;
    stop = 1;
}

static int fail(const char *what)
{
    fprintf(stderr, "ab-helper: count-hits: %s: %s\n", what, strerror(errno));
    return 1;
}

static long long mono(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec;
}

/* The kernel only hands over new TCP connections addressed to this device. */
static int open_socket(int v6)
{
    /* ld pkttype: 0 is "for this host" */
#define FOR_HOST(drop) {0x20, 0, 0, 0xfffff000u + 4}, {0x15, 0, drop, 0}
    static struct bpf_op ipv4[] = {
        FOR_HOST(9),
        {0x30, 0, 0, 9}, {0x15, 0, 7, 6},       /* protocol TCP */
        {0x28, 0, 0, 6}, {0x45, 5, 0, 0x1fff},  /* not a later fragment */
        {0xb1, 0, 0, 0},                        /* x = length of the IP header */
        {0x50, 0, 0, 13}, {0x54, 0, 0, 0x12},   /* SYN and ACK */
        {0x15, 0, 1, 0x02},
        {0x06, 0, 0, HIT_SNAP}, {0x06, 0, 0, 0},
    };
    static struct bpf_op ipv6[] = {
        FOR_HOST(6),
        {0x30, 0, 0, 6}, {0x15, 0, 4, 6},
        {0x30, 0, 0, 40 + 13}, {0x54, 0, 0, 0x12},
        {0x15, 0, 1, 0x02},
        {0x06, 0, 0, HIT_SNAP}, {0x06, 0, 0, 0},
    };
    struct bpf_prog prog;
    struct packet_addr a;
    int size = 256 * 1024;
    /* protocol 0: nothing arrives before the filter is in place */
    int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    prog.op = v6 ? ipv6 : ipv4;
    prog.len = v6 ? sizeof ipv6 / sizeof *ipv6 : sizeof ipv4 / sizeof *ipv4;
    memset(&a, 0, sizeof a);
    a.family = AF_PACKET;
    a.protocol = htons(v6 ? ETH_IPV6 : ETH_IPV4);
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH, &prog, sizeof prog) != 0
        || bind(fd, (struct sockaddr *)(void *)&a, sizeof a) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int drop_root(uid_t uid, gid_t gid)
{
    if (uid == 0 || gid == 0)
        uid = gid = 65534; /* nobody */
    if (setgroups(0, NULL) != 0 || setgid(gid) != 0 || setuid(uid) != 0)
        return -1;
    if (setuid(0) == 0 || geteuid() == 0 || getegid() == 0) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

/* -1 if nobody reads any more. The sums must then stay in the live file. */
static int emit(const struct hit_sums *s)
{
    printf("hit %lld %ld %ld %ld\n", s->hour, s->n[HIT_WEB_OPEN], s->n[HIT_WEB_DENIED], s->n[HIT_OTHER]);
    return fflush(stdout) == 0 && !ferror(stdout) ? 0 : -1;
}

static int any(const struct hit_sums *s)
{
    return s->n[0] != 0 || s->n[1] != 0 || s->n[2] != 0;
}

static void write_live(int fd, const struct hit_sums *s)
{
    char text[HIT_LIVE_MAX];
    int n = hit_live_format(s, text, sizeof text);
    if (n > 0 && pwrite(fd, text, (size_t)n, 0) != n)
        fail("live file");
}

/* The live file is written up to once per second, so it must never end up on flash. */
static int open_live(void)
{
    static const char *files[] = {"/run/" HIT_LIVE, "/var/run/" HIT_LIVE};
    static const char *dirs[] = {"/run", "/var/run"};
    struct statfs f;
    int i;
    for (i = 0; i < 2; i++)
        if (statfs(dirs[i], &f) == 0 && ((unsigned long)f.f_type == 0x01021994ul || (unsigned long)f.f_type == 0x858458f6ul))
            return open(files[i], O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0644);
    errno = ENODEV;
    return -1;
}

int hit_counter_run(const char *sqlite, const char *db, uid_t uid, gid_t gid)
{
    static struct hit_seen seen;
    static unsigned char web[65536];
    static struct hit_index allowed, denied, rules;
    struct net_list allow = {0}, deny = {0}, in_nginx = {0};
    struct stat rules_seen = {0};
    struct hit_sums cur;
    struct sigaction act;
    struct stat before, st;
    struct pollfd p[2];
    sigset_t block, none;
    char text[HIT_LIVE_MAX] = "";
    const char *reason;
    long long started = mono(), next_check, second = 0, last_emit;
    int live, i, budget = 0, dirty = 0, reload = 0;
    ssize_t n;

    if (geteuid() != 0) {
        errno = EPERM;
        return fail("needs root");
    }
    /* The live file must belong to root:root. */
    if (setgid(0) != 0)
        return fail("setgid");
    umask(022);
    signal(SIGPIPE, SIG_IGN);
    memset(&act, 0, sizeof act);
    act.sa_handler = on_signal;
    sigaction(SIGTERM, &act, NULL);
    sigaction(SIGINT, &act, NULL);
    sigaction(SIGHUP, &act, NULL);

    live = open_live();
    if (live < 0)
        return fail("live file in /run");
    if (flock(live, LOCK_EX | LOCK_NB) != 0)
        return HIT_BUSY;
    n = pread(live, text, sizeof text - 1, 0);
    text[n > 0 ? n : 0] = '\0';

    /* Attempts are queued from here on, while the list is being read. */
    p[0].fd = open_socket(0);
    p[1].fd = open_socket(1);
    p[0].events = p[1].events = POLLIN;
    if (p[0].fd < 0)
        return fail("packet socket");
    if (stat(db, &before) != 0)
        return fail(db);
    reason = nginx_guard_lists(sqlite, db, &allow, &deny);
    if (reason != NULL) {
        errno = EIO;
        return fail(reason);
    }
    hit_index_build(&allowed, &allow);
    hit_index_build(&denied, &deny);
    nginx_guard_web_ports(web);
    nginx_guard_rules(&in_nginx, &rules_seen);
    hit_index_build(&rules, &in_nginx);

    if (drop_root(uid, gid) != 0 || chdir("/") != 0)
        return fail("drop root");
    setpriority(PRIO_PROCESS, 0, 10);
    /* Set after setuid, which clears it. */
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (getppid() == 1)
        stop = 1;

    /* An earlier run may have ended in the middle of an hour, or crashed. */
    if (hit_live_parse(text, &cur) == 0 && any(&cur) && cur.hour != time(NULL) / 3600 * 3600) {
        if (emit(&cur) != 0)
            return fail("stdout");
        memset(&cur, 0, sizeof cur);
    }
    if (cur.hour == 0)
        cur.hour = time(NULL) / 3600 * 3600;
    write_live(live, &cur);
    last_emit = cur.hour;
    next_check = started + CHECK_LIST_S;

    sigemptyset(&none);
    sigemptyset(&block);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGHUP);
    sigprocmask(SIG_BLOCK, &block, NULL); /* only delivered inside ppoll */

    while (!stop) {
        struct timespec wait = {0, 0};
        long long now = mono(), clock = time(NULL), hour = clock / 3600 * 3600;
        if (hour != cur.hour) {
            /* An hour without attempts is only stored once a day, to let disks sleep. */
            if (any(&cur) || llabs(hour - last_emit) >= 86400) {
                if (emit(&cur) != 0) {
                    write_live(live, &cur);
                    return fail("stdout");
                }
                last_emit = hour;
            }
            memset(&cur, 0, sizeof cur);
            cur.hour = hour;
            dirty = 1;
        }
        if (now != second) {
            second = now;
            budget = MAX_PER_SECOND;
            if (dirty)
                write_live(live, &cur);
            dirty = 0;
        }
        if (now >= next_check) {
            next_check = now + CHECK_LIST_S;
            if (now - started >= MAX_AGE_S || stat(db, &st) != 0 || st.st_ino != before.st_ino
                || st.st_size != before.st_size || st.st_mtime != before.st_mtime) {
                reload = 1;
                break;
            }
        }
        if (budget <= 0 || dirty) {
            wait.tv_nsec = 200 * 1000000;
        } else {
            long long left = cur.hour + 3600 - clock;
            wait.tv_sec = (time_t)(next_check - now);
            if (left < wait.tv_sec)
                wait.tv_sec = left < 1 ? 1 : (time_t)left;
        }
        if (ppoll(p, budget > 0 ? 2 : 0, &wait, &none) <= 0)
            continue;
        for (i = 0; i < 2; i++) {
            unsigned char buf[HIT_SNAP];
            struct hit_syn s;
            while (p[i].fd >= 0 && budget > 0 && (n = recv(p[i].fd, buf, sizeof buf, 0)) >= 0) {
                budget--;
                if (hit_parse(buf, (size_t)n, i, &s) != 0 || !hit_index_match(&denied, &s.src, clock)
                    || hit_index_match(&allowed, &s.src, clock) || !hit_is_new(&seen, &s, now))
                    continue;
                if (nginx_guard_rules(&in_nginx, &rules_seen))
                    hit_index_build(&rules, &in_nginx);
                /* nginx knows no expiry, so every rule in the file counts */
                cur.n[!web[s.dport] ? HIT_OTHER : hit_index_match(&rules, &s.src, LLONG_MIN) ? HIT_WEB_DENIED : HIT_WEB_OPEN]++;
                dirty = 1;
            }
        }
    }
    if (reload) {
        /* The next run goes on with the sums of this hour. */
        write_live(live, &cur);
        puts("reload");
        fflush(stdout);
        return 0;
    }
    if (emit(&cur) == 0)
        memset(cur.n, 0, sizeof cur.n);
    write_live(live, &cur);
    return 0;
}
