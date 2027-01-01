#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "hit_core.h"
#include "net_rules.h"
#include "nginx_guard.h"

#define CONF_D "/usr/local/etc/nginx/conf.d"
#define CONF_HTTP CONF_D "/http.autoban.conf"
#define CONF_DSM CONF_D "/dsm.autoban.conf"
#define CONF_TMP CONF_D "/autoban.tmp" /* not matched by any include */
#define RUN_DIR "/run/autoban"
#define LIST RUN_DIR "/list.conf"
#define LIST_NEW RUN_DIR "/list.new"
#define LIST_PREV RUN_DIR "/list.prev"
#define STAMP RUN_DIR "/stamp" /* what the last complete check has seen */
#define TESTED RUN_DIR "/tested" /* when websites last rejected TEST_BLOCKED */
#define LOCK_FILE "/run/autoban.lock"
#define STATUS_FILE "/run/autoban.status"
/* Exists while nginx may still use rules whose files are already gone. */
#define STUCK_FILE "/run/autoban.stuck"
#define NGINX_PID "/run/nginx.pid"
#define SYNOINFO "/etc/synoinfo.conf"
/* The AppArmor profile lets nginx write here. */
#define TRIAL_PARENT "/var/tmp/nginx"
#define TRIAL TRIAL_PARENT "/autoban-trial"

/* nginx_guard_test.sh uses builds with low limits */
#ifndef MAX_RULES
#define MAX_RULES 500000L
#endif
#ifndef MAX_COST_US
#define MAX_COST_US 1000L
#endif
/* A list with fewer blocked networks than this is not worth it. */
#ifndef MIN_RULES
#define MIN_RULES 1000L
#endif
#ifndef THROTTLE_S
#define THROTTLE_S (15 * 60)
#endif
#define FULL_CHECK_S (15 * 60)
/* nginx logs every rejected request, so TEST_BLOCKED is only sent to the websites
 * after a change and then again after this time. */
#ifndef TEST_WEB_S
#define TEST_WEB_S (60 * 60)
#endif
/* When a shortened list is tried in full length again. */
#ifndef RETRY_S
#define RETRY_S (60 * 60)
#endif
/* DSM writes its own blocks one by one, imports write many in the same second. */
#define OWN_MAX "10"
/* Addresses for the self-test. TEST_BLOCKED is reserved for documentation. */
#define TEST_BLOCKED "192.0.2.1"
#define TEST_LAN "192.168.0.1"
#define TEST_PATH "/webdefault/images/logo.jpg"

/* entries: blocked entries of the DSM list, covered: those behind the rules */
static long st_rules, st_entries, st_covered, st_skipped, st_cost = -1;
/* Most rules this device can take, 0 = not reached yet, and when that was measured. */
static long st_limit;
static long long st_limited_at;
static char main_conf[PATH_MAX];
static char nginx_bin[64];

/* ---- small helpers ---------------------------------------------------- */

static void note(const char *fmt, ...)
{
    va_list ap;
    fputs("ab-helper: nginx: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static void nap(int ms)
{
    struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000L};
    nanosleep(&t, NULL);
}

static double now_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e6 + (double)t.tv_nsec / 1e3;
}

static int exists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

/* Writes a root-owned file next to its target and renames it into place. */
static int put_file(const char *tmp, const char *dst, const char *text)
{
    size_t len = strlen(text);
    int fd;
    unlink(tmp);
    fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0644);
    if (fd < 0)
        return -1;
    if (write(fd, text, len) != (ssize_t)len || fchmod(fd, 0644) != 0 || fsync(fd) != 0) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (close(fd) != 0 || rename(tmp, dst) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static const char *first_exec(const char *const *cands)
{
    for (; *cands != NULL; cands++)
        if (access(*cands, X_OK) == 0)
            return *cands;
    return NULL;
}

static pid_t spawn(char *const argv[], int out_fd)
{
    pid_t pid = fork();
    if (pid == 0) {
        int null = open("/dev/null", O_RDWR);
        if (null >= 0) {
            dup2(null, 0);
            dup2(out_fd >= 0 ? out_fd : null, 1);
            dup2(out_fd >= 0 ? out_fd : null, 2);
        }
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGHUP, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        execv(argv[0], argv);
        _exit(127);
    }
    return pid;
}

/* Exit code of the child, -1 on a signal or after the timeout. */
static int wait_for(pid_t pid, int timeout_s)
{
    int status, i;
    if (pid < 0)
        return -1;
    for (i = 0; i < timeout_s * 50; i++) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid)
            return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (r < 0 && errno != EINTR)
            return -1;
        nap(20);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    return -1;
}

static int run(int timeout_s, const char *bin, const char *a, const char *b, const char *c)
{
    char *argv[5];
    argv[0] = (char *)bin;
    argv[1] = (char *)a;
    argv[2] = (char *)b;
    argv[3] = (char *)c;
    argv[4] = NULL;
    return wait_for(spawn(argv, -1), timeout_s);
}

/* nginx -t for one config file. Prints the errors nginx reports. */
static int config_ok(const char *conf, int verbose)
{
    char *argv[] = {nginx_bin, "-t", "-q", "-c", (char *)conf, NULL};
    FILE *out = tmpfile();
    char line[512];
    int rc = wait_for(spawn(argv, out != NULL ? fileno(out) : -1), 60);
    if (out != NULL) {
        rewind(out);
        while (rc != 0 && verbose && fgets(line, sizeof line, out) != NULL)
            if (strstr(line, "[emerg]") != NULL)
                fprintf(stderr, "ab-helper: %s", line);
        fclose(out);
    }
    return rc == 0;
}

/* ---- status ------------------------------------------------------------ */

static int report(int code, const char *reason)
{
    char text[512];
    snprintf(text, sizeof text,
             "state=%s\nreason=%s\nrules=%ld\nmax_rules=%ld\nentries=%ld\ncovered=%ld\nskipped=%ld\ncost_us=%ld\n"
             "max_cost_us=%ld\nlimit=%ld\nlimited_at=%lld\nchecked=%lld\n",
             code == NGX_ACTIVE ? "active" : code == NGX_STUCK ? "stuck" : "off", reason, st_rules, MAX_RULES, st_entries,
             st_covered, st_skipped, st_cost, MAX_COST_US, st_limit, st_limited_at, (long long)time(NULL));
    put_file(STATUS_FILE ".tmp", STATUS_FILE, text);
    fputs(text, stdout);
    return code;
}

/* The cost is only measured when the list changes, so go on with the last values. */
static void load_status(void)
{
    char line[128];
    FILE *f = fopen(STATUS_FILE, "r");
    if (f == NULL)
        return;
    while (fgets(line, sizeof line, f) != NULL)
        if (sscanf(line, "rules=%ld", &st_rules) == 1 || sscanf(line, "entries=%ld", &st_entries) == 1
            || sscanf(line, "covered=%ld", &st_covered) == 1 || sscanf(line, "skipped=%ld", &st_skipped) == 1
            || sscanf(line, "cost_us=%ld", &st_cost) == 1 || sscanf(line, "limit=%ld", &st_limit) == 1
            || sscanf(line, "limited_at=%lld", &st_limited_at) == 1)
            continue;
    fclose(f);
}

/* ---- environment ------------------------------------------------------- */

static pid_t nginx_pid(void)
{
    char path[64], comm[32] = "";
    long pid = 0;
    FILE *f = fopen(NGINX_PID, "r");
    if (f == NULL)
        return 0;
    if (fscanf(f, "%ld", &pid) != 1)
        pid = 0;
    fclose(f);
    if (pid <= 1)
        return 0;
    snprintf(path, sizeof path, "/proc/%ld/comm", pid);
    f = fopen(path, "r");
    if (f == NULL)
        return 0;
    if (fgets(comm, sizeof comm, f) == NULL)
        comm[0] = '\0';
    fclose(f);
    return strncmp(comm, "nginx", 5) == 0 ? (pid_t)pid : 0;
}

/*
 * 1 = DSM could not use its config when nginx started and took a minimal one. Then only
 * the plain DSM port answers, without HTTPS and websites. A reload does not change that.
 */
static int emergency_mode(void)
{
    char path[64], buf[1024];
    size_t n, i;
    pid_t pid = nginx_pid();
    FILE *f;
    if (pid == 0)
        return 0;
    snprintf(path, sizeof path, "/proc/%ld/cmdline", (long)pid);
    f = fopen(path, "r");
    if (f == NULL)
        return 0;
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    for (i = 0; i < n; i++)
        if (buf[i] == '\0')
            buf[i] = ' ';
    buf[n] = '\0';
    return strstr(buf, "/nginx.conf.default ") != NULL;
}

/* DSM 7 starts nginx with -c, DSM 6 uses the default path. */
static void find_main_conf(void)
{
    static const char *bins[] = {"/usr/bin/nginx", "/bin/nginx", NULL};
    const char *bin = first_exec(bins);
    char path[64], buf[1024];
    size_t n, i;
    pid_t pid = nginx_pid();
    FILE *f;

    snprintf(nginx_bin, sizeof nginx_bin, "%s", bin != NULL ? bin : "");
    snprintf(main_conf, sizeof main_conf, "/etc/nginx/nginx.conf");
    if (access("/etc/nginx/nginx.conf.run", R_OK) == 0)
        snprintf(main_conf, sizeof main_conf, "/etc/nginx/nginx.conf.run");
    if (pid == 0)
        return;
    snprintf(path, sizeof path, "/proc/%ld/cmdline", (long)pid);
    f = fopen(path, "r");
    if (f == NULL)
        return;
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    for (i = 0; i < n; i++)
        if (buf[i] == '\0')
            buf[i] = ' ';
    buf[n] = '\0';
    {
        char *c = strstr(buf, " -c /etc/nginx/");
        if (c != NULL) {
            c += 4;
            c[strcspn(c, " ")] = '\0';
            if (strstr(c, "..") == NULL && access(c, R_OK) == 0)
                snprintf(main_conf, sizeof main_conf, "%s", c);
            return;
        }
        snprintf(main_conf, sizeof main_conf, "/etc/nginx/nginx.conf");
    }
}

/*
 * Checks that nginx loads both files and finds the plain HTTP port of the DSM
 * interface: the last "listen" before the include of dsm.*.conf.
 */
static int read_hooks(int *dsm_port)
{
    char line[512];
    int http = 0, trusted = 0, port = 0, ssl = 0;
    FILE *f = fopen(main_conf, "r");
    *dsm_port = 0;
    if (f == NULL)
        return -1;
    while (fgets(line, sizeof line, f) != NULL) {
        char *p = line + strspn(line, " \t");
        int v;
        if (strncmp(p, "server {", 8) == 0) {
            port = 0;
            ssl = 0;
        } else if (sscanf(p, "listen %d", &v) == 1 && v > 0 && v < 65536) {
            port = v;
            ssl = strstr(p, " ssl") != NULL;
        } else if (strncmp(p, "include conf.d/dsm.*.conf;", 26) == 0) {
            if (port != 0 && !ssl && *dsm_port == 0)
                *dsm_port = port;
        } else if (strncmp(p, "include conf.d/http.*.conf;", 27) == 0) {
            http = 1;
        } else if (strncmp(p, "set_real_ip_from", 16) == 0 && strstr(p, "127.0.0.1;") != NULL) {
            trusted = 1;
        }
    }
    fclose(f);
    return http && trusted && *dsm_port != 0 ? 0 : -1;
}

/* DSM writes autoblock_attempts="0" when auto block is off, also after a reset. */
static int autoblock_on(void)
{
    char line[1024];
    int on = 0;
    FILE *f = fopen(SYNOINFO, "r");
    if (f == NULL)
        return 0;
    while (fgets(line, sizeof line, f) != NULL) {
        int v;
        if (sscanf(line, "autoblock_attempts=\"%d\"", &v) == 1)
            on = v > 0;
    }
    fclose(f);
    return on;
}

/* ---- rules ------------------------------------------------------------- */

static int hex_text(const char *hex, char *dst, size_t len)
{
    size_t n = strlen(hex), i;
    if (n % 2 != 0 || n / 2 >= len)
        return -1;
    for (i = 0; i < n / 2; i++) {
        unsigned int c;
        if (!isxdigit((unsigned char)hex[i * 2]) || sscanf(hex + i * 2, "%2x", &c) != 1 || c == 0)
            return -1;
        dst[i] = (char)c;
    }
    dst[i] = '\0';
    return 0;
}

/*
 * Reads the block list. The text columns arrive hex-encoded, so their content
 * can neither break the line format nor reach the nginx config unchecked.
 * Returns NULL, or the reason why the list cannot be used.
 */
static const char *read_db(const char *sqlite, const char *db, struct net_list *allow, struct net_list *deny)
{
    char sql[768], line[2048];
    char *argv[] = {(char *)sqlite, "-batch", "-cmd", ".timeout 20000", "-cmd", ".headers off", (char *)db, sql, NULL};
    int p[2], bad_line = 0, bad_allow = 0;
    pid_t pid;
    FILE *f;

    /* sqlite3 would create a missing file */
    if (access(db, R_OK) != 0 || pipe(p) != 0)
        return "db_unreadable";
    snprintf(sql, sizeof sql,
             "SELECT CAST(Deny AS INTEGER)||' '||ifnull(CAST(Type AS INTEGER),0)||' '||CAST(ExpireTime AS INTEGER)"
             "||' '||ifnull(RecordTime IN (SELECT RecordTime FROM AutoBlockIP GROUP BY RecordTime HAVING count(*)<=" OWN_MAX "),0)"
             "||' '||hex(substr(IP,1,60))||' '||hex(CASE WHEN Type IN (2,3) THEN substr(ifnull(Meta,''),1,60) ELSE '' END) "
             "FROM AutoBlockIP WHERE Deny=0 OR ExpireTime=0 OR ExpireTime>%lld",
             (long long)time(NULL));
    pid = fork();
    if (pid == 0) {
        int null = open("/dev/null", O_RDWR);
        dup2(null, 0);
        dup2(p[1], 1);
        dup2(null, 2);
        close(p[0]);
        close(p[1]);
        execv(sqlite, argv);
        _exit(127);
    }
    close(p[1]);
    f = pid > 0 ? fdopen(p[0], "r") : NULL;
    if (f == NULL) {
        close(p[0]);
        wait_for(pid, 1);
        return "db_unreadable";
    }
    while (fgets(line, sizeof line, f) != NULL) {
        char hip[160] = "", hmeta[160] = "", ip[80], meta[80];
        int is_deny, type, own;
        long long expire;
        size_t first = deny->n;
        if (sscanf(line, "%d %d %lld %d %159s %159s", &is_deny, &type, &expire, &own, hip, hmeta) < 4) {
            bad_line = 1;
            break;
        }
        if (hex_text(hip, ip, sizeof ip) != 0 || hex_text(hmeta, meta, sizeof meta) != 0
            || net_add_row(is_deny ? deny : allow, type, ip, meta, expire) != 0) {
            if (is_deny)
                st_skipped++;
            else
                bad_allow = 1;
        }
        for (; first < deny->n; first++) {
            deny->v[first].own = own != 0;
            /* a range can need several rules, but it is one entry */
            deny->v[first].count = first + 1 == deny->n;
        }
        if (deny->n > (size_t)MAX_RULES * 2)
            break;
    }
    fclose(f);
    if (wait_for(pid, 30) != 0 && deny->n <= (size_t)MAX_RULES * 2)
        return "db_unreadable";
    if (bad_line)
        return "db_unreadable";
    if (bad_allow)
        return "allow_list_unreadable";
    return NULL;
}

/*
 * Local networks. Devices in the LAN often use public IPv6 addresses, so the
 * /64 of every global address of this device is added as well.
 */
static int add_local(struct net_list *allow)
{
    static const char *fixed[] = {
        "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
        "100.64.0.0/10", "::1", "fe80::/10", "fc00::/7", NULL
    };
    struct ifaddrs *all, *i;
    struct net n;
    int k;
    for (k = 0; fixed[k] != NULL; k++)
        if (net_parse(fixed[k], &n) != 0 || net_add(allow, &n, 0) != 0)
            return -1;
    if (getifaddrs(&all) != 0)
        return -1;
    for (i = all; i != NULL; i = i->ifa_next) {
        char text[INET6_ADDRSTRLEN + 4];
        const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)(const void *)i->ifa_addr;
        if (s == NULL || s->sin6_family != AF_INET6 || (s->sin6_addr.s6_addr[0] & 0xe0) != 0x20)
            continue;
        if (inet_ntop(AF_INET6, &s->sin6_addr, text, INET6_ADDRSTRLEN) == NULL)
            continue;
        strcat(text, "/64");
        if (net_parse(text, &n) != 0 || net_add(allow, &n, 0) != 0) {
            freeifaddrs(all);
            return -1;
        }
    }
    freeifaddrs(all);
    return 0;
}

/* The expiry in the comment lets the next run tell expired from unblocked. */
static int write_list(const char *path, const struct net_list *allow, const struct net_list *deny)
{
    char ip[80];
    size_t i;
    int fd, bad = 0;
    FILE *f;
    unlink(path);
    fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0644);
    if (fd < 0)
        return -1;
    f = fdopen(fd, "w");
    if (f == NULL) {
        close(fd);
        return -1;
    }
    fputs("# Written by AutoBan, do not edit\n", f);
    for (i = 0; i < allow->n && !bad; i++) {
        bad = net_format(&allow->v[i].n, ip, sizeof ip) != 0;
        fprintf(f, "allow %s;\n", ip);
    }
    for (i = 0; i < deny->n && !bad; i++) {
        bad = net_format(&deny->v[i].n, ip, sizeof ip) != 0;
        fprintf(f, "deny %s; #%lld\n", ip, deny->v[i].expire);
    }
    if (ferror(f) || fflush(f) != 0)
        bad = 1;
    if (fclose(f) != 0)
        bad = 1;
    if (bad)
        unlink(path);
    return bad ? -1 : 0;
}

static int read_list(const char *path, struct net_list *allow, struct net_list *deny)
{
    char line[256];
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return -1;
    while (fgets(line, sizeof line, f) != NULL) {
        char verb[8], ip[80];
        long long expire = 0;
        struct net n;
        if (line[0] == '#')
            continue;
        if (sscanf(line, "%7s %79[^;]; #%lld", verb, ip, &expire) < 2 || net_parse(ip, &n) != 0
            || net_add(verb[0] == 'a' ? allow : deny, &n, expire) != 0) {
            fclose(f);
            return -1;
        }
    }
    fclose(f);
    return 0;
}

static int same_nets(const struct net_list *a, const struct net_list *b)
{
    size_t i;
    if (a->n != b->n)
        return 0;
    for (i = 0; i < a->n; i++)
        if (net_cmp(&a->v[i].n, &b->v[i].n) != 0)
            return 0;
    return 1;
}

/* ---- HTTP -------------------------------------------------------------- */

static int dial(int port, const char *unix_path)
{
    struct timeval tv = {5, 0};
    int fd, rc;
    if (unix_path != NULL) {
        struct sockaddr_un u;
        memset(&u, 0, sizeof u);
        u.sun_family = AF_UNIX;
        snprintf(u.sun_path, sizeof u.sun_path, "%s", unix_path);
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
            return -1;
        rc = connect(fd, (struct sockaddr *)&u, sizeof u);
    } else {
        struct sockaddr_in s;
        memset(&s, 0, sizeof s);
        s.sin_family = AF_INET;
        s.sin_port = htons((unsigned short)port);
        s.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
            return -1;
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        rc = connect(fd, (struct sockaddr *)&s, sizeof s);
    }
    if (rc != 0) {
        close(fd);
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return fd;
}

/* One request on an open connection. Returns the HTTP status, 0 on failure. */
static int request(int fd, const char *path, const char *visitor, int keep)
{
    char buf[4096], *body, *len;
    size_t n = 0;
    long want = 0, have;
    int status = 0;
    int w = snprintf(buf, sizeof buf,
                     "GET %s HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: %s\r\nConnection: %s\r\n\r\n", path,
                     visitor, keep ? "keep-alive" : "close");
    if (send(fd, buf, (size_t)w, MSG_NOSIGNAL) != w)
        return 0;
    for (;;) {
        ssize_t r = recv(fd, buf + n, sizeof buf - 1 - n, 0);
        if (r <= 0)
            break;
        n += (size_t)r;
        buf[n] = '\0';
        if (strstr(buf, "\r\n\r\n") != NULL || n == sizeof buf - 1)
            break;
    }
    buf[n] = '\0';
    if (sscanf(buf, "HTTP/%*s %d", &status) != 1)
        return 0;
    if (!keep)
        return status;
    body = strstr(buf, "\r\n\r\n");
    len = strcasestr(buf, "\r\nContent-Length:");
    if (body == NULL || len == NULL || len > body || sscanf(len + 17, "%ld", &want) != 1)
        return 0;
    have = (long)(n - (size_t)(body + 4 - buf));
    while (have < want) {
        ssize_t r = recv(fd, buf, sizeof buf, 0);
        if (r <= 0)
            return 0;
        have += r;
    }
    return status;
}

static int status_of(int port, const char *unix_path, const char *path, const char *visitor)
{
    int fd = dial(port, unix_path);
    int s;
    if (fd < 0)
        return 0;
    s = request(fd, path, visitor, 0);
    close(fd);
    return s;
}

/* ---- trial in a separate nginx ----------------------------------------- */

static void trial_clean(void)
{
    static const char *files[] = {"nginx.conf", "nginx.tmp", "pid", "error.log", "with.sock", "without.sock", NULL};
    static const char *dirs[] = {"a", "b", "c", "d", "e", NULL};
    char path[PATH_MAX];
    int i;
    for (i = 0; files[i] != NULL; i++) {
        snprintf(path, sizeof path, TRIAL "/%s", files[i]);
        unlink(path);
    }
    for (i = 0; dirs[i] != NULL; i++) {
        snprintf(path, sizeof path, TRIAL "/%s", dirs[i]);
        rmdir(path);
    }
    rmdir(TRIAL);
}

/*
 * Starts the trial nginx below a keeper process that waits on a pipe. When the
 * pipe closes, because the trial is over or because this process was killed,
 * the keeper stops nginx and cleans up. PR_SET_PDEATHSIG is not enough, it
 * gets lost when nginx enters its AppArmor profile.
 */
static pid_t start_trial(int *hold)
{
    char *argv[] = {nginx_bin, "-c", TRIAL "/nginx.conf", NULL};
    char c;
    int p[2];
    pid_t keeper, nginx;
    if (pipe2(p, O_CLOEXEC) != 0)
        return -1;
    keeper = fork();
    if (keeper != 0) {
        close(p[0]);
        *hold = p[1];
        return keeper;
    }
    close(p[1]);
    signal(SIGTERM, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    nginx = spawn(argv, -1);
    while (read(p[0], &c, 1) < 0 && errno == EINTR)
        ;
    if (nginx > 0) {
        kill(nginx, SIGTERM);
        wait_for(nginx, 10);
    }
    trial_clean();
    _exit(0);
}

/* Mean time of 100 requests in microseconds, negative on failure. */
static double batch(const char *sock)
{
    int fd = dial(0, sock);
    double t;
    int i;
    if (fd < 0)
        return -1;
    t = now_us();
    for (i = 0; i < 100; i++) {
        if (request(fd, "/", "198.18.0.1", 1) == 0) {
            close(fd);
            return -1;
        }
    }
    t = now_us() - t;
    close(fd);
    return t / 100;
}

/*
 * Loads the new list into a separate, short-lived nginx: checks the syntax,
 * that the rules work, and what they cost per request on this device. The
 * running nginx is not involved. The best of several short runs counts, so a
 * busy device does not shorten the list by accident.
 */
static const char *trial(int test_blocked)
{
    static const char conf[] =
        "daemon off;\nworker_processes 1;\npid " TRIAL "/pid;\nerror_log " TRIAL "/error.log crit;\n"
        "events { worker_connections 64; }\n"
        "http {\n"
        "access_log off;\nlog_not_found off;\nkeepalive_requests 100000;\n"
        "real_ip_header X-Forwarded-For;\nset_real_ip_from unix:;\n"
        "client_body_temp_path " TRIAL "/a;\nproxy_temp_path " TRIAL "/b;\nfastcgi_temp_path " TRIAL "/c;\n"
        "scgi_temp_path " TRIAL "/d;\nuwsgi_temp_path " TRIAL "/e;\n"
        "include " LIST_NEW ";\n"
        "root /nonexistent;\n"
        "server { listen unix:" TRIAL "/with.sock; }\n"
        "server { listen unix:" TRIAL "/without.sock; allow all; }\n"
        "}\n";
    const char *with = TRIAL "/with.sock", *without = TRIAL "/without.sock";
    const char *reason = NULL;
    double best_with = 0, best_without = 0;
    struct stat st;
    pid_t keeper;
    int hold = -1, i;

    if (lstat(TRIAL_PARENT, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & 022) != 0)
        return "trial_failed";
    trial_clean();
    if (mkdir(TRIAL, 0700) != 0 || put_file(TRIAL "/nginx.tmp", TRIAL "/nginx.conf", conf) != 0) {
        trial_clean();
        return "trial_failed";
    }
    if (!config_ok(TRIAL "/nginx.conf", 1)) {
        trial_clean();
        return "list_rejected";
    }
    keeper = start_trial(&hold);
    for (i = 0; i < 250 && status_of(0, without, "/", TEST_LAN) == 0; i++)
        nap(20);
    if (i == 250)
        reason = "trial_failed";
    else if (status_of(0, with, "/", TEST_LAN) != 404
             || (test_blocked && status_of(0, with, "/", TEST_BLOCKED) != 403)
             || status_of(0, without, "/", TEST_BLOCKED) != 404)
        reason = "trial_wrong_answer";
    /* Over the limit? Go on for some seconds, the device may be busy just now. */
    for (i = 0; i < 18 && reason == NULL && (i < 6 || best_with - best_without > (double)MAX_COST_US); i++) {
        double a, b;
        if (i >= 6)
            nap(400);
        a = batch(with);
        b = batch(without);
        if (a < 0 || b < 0)
            reason = "trial_failed";
        if (i == 0 || a < best_with)
            best_with = a;
        if (i == 0 || b < best_without)
            best_without = b;
    }
    if (hold >= 0)
        close(hold);
    if (keeper > 0)
        wait_for(keeper, 15);
    trial_clean();
    if (reason != NULL)
        return reason;
    st_cost = best_with > best_without ? (long)(best_with - best_without + 0.5) : 0;
    return st_cost > MAX_COST_US ? "too_slow" : NULL;
}

/* ---- live nginx -------------------------------------------------------- */

static int service(const char *verb)
{
    static const char *systemctl[] = {"/usr/bin/systemctl", "/bin/systemctl", NULL};
    static const char *initctl[] = {"/sbin/initctl", "/usr/sbin/initctl", NULL};
    const char *bin = first_exec(systemctl);
    if (bin == NULL)
        bin = first_exec(initctl);
    if (bin == NULL)
        return -1;
    return run(120, bin, verb, "nginx", NULL);
}

/*
 * Start time of the newest child of the nginx master in clock ticks, 0 = none.
 * *old counts the children started up to "before" that still take requests.
 */
static unsigned long long newest_worker(unsigned long long before, int *old)
{
    unsigned long long newest = 0;
    long master = (long)nginx_pid();
    struct dirent *e;
    DIR *d = master != 0 ? opendir("/proc") : NULL;
    *old = 0;
    if (d == NULL)
        return 0;
    while ((e = readdir(d)) != NULL) {
        char path[300], buf[1024], *p;
        unsigned long long start;
        long ppid;
        size_t n;
        FILE *f;
        if (!isdigit((unsigned char)e->d_name[0]))
            continue;
        snprintf(path, sizeof path, "/proc/%s/stat", e->d_name);
        f = fopen(path, "r");
        if (f == NULL)
            continue;
        n = fread(buf, 1, sizeof buf - 1, f);
        fclose(f);
        buf[n] = '\0';
        p = strrchr(buf, ')'); /* the name can contain blanks */
        if (p == NULL
            || sscanf(p + 1, " %*c %ld %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %llu", &ppid,
                      &start) != 2
            || ppid != master)
            continue;
        if (start > newest)
            newest = start;
        if (start > before)
            continue;
        snprintf(path, sizeof path, "/proc/%s/cmdline", e->d_name);
        f = fopen(path, "r");
        if (f == NULL)
            continue;
        n = fread(buf, 1, sizeof buf - 1, f);
        fclose(f);
        buf[n] = '\0';
        if (n > 0 && strstr(buf, "shutting down") == NULL)
            (*old)++;
    }
    closedir(d);
    return newest;
}

/* 1 = a socket file nobody listens on any more */
static int socket_is_stale(const char *path)
{
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    struct stat st;
    char line[512];
    int fd, refused, used = 0;
    FILE *f;
    if (strncmp(path, "/run/", 5) != 0 || strstr(path, "..") != NULL || strlen(path) >= sizeof sa.sun_path
        || lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode))
        return 0;
    strcpy(sa.sun_path, path);
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return 0;
    refused = connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0 && errno == ECONNREFUSED;
    close(fd);
    f = refused ? fopen("/proc/net/unix", "r") : NULL;
    if (f == NULL)
        return 0;
    while (fgets(line, sizeof line, f) != NULL) {
        char *p = strstr(line, path);
        if (p != NULL && p[strcspn(p, " \n")] != '\0' && strcspn(p, " \n") == strlen(path))
            used = 1;
    }
    fclose(f);
    return !used;
}

/*
 * After a crash nginx leaves its unix sockets behind, e.g. the one of Web
 * Station on DSM 7. From then on every reload fails with "Address already in
 * use", but systemd reports success. Returns the number of removed sockets.
 */
static int free_stale_sockets(void)
{
    char *argv[] = {nginx_bin, "-T", "-q", "-c", main_conf, NULL};
    char line[512];
    int n = 0;
    FILE *out = tmpfile();
    if (out == NULL)
        return 0;
    if (wait_for(spawn(argv, fileno(out)), 60) == 0) {
        rewind(out);
        while (fgets(line, sizeof line, out) != NULL) {
            char path[128], *p = line;
            /* also finds "server { listen unix:...; }" on one line */
            while ((p = strstr(p, "listen")) != NULL) {
                p += 6;
                if (sscanf(p, "%*[ \t\"']unix:%127[^; \t\"'\n]", path) == 1 && socket_is_stale(path)
                    && unlink(path) == 0) {
                    note("removed the unused socket %s, it blocked nginx", path);
                    n++;
                }
            }
        }
    }
    fclose(out);
    return n;
}

/*
 * The exit code of the service manager says nothing about the result: nginx
 * silently keeps its old config when it cannot use the new one. Only new
 * workers prove that the reload took place. The old ones go on answering for
 * a moment, so wait until the last of them has stopped taking requests.
 */
static int reload(void)
{
    int i, old;
    unsigned long long before = newest_worker(0, &old);
    if (service("reload") != 0) {
        note("reload failed");
        return -1;
    }
    for (i = 0; i < 200; i++) {
        if (newest_worker(before, &old) > before && old == 0) {
            unlink(STUCK_FILE);
            return 0;
        }
        nap(100);
        /* nginx tries for 2.5 s to get an address */
        if (i == 40 && free_stale_sockets() > 0 && service("reload") != 0)
            break;
    }
    note("nginx did not take over the new config");
    return -1;
}

/* Sends a signal to the nginx workers that no longer have a master. Returns their number. */
static int signal_orphans(int sig)
{
    struct stat bin, exe;
    struct dirent *e;
    int n = 0;
    DIR *d = stat(nginx_bin, &bin) == 0 ? opendir("/proc") : NULL;
    if (d == NULL)
        return 0;
    while ((e = readdir(d)) != NULL) {
        char path[300], buf[1024], *p;
        long pid = atol(e->d_name), ppid;
        size_t len;
        FILE *f;
        if (pid <= 1)
            continue;
        snprintf(path, sizeof path, "/proc/%ld/exe", pid);
        /* nginx in a container has another file and another parent */
        if (stat(path, &exe) != 0 || exe.st_ino != bin.st_ino || exe.st_dev != bin.st_dev)
            continue;
        snprintf(path, sizeof path, "/proc/%ld/stat", pid);
        f = fopen(path, "r");
        if (f == NULL)
            continue;
        len = fread(buf, 1, sizeof buf - 1, f);
        fclose(f);
        buf[len] = '\0';
        p = strrchr(buf, ')');
        if (p == NULL || sscanf(p, ") %*c %ld", &ppid) != 1 || ppid != 1)
            continue;
        snprintf(path, sizeof path, "/proc/%ld/cmdline", pid);
        f = fopen(path, "r");
        if (f == NULL)
            continue;
        len = fread(buf, 1, sizeof buf - 1, f);
        fclose(f);
        buf[len] = '\0';
        if (strncmp(buf, "nginx: worker process", 21) == 0 && kill((pid_t)pid, sig) == 0)
            n++;
    }
    closedir(d);
    return n;
}

/*
 * On DSM 6 the workers outlive a crashed master. They keep the ports, so nginx cannot
 * start, and they keep our old rules. Only called if the config is fine, because they
 * still serve the DSM interface.
 */
static void end_orphans(void)
{
    int i;
    if (signal_orphans(SIGTERM) == 0)
        return;
    note("ended the workers that a crashed nginx left behind");
    for (i = 0; i < 30 && signal_orphans(0) > 0; i++)
        nap(100);
    if (i == 30)
        signal_orphans(SIGKILL);
}

static int nginx_gone(void)
{
    int i;
    /* DSM restarts nginx itself now and then, so give it a moment */
    for (i = 0; i < 25; i++) {
        if (nginx_pid() != 0)
            return 0;
        nap(200);
    }
    return 1;
}

/* The exemption goes last, so there is never a list without it. */
static int unlink_all(void)
{
    int had = exists(CONF_HTTP) || exists(LIST);
    int any = had || exists(CONF_DSM);
    unlink(STAMP);
    unlink(STAMP ".tmp");
    unlink(TESTED);
    unlink(TESTED ".tmp");
    unlink(LIST);
    unlink(LIST_NEW);
    unlink(LIST_PREV);
    unlink(CONF_HTTP);
    unlink(CONF_DSM);
    unlink(CONF_TMP);
    rmdir(RUN_DIR);
    return any;
}

/* DSM stops nginx itself then, and it must not be started again. */
static int shutting_down(void)
{
    static const char *systemctl[] = {"/usr/bin/systemctl", "/bin/systemctl", NULL};
    static const char *runlevel[] = {"/usr/sbin/runlevel", "/sbin/runlevel", NULL};
    const char *bin = first_exec(systemctl);
    char *argv[] = {(char *)bin, "is-system-running", NULL};
    char line[64] = "";
    int down = 0;
    FILE *out = tmpfile();
    if (out == NULL)
        return 0;
    if (bin == NULL) {
        argv[0] = (char *)first_exec(runlevel);
        argv[1] = NULL;
    }
    if (argv[0] != NULL) {
        wait_for(spawn(argv, fileno(out)), 10);
        rewind(out);
        if (fgets(line, sizeof line, out) != NULL) {
            char *level = strrchr(line, ' '); /* "1 6": the level before and now */
            down = bin != NULL ? strncmp(line, "stopping", 8) == 0 : level != NULL && (level[1] == '0' || level[1] == '6');
        }
    }
    fclose(out);
    return down;
}

/* Makes nginx forget rules whose files were just removed. */
static void forget_rules(void)
{
    int i, done = 0;
    note("rules removed");
    /* set first, so that an abort is noticed by the next run */
    put_file(STUCK_FILE ".tmp", STUCK_FILE, "");
    if (nginx_gone()) {
        if (shutting_down()) {
            note("the system is shutting down, nginx stays off");
            return;
        }
        note("nginx was not running, starting it");
        if (config_ok(main_conf, 1))
            end_orphans();
        free_stale_sockets();
        done = service("start") == 0;
    } else if (!config_ok(main_conf, 1)) {
        note("another file breaks the nginx config, no reload");
    } else if (emergency_mode() && !shutting_down()) {
        /* Our rules may be the reason. Only once: without our files nobody gets here again. */
        note("DSM runs nginx with its emergency config, restarting it");
        /* nginx cannot start as long as sockets of the crashed one exist */
        free_stale_sockets();
        done = service("restart") == 0 && !nginx_gone();
        if (!done && nginx_gone()) {
            free_stale_sockets();
            done = service("start") == 0 && !nginx_gone();
        }
    } else {
        done = reload() == 0;
    }
    if (!done)
        return;
    unlink(STUCK_FILE);
    /* DSM can reload nginx at the same time */
    for (i = 0; i < 25 && status_of(80, NULL, TEST_PATH, TEST_BLOCKED) == 403; i++)
        nap(200);
}

static int report_off(const char *reason)
{
    return report(exists(STUCK_FILE) ? NGX_STUCK : NGX_OFF, reason);
}

static int off(const char *reason)
{
    if (unlink_all() || exists(STUCK_FILE))
        forget_rules();
    /* Without nginx every test fails. That says nothing about the rules. */
    return report_off(shutting_down() ? "shutting_down" : reason);
}

struct live {
    int dsm_port;
    int dsm_before; /* answer of the DSM interface without a change of ours */
    int web;        /* 1 = port 80 serves TEST_PATH and can show the block */
    int blocked;    /* 1 = TEST_BLOCKED is not in the user's allow list */
};

static unsigned long long hash_stat(unsigned long long h, const struct stat *st)
{
    unsigned long long v[] = {(unsigned long long)st->st_dev, (unsigned long long)st->st_ino, (unsigned long long)st->st_size,
                              (unsigned long long)st->st_mtim.tv_sec, (unsigned long long)st->st_mtim.tv_nsec};
    size_t i;
    for (i = 0; i < sizeof v / sizeof *v; i++)
        h = (h ^ v[i]) * 1099511628211ULL;
    return h ^ h >> 32;
}

/* Changes with our rules, any file of the nginx config and a restart of nginx. */
static unsigned long long config_hash(void)
{
    static const char *dirs[] = {CONF_D, "/etc/nginx/sites-enabled"};
    unsigned long long h = 14695981039346656037ULL, sum = 0;
    char path[PATH_MAX];
    struct dirent *e;
    struct stat st;
    size_t i;
    DIR *d;
    if (stat(main_conf, &st) == 0)
        h = hash_stat(h, &st);
    if (stat(LIST, &st) == 0)
        h = hash_stat(h, &st);
    for (i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        d = opendir(dirs[i]);
        if (d == NULL)
            continue;
        /* a sum, because the order of the entries is not fixed */
        while ((e = readdir(d)) != NULL) {
            snprintf(path, sizeof path, "%s/%s", dirs[i], e->d_name);
            if (e->d_name[0] != '.' && stat(path, &st) == 0)
                sum += hash_stat(14695981039346656037ULL, &st);
        }
        closedir(d);
    }
    return ((h ^ sum) * 1099511628211ULL ^ (unsigned long long)nginx_pid()) * 1099511628211ULL;
}

static int web_test_due(unsigned long long hash)
{
    unsigned long long old = 0;
    long long at = 0, now = (long long)time(NULL);
    int n;
    FILE *f = fopen(TESTED, "r");
    if (f == NULL)
        return 1;
    n = fscanf(f, "%llx %lld", &old, &at);
    fclose(f);
    return n != 2 || old != hash || at > now || now - at >= TEST_WEB_S;
}

/*
 * The DSM interface must answer the blocked address as before, websites must not.
 * Returns NULL, or what is wrong. "dsm_silent": DSM did not answer at all for the
 * whole time. Rules answer with an error page, so this is usually a busy device.
 */
static const char *live_test(const struct live *l)
{
    unsigned long long hash = config_hash();
    int dsm = 0, lan = 0, web = 0, test_web = l->web && l->blocked && web_test_due(hash);
    char text[64];
    double end = now_us() + 15e6;
    while (now_us() < end) {
        dsm = status_of(l->dsm_port, NULL, "/", TEST_BLOCKED);
        lan = l->web ? status_of(80, NULL, TEST_PATH, TEST_LAN) : 200;
        web = test_web ? status_of(80, NULL, TEST_PATH, TEST_BLOCKED) : 403;
        if (dsm == l->dsm_before && dsm != 403 && dsm != 0 && lan == 200 && web == 403) {
            /* Without the file the next check simply tests again. */
            if (test_web) {
                snprintf(text, sizeof text, "%llx %lld\n", hash, (long long)time(NULL));
                put_file(TESTED ".tmp", TESTED, text);
            }
            return NULL;
        }
        nap(200);
    }
    unlink(TESTED);
    note("self-test failed: dsm %d (before %d), local %d, blocked %d", dsm, l->dsm_before, lan, web);
    return dsm == 0 && lan != 403 ? "dsm_silent" : "self_test_failed";
}

/* For rules that have worked before: a silent DSM is then not their fault. */
static int keep_or_pause(const struct live *l)
{
    const char *reason = live_test(l);
    if (reason == NULL)
        return 0;
    return off(strcmp(reason, "dsm_silent") == 0 ? "dsm_no_answer" : reason);
}

static int activate(void)
{
    return config_ok(main_conf, 1) && reload() == 0;
}

static int take_lock(void)
{
    int i, fd = open(LOCK_FILE, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    for (i = 0; i < 300; i++) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0)
            return fd;
        nap(200);
    }
    close(fd);
    return -1;
}

static int begin(void)
{
    if (geteuid() != 0) {
        note("needs root");
        return -1;
    }
    /* files must belong to root, not to the package group */
    if (setgid(0) != 0)
        return -1;
    umask(022);
    signal(SIGPIPE, SIG_IGN);
    if (take_lock() < 0) {
        note("another run is still busy");
        return -1;
    }
    find_main_conf();
    return 0;
}

int nginx_guard_remove(void)
{
    if (begin() != 0)
        return 1;
    /* This also forgets the limit, turning it on again starts with the full list. */
    if (off("removed") == NGX_STUCK)
        return NGX_STUCK;
    return exists(CONF_HTTP) || exists(CONF_DSM) || exists(LIST) ? 1 : 0;
}

int nginx_guard_status(void)
{
    char line[256], reason[64] = "unknown";
    FILE *f = fopen(STATUS_FILE, "r");
    int installed = exists(CONF_HTTP) && exists(CONF_DSM) && exists(LIST);
    int stuck = !installed && exists(STUCK_FILE);
    if (f == NULL) {
        printf("state=off\nreason=not_applied\n");
        return NGX_OFF;
    }
    while (fgets(line, sizeof line, f) != NULL) {
        if (strncmp(line, "state=", 6) == 0) {
            if (!installed)
                strcpy(line, stuck ? "state=stuck\n" : "state=off\n");
        } else if (!installed && strcmp(line, "reason=ok\n") == 0) {
            snprintf(reason, sizeof reason, "files_missing");
            strcpy(line, "reason=files_missing\n");
        }
        fputs(line, stdout);
    }
    fclose(f);
    return installed ? NGX_ACTIVE : stuck ? NGX_STUCK : NGX_OFF;
}

const char *nginx_guard_lists(const char *sqlite, const char *db, struct net_list *allow, struct net_list *deny)
{
    const char *reason = read_db(sqlite, db, allow, deny);
    if (reason != NULL)
        return reason;
    if (add_local(allow) != 0)
        return "local_networks";
    net_sort_unique(allow);
    net_sort_unique(deny);
    return NULL;
}

int nginx_guard_rules(struct net_list *deny, struct stat *seen)
{
    struct net_list allow = {0}, now = {0};
    struct stat st;
    if (stat(LIST, &st) != 0) {
        net_free(deny);
        memset(seen, 0, sizeof *seen);
        return 0;
    }
    if (st.st_ino == seen->st_ino && st.st_mtime == seen->st_mtime && st.st_size == seen->st_size)
        return 0;
    /* A list that disappears while it is read is noticed next time. */
    if (read_list(LIST, &allow, &now) != 0)
        memset(&st, 0, sizeof st);
    net_free(&allow);
    net_free(deny);
    *deny = now;
    *seen = st;
    return 1;
}

/* Inodes of the sockets a process has open. */
static size_t socket_inodes(pid_t pid, unsigned long *inode, size_t max)
{
    char dir[64], path[64 + 256], link[64];
    struct dirent *e;
    size_t n = 0;
    DIR *d;
    snprintf(dir, sizeof dir, "/proc/%ld/fd", (long)pid);
    d = opendir(dir);
    if (d == NULL)
        return 0;
    while (n < max && (e = readdir(d)) != NULL) {
        ssize_t len;
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        len = readlink(path, link, sizeof link - 1);
        if (len <= 0)
            continue;
        link[len] = '\0';
        if (sscanf(link, "socket:[%lu]", &inode[n]) == 1)
            n++;
    }
    closedir(d);
    return n;
}

void nginx_guard_web_ports(unsigned char web[65536])
{
    static const char *tables[] = {"/proc/net/tcp", "/proc/net/tcp6"};
    static unsigned long inode[4096];
    char line[512];
    int i;
    size_t n = 0, k;
    pid_t pid = nginx_pid();
    FILE *f;

    memset(web, 0, 65536);
    web[80] = web[443] = 1; /* also while nginx is down */
    if (pid != 0)
        n = socket_inodes(pid, inode, sizeof inode / sizeof *inode);
    for (i = 0; i < 2 && n > 0; i++) {
        f = fopen(tables[i], "r");
        if (f == NULL)
            continue;
        while (fgets(line, sizeof line, f) != NULL) {
            unsigned int port, state;
            unsigned long ino;
            if (sscanf(line, " %*d: %*[0-9A-Fa-f]:%x %*[0-9A-Fa-f]:%*x %x %*s %*s %*s %*s %*s %lu", &port, &state, &ino) != 3
                || state != 0x0a || port > 65535)
                continue;
            for (k = 0; k < n; k++)
                if (inode[k] == ino)
                    web[port] = 1;
        }
        fclose(f);
    }
    find_main_conf();
    f = fopen(main_conf, "r");
    if (f == NULL)
        return;
    hit_dsm_ports(f, web);
    fclose(f);
}

int nginx_guard_lookup(const char *sqlite, const char *db, const char *address)
{
    struct net_list allow = {0}, deny = {0};
    struct net a;
    if (net_parse(address, &a) != 0 || nginx_guard_lists(sqlite, db, &allow, &deny) != NULL)
        return 1;
    puts(net_contains(&allow, &a) ? "allowed" : net_contains(&deny, &a) ? "blocked" : "none");
    return 0;
}

/* ---- short check --------------------------------------------------------
 *
 * Reading and sorting a big list every minute is a waste as long as nothing has
 * changed. The stamp describes the block list, the local networks and the rules
 * as they were at the last complete check. If all of that is the same, only the
 * state of the device and nginx is checked. When in doubt the check is complete.
 */

struct seen {
    struct stat db;
    unsigned long long local; /* hash of the local networks */
    int ok;                   /* 0 = a change could go unnoticed, do not rely on it */
};

static void look(const char *db, struct seen *s)
{
    struct net_list l = {0};
    char wal[PATH_MAX];
    long long now = (long long)time(NULL);
    size_t i, k;
    memset(s, 0, sizeof *s);
    if (stat(db, &s->db) != 0 || add_local(&l) != 0) {
        net_free(&l);
        return;
    }
    net_sort_unique(&l);
    s->local = 14695981039346656037ULL;
    for (i = 0; i < l.n; i++) {
        for (k = 0; k < 16; k++)
            s->local = (s->local ^ l.v[i].n.a[k]) * 1099511628211ULL;
        s->local = (s->local ^ l.v[i].n.v6) * 1099511628211ULL;
        s->local = (s->local ^ l.v[i].n.bits) * 1099511628211ULL;
    }
    net_free(&l);
    /* Two writes in the same tick have the same time, so wait until it has passed. */
    snprintf(wal, sizeof wal, "%s-wal", db);
    s->ok = now - (long long)s->db.st_mtime >= 2 && now - (long long)s->db.st_ctime >= 2 && !exists(wal);
}

static int stamp_text(const struct seen *s, char *dst, size_t len)
{
    struct stat l;
    int n;
    if (!s->ok || stat(LIST, &l) != 0)
        return -1;
    n = snprintf(dst, len, "db %llu %llu %lld %lld.%09ld %lld.%09ld list %llu %lld %lld.%09ld local %llx",
                 (unsigned long long)s->db.st_dev, (unsigned long long)s->db.st_ino, (long long)s->db.st_size,
                 (long long)s->db.st_mtim.tv_sec, (long)s->db.st_mtim.tv_nsec, (long long)s->db.st_ctim.tv_sec,
                 (long)s->db.st_ctim.tv_nsec, (unsigned long long)l.st_ino, (long long)l.st_size,
                 (long long)l.st_mtim.tv_sec, (long)l.st_mtim.tv_nsec, s->local);
    return n > 0 && (size_t)n < len ? 0 : -1;
}

/* "until" is the time at which the next complete check is due. */
static void write_stamp(const struct seen *s, int blocked, long long until)
{
    char key[512], text[640];
    unlink(STAMP);
    if (stamp_text(s, key, sizeof key) != 0)
        return;
    snprintf(text, sizeof text, "%s\n%lld %lld %d\n", key, (long long)time(NULL), until, blocked);
    put_file(STAMP ".tmp", STAMP, text);
}

static int stamp_valid(const struct seen *s, int *blocked)
{
    char key[512], line[512] = "";
    long long from = 0, until = 0, now = (long long)time(NULL);
    int ok = 0;
    FILE *f = fopen(STAMP, "r");
    if (f == NULL)
        return 0;
    if (stamp_text(s, key, sizeof key) == 0 && fgets(line, sizeof line, f) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        ok = strcmp(line, key) == 0 && fscanf(f, "%lld %lld %d", &from, &until, blocked) == 3 && from <= now && now < until;
    }
    fclose(f);
    return ok;
}

/* ---- apply --------------------------------------------------------------- */

/* Puts as many rules into "use" as the limit allows. The allow list always stays complete. */
static int shorten(const struct net_list *allow, const struct net_list *deny, long limit, struct net_list *use)
{
    long keep = limit - (long)allow->n;
    size_t i;
    net_free(use);
    if (keep < (long)deny->n && keep < MIN_RULES)
        return -1;
    if (net_pick(deny, keep > 0 ? (size_t)keep : 0, use) != 0)
        return -1;
    st_rules = (long)(allow->n + use->n);
    st_covered = 0;
    for (i = 0; i < use->n; i++)
        st_covered += use->v[i].count;
    return 0;
}

static long long earlier(long long a, long long b)
{
    return a < b ? a : b;
}

int nginx_guard_apply(const char *sqlite, const char *db, int now)
{
    struct net_list allow = {0}, deny = {0}, use = {0}, old_allow = {0}, old_deny = {0};
    struct net test;
    struct live live;
    struct seen seen;
    struct stat st;
    const char *reason;
    long old_rules, old_entries, old_covered, old_cost, limit;
    long long clock, until;
    int installed, have_old, urgent, probe, tries, rc;
    size_t i;

    if (begin() != 0)
        return 1;
    load_status();
    if (nginx_bin[0] == '\0' || read_hooks(&live.dsm_port) != 0)
        return off("no_nginx_hook");
    if (!autoblock_on())
        return off("autoblock_off");
    if (nginx_gone() || emergency_mode())
        return off("nginx_not_running");
    installed = exists(CONF_HTTP) && exists(CONF_DSM) && exists(LIST);
    look(db, &seen); /* before the list is read, so that a later change is noticed */
    if (installed && !now && access(db, R_OK) == 0 && stamp_valid(&seen, &live.blocked)) {
        live.dsm_before = status_of(live.dsm_port, NULL, "/", TEST_LAN);
        live.web = status_of(80, NULL, TEST_PATH, TEST_LAN) == 200;
        if (live.dsm_before == 0 || live.dsm_before == 403)
            return off("dsm_no_answer");
        rc = keep_or_pause(&live);
        return rc != 0 ? rc : report(NGX_ACTIVE, "ok");
    }

    old_rules = st_rules;
    old_entries = st_entries;
    old_covered = st_covered;
    old_cost = st_cost;
    st_rules = st_entries = st_covered = st_skipped = 0;
    reason = read_db(sqlite, db, &allow, &deny);
    if (reason != NULL)
        return off(reason);
    if (deny.n > (size_t)MAX_RULES * 2)
        return off("too_many_rules"); /* not read to the end, allowed addresses may be missing */
    if (deny.n == 0)
        return off("list_empty");
    if (add_local(&allow) != 0 || net_parse(TEST_BLOCKED, &test) != 0)
        return off("internal");
    for (i = 0; i < deny.n; i++)
        st_entries += deny.v[i].count;
    net_sort_unique(&allow);
    live.blocked = !net_contains(&allow, &test);
    if (net_add(&deny, &test, 0) != 0)
        return off("internal");
    deny.v[deny.n - 1].own = 1; /* must survive the shortening */
    deny.v[deny.n - 1].count = 0;
    net_sort_unique(&deny);
    net_merge(&deny);

    have_old = installed && read_list(LIST, &old_allow, &old_deny) == 0;
    live.dsm_before = status_of(live.dsm_port, NULL, "/", TEST_LAN);
    live.web = status_of(80, NULL, TEST_PATH, TEST_LAN) == 200;
    if (live.dsm_before == 0 || live.dsm_before == 403)
        return off("dsm_no_answer");

    clock = (long long)time(NULL);
    /* Urgent: the allow list differs or an address was unblocked before its time. */
    urgent = !have_old || !same_nets(&old_allow, &allow) || net_unblocked(&old_deny, &deny, clock);
    /* The device may only have been busy when the list was shortened, so try it in full now and then. */
    probe = st_limit > 0 && (long)(allow.n + deny.n) > st_limit
            && (clock - st_limited_at >= RETRY_S || clock < st_limited_at);
    limit = st_limit > 0 && !probe ? st_limit : MAX_RULES;
    for (tries = 0;; tries++) {
        if (shorten(&allow, &deny, limit, &use) != 0) {
            st_limit = 0; /* measure again next time */
            return off(limit == MAX_RULES ? "too_many_rules" : "too_slow");
        }
        if (!urgent) {
            int same = same_nets(&old_deny, &use);
            until = clock + FULL_CHECK_S;
            if (st_limit > 0 && use.n < deny.n)
                until = earlier(until, st_limited_at + RETRY_S);
            if (!same && !now && stat(LIST, &st) == 0 && clock >= st.st_mtime && clock - st.st_mtime < THROTTLE_S) {
                same = 1;
                until = earlier(until, (long long)st.st_mtime + THROTTLE_S);
                st_rules = old_rules;
                st_entries = old_entries;
                st_covered = old_covered;
            }
            if (same) {
                unlink(LIST_NEW);
                st_cost = old_cost;
                rc = keep_or_pause(&live);
                if (rc != 0)
                    return rc;
                write_stamp(&seen, live.blocked, until);
                return report(NGX_ACTIVE, "ok");
            }
        }

        /* An error in somebody else's file: change nothing, take ours away. */
        if (tries == 0 && !config_ok(main_conf, 1)) {
            reason = "nginx_config_broken";
            if (unlink_all()) {
                if (config_ok(main_conf, 0))
                    reason = "list_rejected";
                forget_rules();
            }
            return report_off(reason);
        }

        if ((mkdir(RUN_DIR, 0755) != 0 && errno != EEXIST) || lstat(RUN_DIR, &st) != 0 || !S_ISDIR(st.st_mode)
            || st.st_uid != 0 || write_list(LIST_NEW, &allow, &use) != 0)
            return off("write_failed");
        reason = trial(live.blocked);
        if (reason == NULL)
            break;
        if (strcmp(reason, "too_slow") != 0)
            return off(reason);
        if (tries == 3) {
            st_limit = 0;
            return off(reason);
        }
        /* The cost grows with the number of rules. Leave some room, the result varies. */
        limit = (long)((double)st_rules * (double)MAX_COST_US * 0.8 / (double)st_cost);
        if (probe && !urgent && limit < st_limit + st_limit / 4)
            limit = st_limit; /* no real gain, keep the rules that are in place */
        note("%ld us per request with %ld rules, shortening to %ld", st_cost, st_rules, limit);
        probe = 0;
        st_limit = limit > 0 ? limit : 1;
        st_limited_at = clock;
    }
    if (limit == MAX_RULES)
        st_limit = st_limited_at = 0;

    /* First the exemption for DSM, then the rules. */
    unlink(STAMP);
    unlink(TESTED); /* new rules are always tested */
    if (put_file(CONF_TMP, CONF_DSM, "# Written by AutoBan: DSM checks its block list itself\nallow all;\n") != 0)
        return off("write_failed");
    unlink(LIST_PREV);
    if (have_old && link(LIST, LIST_PREV) != 0)
        have_old = 0;
    if (rename(LIST_NEW, LIST) != 0
        || put_file(CONF_TMP, CONF_HTTP, "# Written by AutoBan\ninclude " RUN_DIR "/*.conf;\n") != 0)
        return off("write_failed");
    reason = "reload_failed";
    if (activate()) {
        reason = live_test(&live);
        if (reason == NULL) {
            unlink(LIST_PREV);
            return report(NGX_ACTIVE, "ok");
        }
    }
    /* Going back is only fine if nobody was to be unblocked. */
    if (have_old && !urgent) {
        note("going back to the previous list");
        unlink(TESTED);
        if (rename(LIST_PREV, LIST) == 0 && utimensat(AT_FDCWD, LIST, NULL, 0) == 0 && activate() && live_test(&live) == NULL) {
            st_rules = old_rules;
            st_entries = old_entries;
            st_covered = old_covered;
            st_cost = old_cost;
            return report(NGX_ACTIVE, "kept_previous");
        }
    }
    return off(reason);
}
