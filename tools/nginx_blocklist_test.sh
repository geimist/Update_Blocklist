#!/bin/sh
# TEMPORARY TEST, not part of the AutoBan package.
#
# Idea: DSM does not apply its Block List to Web Station and the reverse proxy.
# nginx could do that itself with a list of "deny" rules. This script checks
# whether that works on a device and how much it slows nginx down.
#
# Run as root, one step after the other:
#   sh nginx_blocklist_test.sh info      only reads, changes nothing
#   sh nginx_blocklist_test.sh load      speed test in a separate nginx process
#   sh nginx_blocklist_test.sh live      short test in the running nginx
#   sh nginx_blocklist_test.sh cleanup   only needed if a step was interrupted
#
# Only addresses reserved for documentation are blocked (203.0.113.0/24 and
# 2001:db8::5), so nobody can be locked out. The Block List is not touched.
# Test files are removed at the end of each step.
#
# Plain sh on purpose: SRM has no bash and an old BusyBox.

NGX_ETC=/etc/nginx
TEST_CONF=$NGX_ETC/conf.d/http.autoban-test.conf
TMP_PARENT=/var/tmp/nginx
WORK=$TMP_PARENT/autoban-test
LOAD_PORT=18099
PROXY_PORT=18088
REQUESTS=1500

say() { echo "$*"; }
die() { echo "STOP: $*"; exit 1; }

master_pid() { cat /run/nginx.pid 2>/dev/null || cat /var/run/nginx.pid 2>/dev/null; }

# The config file of the running nginx (DSM 7 starts it with -c).
main_conf() {
    pid=$(master_pid)
    conf=
    [ -n "$pid" ] && conf=$(tr '\000' '\n' < "/proc/$pid/cmdline" 2>/dev/null | sed -n 's/.*-c \([^ ]*\).*/\1/p; /^-c$/{n;p;}' | head -n 1)
    [ -n "$conf" ] && [ -f "$conf" ] || conf=$NGX_ETC/nginx.conf
    echo "$conf"
}

has_hook() { grep -q '^[[:blank:]]*include[[:blank:]]*conf\.d/http\.\*\.conf;' "$(main_conf)" 2>/dev/null; }

# Known harmless warnings of the stock config are hidden.
conf_ok() { nginx -t -q -c "$1" 2>&1 | grep -v '\[warn\]' > "$WORK.msg"; if [ -s "$WORK.msg" ]; then cat "$WORK.msg"; rm -f "$WORK.msg"; return 1; fi; rm -f "$WORK.msg"; return 0; }

reload_nginx() {
    if command -v systemctl >/dev/null 2>&1; then
        RELOAD="systemctl reload nginx"
    elif command -v initctl >/dev/null 2>&1 && initctl status nginx >/dev/null 2>&1; then
        RELOAD="initctl reload nginx"
    else
        RELOAD="nginx -s reload"
    fi
    $RELOAD
}

cleanup() {
    trap - EXIT INT TERM HUP
    [ -s "$WORK/pid" ] && kill "$(cat "$WORK/pid")" 2>/dev/null
    rm -rf "$WORK" "$WORK.msg"
    [ -n "$MADE_PARENT" ] && rmdir "$TMP_PARENT" 2>/dev/null
    if [ -f "$TEST_CONF" ]; then
        rm -f "$TEST_CONF"
        reload_nginx && say "Test file removed, nginx reloaded."
    fi
}

prepare() {
    [ "$(id -u)" = 0 ] || die "please run as root"
    for cmd in nginx curl awk; do
        command -v $cmd >/dev/null 2>&1 || die "$cmd not found on this device"
    done
    [ -e "$TEST_CONF" ] || [ -e "$WORK" ] && die "leftovers of an earlier test, run the step 'cleanup' first"
    [ -d "$TMP_PARENT" ] || MADE_PARENT=1
    trap cleanup EXIT
    trap 'exit 1' INT TERM HUP
    mkdir -p "$WORK/html" "$WORK/tmp" || die "cannot create $WORK"
}

# HTTP status for a simulated visitor: code <ip> <url> [host]
code() { curl -sk -m 10 -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" -H "Host: ${3:-localhost}" "$2"; }

# Uptime in 1/100 s, because BusyBox date has no nanoseconds.
ticks() { awk '{ printf "%d", $1 * 100 }' /proc/uptime; }

info() {
    say "== device"
    grep -E '^(productversion|buildnumber|smallfixnumber|os_name)=' /etc.defaults/VERSION
    grep -E '^(unique|upnpmodelname)=' /etc.defaults/synoinfo.conf 2>/dev/null
    uname -rm
    grep -E '^(model name|Processor|Hardware)' /proc/cpuinfo | head -n 1
    grep -E '^(MemTotal|MemFree)' /proc/meminfo
    say "== nginx"
    command -v nginx || say "nginx not found"
    nginx -v 2>&1
    # Compiled-in paths and modules. Empty on DSM, where nginx does not print them.
    nginx -V 2>&1 | tr ' ' '\n' | grep -E '^--(prefix|conf-path|error-log-path|pid-path|user|group)=|realip|without-http_(access|geo)'
    pid=$(master_pid)
    say "master pid: ${pid:-none}, apparmor: $(cat "/proc/$pid/attr/current" 2>/dev/null)"
    say "config: $(main_conf)"
    if has_hook; then say "hook conf.d/http.*.conf: YES"; else say "hook conf.d/http.*.conf: NO"; fi
    grep -nE '^[[:blank:]]*(include|error_log|access_log|real_ip_header|set_real_ip_from|listen|http|server)[[:blank:]]' "$(main_conf)"
    say "== web server processes"
    for c in /proc/[0-9]*/cmdline; do
        line=$(tr '\000' ' ' < "$c" 2>/dev/null)
        case $line in
            nginx:* | */nginx\ * | *httpd* | *apache2*) say "$line" ;;
        esac
    done | sort | uniq -c
    say "== nginx config files found"
    find /etc /etc.defaults /usr/local/etc /usr/syno/etc /usr/syno/share/nginx /var/tmp/nginx -name '*nginx*' 2>/dev/null | head -n 30
    for f in $NGX_ETC/conf.d/http.*; do [ -e "$f" ] && say "$f"; done
    say "== service definition"
    for f in /etc/init/nginx.conf /usr/share/init/nginx.conf /usr/lib/systemd/system/nginx.service; do
        [ -f $f ] && { say "$f"; grep -E '^(reload|respawn|exec|expect|start on|Exec)|nginx -|--nginx' $f; }
    done
    say "== logging"
    grep -rh nginx /etc/syslog-ng /etc.defaults/syslog-ng 2>/dev/null | grep destination | sort -u | head -n 10
    say "== folders"
    ls -ld $NGX_ETC $NGX_ETC/conf.d $NGX_ETC/conf.d/ $TMP_PARENT 2>&1
    ls -l /var/log/nginx 2>&1
    say "== tools"
    busybox 2>/dev/null | head -n 1
    for cmd in curl sqlite3 systemctl initctl iptables ipset; do
        say "$cmd: $(command -v $cmd 2>/dev/null || echo missing)"
    done
}

measure() {
    start=$(ticks)
    curl -s -o /dev/null -H "X-Forwarded-For: 198.51.100.1" "http://127.0.0.1:$LOAD_PORT/index.html?[1-$REQUESTS]"
    end=$(ticks)
    awk -v t=$((end - start)) -v n=$REQUESTS 'BEGIN { printf "%.2f", t * 10 / n }'
}

worker_rss() {
    for s in /proc/[0-9]*/status; do
        awk -v p="$1" '/^PPid:/ { ok = ($2 == p) } /^VmRSS:/ && ok { print $2 " kB" }' "$s" 2>/dev/null
    done
}

load() {
    prepare
    echo test > "$WORK/html/index.html"
    say "== load test, one to three minutes"
    for n in 0 10000 30000 50000; do
        awk -v n=$n 'BEGIN { for (i = 0; i < n; i++) print "deny 45." int(i / 65536) "." int(i / 256) % 256 "." i % 256 ";" }' > "$WORK/list"
        echo "deny 203.0.113.9;" >> "$WORK/list"
        cat > "$WORK/nginx.conf" <<CONF
worker_processes 1;
pid $WORK/pid;
error_log $WORK/error.log error;
events { worker_connections 256; }
http {
    access_log off;
    keepalive_requests 1000000;
    real_ip_header X-Forwarded-For;
    set_real_ip_from 127.0.0.1;
    client_body_temp_path $WORK/tmp/a;
    proxy_temp_path $WORK/tmp/b;
    fastcgi_temp_path $WORK/tmp/c;
    scgi_temp_path $WORK/tmp/d;
    uwsgi_temp_path $WORK/tmp/e;
    include $WORK/list;
    server { listen 127.0.0.1:$LOAD_PORT; root $WORK/html; }
}
CONF
        t0=$(ticks)
        conf_ok "$WORK/nginx.conf" || die "nginx rejected the test config (see above)"
        t1=$(ticks)
        nginx -c "$WORK/nginx.conf" || die "separate nginx did not start"
        sleep 1
        measure >/dev/null
        r1=$(measure); r2=$(measure); r3=$(measure)
        say "$n rules: $r1 / $r2 / $r3 ms per request, config check $(((t1 - t0) * 10)) ms, worker memory $(worker_rss "$(cat "$WORK/pid")"), normal visitor $(code 198.51.100.1 http://127.0.0.1:$LOAD_PORT/), blocked visitor $(code 203.0.113.9 http://127.0.0.1:$LOAD_PORT/)"
        kill "$(cat "$WORK/pid")"
        sleep 1
    done
    say "Expected: normal visitor 200, blocked visitor 403"
}

show_codes() {
    for ip in 203.0.113.9 2001:db8::5 203.0.113.10 198.51.100.1; do
        case $ip in
            203.0.113.9 | 2001:db8::5) what=blocked ;;
            203.0.113.10) what=allowed ;;
            *) what="not listed" ;;
        esac
        say "  $ip ($what): test proxy $(code $ip http://127.0.0.1:$PROXY_PORT/), web interface port $UI_PORT $(code $ip http://127.0.0.1:$UI_PORT/), port 80 $(code $ip http://127.0.0.1/)"
    done
}

live() {
    has_hook || die "this nginx does not load conf.d/http.*.conf, nothing was changed. This is a useful result, please send the output of 'info'."
    prepare
    conf=$(main_conf)
    UI_PORT=
    # Usual DSM and SRM port first, then every plain HTTP port in the config.
    for p in 5000 8000 $(sed -n '/ssl/d; s/^[[:blank:]]*listen[[:blank:]]*\([0-9][0-9]*\)[ ;].*/\1/p' "$conf"); do
        [ "$(code 198.51.100.1 http://127.0.0.1:$p/)" != 000 ] && { UI_PORT=$p; break; }
    done
    [ -n "$UI_PORT" ] || die "no web interface found on port 5000, 8000 or a port from the nginx config, nothing was changed"
    conf_ok "$conf" || die "the current nginx config already has an error, nothing was changed"
    say "== before (test proxy 000 is normal here)"
    show_codes
    cat > "$TEST_CONF" <<CONF
# Temporary AutoBan test, can be deleted
allow 203.0.113.10;
deny 203.0.113.0/24;
deny 2001:db8::5;
server {
    listen 127.0.0.1:$PROXY_PORT;
    real_ip_header X-Forwarded-For;
    set_real_ip_from 127.0.0.1;
    location / {
        proxy_set_header Host \$http_host;
        proxy_pass http://127.0.0.1:$UI_PORT;
    }
}
CONF
    conf_ok "$conf" || die "nginx rejected the test file (see above), it is removed again"
    reload_nginx || die "reload failed: $RELOAD"
    say "reload command: $RELOAD"
    sleep 3
    say "== with test rules"
    show_codes
    say "Expected: blocked 403, all others as before. Port 80 may show a redirect (301/302) for everyone."
    sleep 2
    say "== log entries of this test"
    found=
    for f in /var/log/nginx/error.log /var/log/messages; do
        [ -f $f ] || continue
        n=$(grep -cE 'forbidden by rule, client: (203\.0\.113\.9|2001:db8::5)' $f)
        say "$f: $n"
        [ "$n" -gt 0 ] && [ -z "$found" ] && { found=1; grep -E 'forbidden by rule, client: (203\.0\.113\.9|2001:db8::5)' $f | tail -n 2; }
    done
    cleanup
    sleep 3
    say "== after"
    say "web interface port $UI_PORT: $(code 203.0.113.9 http://127.0.0.1:$UI_PORT/) (must be the same as before)"
}

case "$1" in
    info) info ;;
    load) load ;;
    live) live ;;
    cleanup)
        [ "$(id -u)" = 0 ] || die "please run as root"
        cleanup
        say "Clean."
        ;;
    *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" ;;
esac
