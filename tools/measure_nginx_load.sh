#!/bin/bash
# TEMPORARY TEST, not part of the AutoBan package.
#
# Measures how much work the protection for Web Station and the reverse proxy and
# the counter for connection attempts cause on a device. Needs DSM with an AutoBan
# beta that has both (1.2.5.15 or later) and auto block turned on in DSM.
#
# Run as root:
#   bash measure_nginx_load.sh run    measures, takes 1 to 5 minutes
#   bash measure_nginx_load.sh day    only reads: CPU time of guard and counter so
#                                     far. Useful after both have been on for a day.
#
# "run" only reads the block list. It stops AutoBan, applies the rules for a moment
# and removes them again, then it starts AutoBan again if it was running. DSM always
# stays reachable through its own port, local networks are never blocked. nginx is only
# reloaded, never stopped, so other packages keep running. If it was
# interrupted hard, a restart of the NAS or "bash measure_nginx_load.sh clean" is
# enough to remove the rules. The output contains no IP addresses.

P=/var/packages/AutoBan
D=/usr/local/etc/nginx/conf.d
STATUS=/run/autoban.status
URL=http://127.0.0.1/webdefault/images/logo.jpg
PATH=$PATH:/usr/syno/bin:/usr/syno/sbin:/usr/local/bin
case "$(uname -m)" in
    aarch64) arch=aarch64 ;; armv7*) arch=armv7 ;; i686) arch=i686 ;; *) arch=x86_64 ;;
esac
H=${AB_HELPER:-$P/target/bin/helper/ab-helper-$arch}

die() { echo "STOP: $*"; exit 1; }
get() { sed -n "s/^$1=//p" $STATUS 2>/dev/null; }
# pids WORD: processes with this word in the command line
pids() { local p; for p in /proc/[0-9]*; do [ "${p#/proc/}" != $$ ] && tr '\0' ' ' 2>/dev/null < "$p/cmdline" | grep -q "$1" && echo "${p#/proc/}"; done; }
up_ms() { awk '{printf "%d\n", $1 * 1000}' /proc/uptime; }
# CPU time in ms: of a process, or of the finished children of this script
cpu() { awk '{print ($14 + $15) * 10}' "/proc/$1/stat" 2>/dev/null; }
kids() { awk '{print ($16 + $17) * 10}' /proc/$$/stat; }
# timed COMMAND...: sets RC, WALL and CPU
timed() {
    local a b; a=$(up_ms) b=$(kids)
    "$@" >/dev/null 2>&1; RC=$?
    CPU=$(($(kids) - b)) WALL=$(($(up_ms) - a))
}
worker_mb() {
    local p max=0 kb n=0
    for p in $(pids 'nginx: worker process *$'); do
        kb=$(awk '/^VmRSS/{print $2}' "/proc/$p/status" 2>/dev/null); n=$((n + 1))
        [ "${kb:-0}" -le "$max" ] || max=$kb
    done
    echo "$n workers, largest $((max / 1024)) MB"
}
free_mb() { awk '/^MemAvailable/{print int($2 / 1024) " MB"}' /proc/meminfo; }
# Median and 95th percentile of 300 requests from an address that is not blocked
requests() {
    curl -s -m 60 -o /dev/null -w '%{time_total}\n' -H 'X-Forwarded-For: 198.51.100.7' "$URL?[1-300]" | tr , . | sort -n \
        | awk '{v[NR] = $1 * 1000} END {printf "median %.2f ms, 95 %% below %.2f ms (%d requests)\n", v[int(NR / 2) + 1], v[int(NR * 0.95)], NR}'
}
running() { local p; for p in /var/packages/*/; do p=$(basename "$p"); synopkg is_onoff "$p" >/dev/null 2>&1 && echo "$p"; done; }
# Nothing here stops other packages. This is only a safety net.
check_packages() {
    local p now; now=" $(running | tr '\n' ' ')"
    for p in $packages; do
        case "$now" in *" $p "*) continue ;; esac
        synopkg start "$p" >/dev/null 2>&1
        if synopkg is_onoff "$p" >/dev/null 2>&1; then echo "package $p had stopped, started again"; else echo "WARNING: package $p is stopped, please start it in the Package Center"; fi
    done
}
remove_rules() { "$H" nginx-remove >/dev/null 2>&1; }

device() {
    echo "== device"
    echo "model    $(sed -n 's/^upnpmodelname="\(.*\)"/\1/p' /etc.defaults/synoinfo.conf), $(uname -m), $(grep -c ^processor /proc/cpuinfo) cores, kernel $(uname -r)"
    echo "DSM      $(sed -n 's/^productversion="\(.*\)"/\1/p' /etc.defaults/VERSION), AutoBan $(sed -n 's/^version="\(.*\)"/\1/p' $P/INFO)"
    echo "memory   $(awk '/^MemTotal/{print int($2 / 1024) " MB"}' /proc/meminfo), available $(free_mb)"
    echo "load     $(cut -d' ' -f1-3 /proc/loadavg)"
}

finish() {
    trap - EXIT INT TERM HUP
    [ -z "$counter" ] || kill "$counter" 2>/dev/null
    remove_rules
    if [ -e $D/http.autoban.conf ]; then echo "WARNING: the rules are still there, please run: bash $0 clean"; else echo "rules removed"; fi
    [ -z "$was_running" ] || { synopkg start AutoBan >/dev/null 2>&1; echo "AutoBan started again"; }
    check_packages
}

run() {
    local state i out ticks1 ticks2 master m1
    state=$(sqlite3 $P/var/app.db "SELECT value FROM state WHERE key='nginx_state'" 2>/dev/null)
    case "$state" in ''|off) ;; *) die "please turn off the protection in AutoBan first, nothing was changed" ;; esac
    [ ! -e $D/http.autoban.conf ] || die "the rules are already in place, nothing was changed"
    grep -q '^autoblock_attempts="[1-9]' /etc/synoinfo.conf || die "auto block is off in DSM (Control Panel, Security), nothing was changed"
    [ -z "$(pids 'update_blocklist\.sh')" ] || die "an import is running, please try again later, nothing was changed"
    [ "$(curl -s -m 5 -o /dev/null -w '%{http_code}' $URL)" = 200 ] || die "the web server does not answer on port 80, nothing was changed"

    device
    was_running=$(pids 'autoban-scheduler\.sh')
    packages=$(running)
    counter=''
    trap finish EXIT
    trap 'exit 1' INT TERM HUP
    [ -z "$was_running" ] || { synopkg stop AutoBan >/dev/null 2>&1; sleep 3; }

    echo "== without the rules"
    echo "nginx    $(worker_mb)"
    echo "request  $(requests)"

    echo "== turning on (3 times)"
    for i in 1 2 3; do
        [ "$i" = 1 ] || { remove_rules; sleep 3; }
        master=$(cat /run/nginx.pid) m1=$(cpu "$master")
        timed "$H" nginx-apply
        echo "apply    exit $RC $(get reason), $WALL ms, CPU $CPU ms, nginx master CPU $(($(cpu "$master") - m1)) ms, cost $(get cost_us) us"
        [ "$RC" = 0 ] || die "the rules could not be applied"
    done
    echo "list     $(get entries) addresses, $(get covered) covered, $(get rules) rules, limit $(get limit), skipped $(get skipped)"
    awk -v c="$(get cost_us)" -v r="$(get rules)" -v m="$(get max_cost_us)" 'BEGIN {if (r > 0 && c > 0) printf "estimate %.1f us per 10,000 rules, at most %d rules for %d us (a rule costs more in a longer list)\n", c / r * 10000, m / (c / r), m}'

    echo "== with the rules"
    sleep 5
    echo "nginx    $(worker_mb), memory available $(free_mb)"
    echo "request  $(requests)"
    sleep 2
    for i in 1 2 3; do
        rm -f /run/autoban/stamp
        timed "$H" nginx-check; echo "complete check  exit $RC, $WALL ms, CPU $CPU ms"
    done
    for i in 1 2 3 4 5; do timed "$H" nginx-check; echo "short check     exit $RC, $WALL ms, CPU $CPU ms"; done

    echo "== counter"
    "$H" count-hits >/dev/null 2>&1 &
    counter=$!
    # Reading the list is over when no CPU time is added any more.
    ticks1=-1 out=$(up_ms)
    while sleep 2; ticks2=$(cpu $counter); [ -n "$ticks2" ] && [ "$ticks2" != "$ticks1" ] && [ $(($(up_ms) - out)) -lt 90000 ]; do ticks1=$ticks2; done
    if [ -n "$ticks2" ]; then
        echo "start    CPU $ticks2 ms, memory $(awk '/^VmRSS/{print int($2 / 1024) " MB"}' /proc/$counter/status)"
        sleep 20; echo "idle     CPU $(($(cpu $counter) - ticks2)) ms in 20 s"
    else
        echo "the counter did not start"
    fi
    kill $counter 2>/dev/null; wait $counter 2>/dev/null; counter=''
    echo "load     $(cut -d' ' -f1-3 /proc/loadavg)"
    echo "== end"
}

# CPU time of the process and its finished children per day
day() {
    local w p up; up=$(cut -d. -f1 /proc/uptime)
    device
    echo "== protection"
    grep -E '^(state|reason|rules|entries|covered|cost_us|limit)=' $STATUS 2>/dev/null | tr '\n' ' '; echo
    echo "nginx    $(worker_mb)"
    echo "== CPU time"
    for w in 'autoban-guard\.sh' 'autoban-counter\.sh' 'ab-helper.* count-hits'; do
        for p in $(pids "$w"); do
            awk -v w="${w//\\/}" -v up="$up" '{h = (up - $22 / 100) / 3600; c = ($14 + $15 + $16 + $17) / 100
                printf "%-24s %.1f s CPU in %.1f h", w, c, h; if (h > 0) printf " (%.3f %% of one core)", c / h / 36; print ""}' "/proc/$p/stat"
        done
    done
}

[ "$(id -u)" = 0 ] || die "please run this as root"
[ -x "$H" ] || die "AutoBan is not installed"
grep -q nginx-apply "$H" || die "this version of AutoBan has no protection for Web Station yet, please install the beta"
case "$1" in
    run) run ;;
    day) day ;;
    clean) remove_rules; [ -e $D/http.autoban.conf ] && echo "still there, please restart the NAS" || echo "rules removed" ;;
    *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" ;;
esac
