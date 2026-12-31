#!/bin/bash
# Prototype, not part of the package: counts incoming TCP connection attempts
# and how many come from IPs in the DSM block list. Listens passively with
# tcpdump; the block list is only read and the firewall is not touched.
#
# Run as root on DSM 7:
#   measure_blocked_hits.sh start    record in the background
#   measure_blocked_hits.sh report   show the result so far
#   measure_blocked_hits.sh stop     stop recording (data is kept)
#   measure_blocked_hits.sh run      record in the foreground (Ctrl+C ends it)
#
# INCLUDE_LAN=1 also counts private source addresses (for a test in the LAN).
# DATA_DIR changes the folder for the recording (contains IP addresses).
#
# Delete the recording after "stop" (only these files, the folder may hold others):
#   cd /volume3/DEV/AutoBan_DEV && rm -f hits.tsv error.log pid

set -u
umask 077

DATA_DIR="${DATA_DIR:-/volume3/DEV/AutoBan_DEV}"
SYS_DB="${SYS_DB:-/etc/synoautoblock.db}"
INCLUDE_LAN="${INCLUDE_LAN:-0}"
LOG="$DATA_DIR/hits.tsv"
PID_FILE="$DATA_DIR/pid"
ERR_LOG="$DATA_DIR/error.log"

# SYN without ACK, i.e. new connections only. tcp[] does not cover IPv6.
FILTER='((tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn) or (ip6 and ip6[6] == 6 and ip6[53] & 0x12 == 2))'
if [ "$INCLUDE_LAN" != 1 ]; then
    FILTER="$FILTER and not (src net 10.0.0.0/8 or src net 172.16.0.0/12 or src net 192.168.0.0/16 or src net 127.0.0.0/8 or src net 169.254.0.0/16 or src net 100.64.0.0/10 or src net fc00::/7 or src net fe80::/10 or src host ::1)"
fi

running() {
    local pid
    [ -f "$PID_FILE" ] || return 1
    pid=$(cat "$PID_FILE")
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || return 1
    # The PID may belong to another process after a reboot.
    [ ! -d /proc/self ] || tr '\0' ' ' < "/proc/$pid/cmdline" | grep -q 'measure_blocked_hits'
}

# 1 = blocked, 0 = not blocked, ? = block list not readable
lookup() {
    local n
    n=$(sqlite3 -readonly -cmd '.timeout 2000' "$SYS_DB" \
        "SELECT count(*) FROM AutoBlockIP WHERE IP='$1' AND Deny='1' AND (ExpireTime=0 OR ExpireTime>$2);" 2>>"$ERR_LOG")
    case "$n" in
        0) echo 0 ;;
        [1-9]*) echo 1 ;;
        *) echo '?' ;;
    esac
}

record() {
    local line ts src sport dst dport key day td_pid
    local re='^([0-9]+)\.[0-9]+ .*IP6? ([0-9a-f.:]+)\.([0-9]+) > ([0-9a-f.:]+)\.([0-9]+): '
    local -A seen=()

    exec 3< <(exec tcpdump -i any -Q in -nn -tt -l -s 128 "$FILTER" 2>>"$ERR_LOG")
    td_pid=$!
    # shellcheck disable=SC2064
    trap "kill $td_pid 2>/dev/null; exit 0" INT TERM

    while read -r line <&3; do
        [[ $line =~ $re ]] || continue
        ts=${BASH_REMATCH[1]} src=${BASH_REMATCH[2]} sport=${BASH_REMATCH[3]}
        dst=${BASH_REMATCH[4]} dport=${BASH_REMATCH[5]}
        # Skip retransmissions and packets seen on several interfaces (bond, OVS).
        key="$src|$sport|$dst|$dport"
        [ $((ts - ${seen[$key]:-0})) -lt 120 ] && continue
        [ ${#seen[@]} -gt 5000 ] && seen=()
        seen[$key]=$ts
        printf -v day '%(%Y-%m-%d)T' "$ts"
        printf '%s\t%s\t%s\t%s\t%s\n' "$ts" "$day" "$src" "$dport" "$(lookup "$src" "$ts")" >> "$LOG"
    done
    echo "tcpdump ended, see $ERR_LOG" >&2
    return 1
}

check() {
    local cmd
    [ "$(id -u)" = 0 ] || { echo "Please run as root." >&2; exit 1; }
    for cmd in tcpdump sqlite3; do
        command -v "$cmd" >/dev/null || { echo "$cmd not found." >&2; exit 1; }
    done
    [ -r "$SYS_DB" ] || { echo "$SYS_DB not readable." >&2; exit 1; }
    mkdir -p "$DATA_DIR" || exit 1
    if running; then echo "Already recording (PID $(cat "$PID_FILE"))." >&2; exit 1; fi
}

report() {
    [ -s "$LOG" ] || { echo "No connection attempts recorded yet."; return; }
    awk -F '\t' '
        NR == 1 { first = $1 }
        { last = $1; total++; days[$2]++; src[$3] = 1 }
        $5 == "?" { unknown++ }
        $5 == "1" { hits++; hday[$2]++; hport[$4]++; hip[$3]++ }
        END {
            for (i in src) nsrc++
            for (i in hip) nhip++
            printf "Period (first to last attempt): %.1f days\n", (last - first) / 86400
            printf "Connection attempts:  %d from %d IPs\n", total, nsrc
            printf "From blocked IPs:     %d from %d IPs (%.1f %%)\n", hits, nhip, 100 * hits / total
            if (unknown) printf "Block list not readable: %d attempts\n", unknown
        }' "$LOG"
    printf '\nPer day (blocked / all):\n'
    awk -F '\t' '{ a[$2]++; if ($5 == "1") h[$2]++ } END { for (d in a) printf "  %s  %d / %d\n", d, h[d], a[d] }' "$LOG" | sort
    printf '\nBlocked IPs, by port (attempts, port):\n'
    awk -F '\t' '$5 == "1" { print $4 }' "$LOG" | sort | uniq -c | sort -rn | head -n 10
    printf '\nMost active blocked IPs (attempts, IP):\n'
    awk -F '\t' '$5 == "1" { print $3 }' "$LOG" | sort | uniq -c | sort -rn | head -n 10
}

case "${1:-}" in
    run)
        check
        record
        ;;
    start)
        check
        nohup bash "$0" run >/dev/null 2>>"$ERR_LOG" &
        pid=$!
        sleep 2
        kill -0 "$pid" 2>/dev/null || { echo "Start failed:" >&2; tail -n 5 "$ERR_LOG" >&2; exit 1; }
        echo "$pid" > "$PID_FILE"
        echo "Recording (PID $pid) to $LOG"
        ;;
    stop)
        if running; then kill "$(cat "$PID_FILE")" && echo "Stopped."; else echo "Not recording."; fi
        rm -f "$PID_FILE"
        ;;
    report) report ;;
    *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 1 ;;
esac
