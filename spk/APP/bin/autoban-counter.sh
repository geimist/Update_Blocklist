#!/bin/bash
# Counts connection attempts from blocked addresses. "ab-helper count-hits"
# listens, this script adds its sums to the table "hits" of app.db. No address is stored.
#
# The scheduler (on DSM also ab-api) starts it while the key "hits_state" in the table "state"
# is "on". To stop it, send SIGTERM. The sums of the current hour are then stored.
set -u
PKG_VAR="/var/packages/AutoBan/var"
TARGET="/var/packages/AutoBan/target"
if [ -n "${AUTOBAN_ROOT:-}" ]; then
    PKG_VAR="${AUTOBAN_ROOT}/var"
    TARGET="${AUTOBAN_ROOT}/target"
fi
APP_DB="${PKG_VAR}/app.db"
PIDFILE="${PKG_VAR}/counter.pid"
LOG="${PKG_VAR}/log/counter.log"
RETRY="${AUTOBAN_COUNTER_RETRY:-60}" # only set by counter_test.sh

case "$(uname -m)" in
    x86_64) bin=ab-helper-x86_64 ;;
    i686|i386) bin=ab-helper-i686 ;;
    aarch64|arm64) bin=ab-helper-aarch64 ;;
    armv7*|armv6l) bin=ab-helper-armv7 ;;
    *) bin=ab-helper-x86_64 ;;
esac
HELPER="${AUTOBAN_HELPER:-${TARGET}/bin/helper/${bin}}"

mkdir -p "${PKG_VAR}/log"
if [ -f "$LOG" ] && [ "$(wc -l < "$LOG" | tr -d ' ')" -gt 500 ]; then
    tail -n 500 "$LOG" > "${LOG}.tmp" && mv "${LOG}.tmp" "$LOG"
fi
exec >>"$LOG" 2>&1 </dev/null

# Only one counter: if the PID file already points to a live one, exit.
old_pid=$(cat "$PIDFILE" 2>/dev/null || true)
if [ -n "$old_pid" ] && [ "$old_pid" != "$$" ] \
   && grep -q 'autoban-counter\.sh' "/proc/${old_pid}/cmdline" 2>/dev/null; then
    exit 0
fi
printf '%s\n' "$$" > "$PIDFILE"

worker=""
stop=0
# Only passes the signal on. The helper then prints its last sums and ends.
on_stop() {
    stop=1
    [ -z "$worker" ] || kill "$worker" 2>/dev/null
}
trap on_stop TERM INT HUP
trap 'p=$(cat "$PIDFILE" 2>/dev/null); [ "$p" = "$$" ] && rm -f "$PIDFILE"' EXIT

log() {
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

enabled() {
    [ "$(sqlite3 -cmd '.timeout 5000' "$APP_DB" "SELECT value FROM state WHERE key='hits_state';" 2>/dev/null)" = on ]
}

# store HOUR WEB_OPEN WEB_DENIED OTHER
store() {
    local v i
    for v in "$@"; do [[ "$v" =~ ^[0-9]{1,12}$ ]] || return 1; done
    [ $# = 4 ] || return 1
    for i in 1 2 3; do
        # DSM 6 has SQLite 3.10 without UPSERT.
        sqlite3 -bail -cmd '.timeout 5000' "$APP_DB" "BEGIN IMMEDIATE;
INSERT OR IGNORE INTO hits(hour, web_open, web_denied, other) VALUES($1, 0, 0, 0);
UPDATE hits SET web_open=web_open+$2, web_denied=web_denied+$3, other=other+$4 WHERE hour=$1;
COMMIT;" && return 0
        [ "$i" = 3 ] || sleep 2
    done
    log "could not store the sums of hour $1"
    return 1
}

while [ "$stop" = 0 ] && enabled; do
    reload=0
    # The file descriptor keeps the output readable after the signal.
    exec 3< <(exec "$HELPER" count-hits)
    worker=$!
    [ "$stop" = 0 ] || kill "$worker" 2>/dev/null
    while true; do
        # A trapped signal interrupts "read", so only the end of the output counts.
        if read -r what a b c d <&3; then
            case "$what" in
                hit) store "$a" "$b" "$c" "$d" ;;
                reload) reload=1 ;;
            esac
        elif [ $? -le 128 ]; then
            break
        fi
    done
    exec 3<&-
    worker=""
    if [ "$stop" = 0 ] && [ "$reload" = 0 ]; then
        log "the helper ended, next attempt in $RETRY s"
        sleep "$RETRY" &
        wait $!
    fi
done
exit 0
