#!/bin/bash
# Paketinterner Zeitplan. Kein DSM-Aufgabenplaner.
# Bei scheduler_enabled=0 wird update_blocklist.sh nicht gestartet und damit
# auch keine Quellserver abgefragt. "Jetzt ausführen" in der GUI bleibt möglich.
set -u
PKG_VAR="/var/packages/AutoBan/var"
TARGET="/var/packages/AutoBan/target"
if [ -n "${AUTOBAN_ROOT:-}" ]; then
    PKG_VAR="${AUTOBAN_ROOT}/var"
    TARGET="${AUTOBAN_ROOT}/target"
fi
APP_DB="${PKG_VAR}/app.db"
SCRIPT="${TARGET}/bin/update_blocklist.sh"
PIDFILE="${PKG_VAR}/scheduler.pid"
GUARD="${TARGET}/bin/autoban-guard.sh"
COUNTER="${TARGET}/bin/autoban-counter.sh"
# Only one scheduler: if the PID file already points to a live one, exit.
old_pid=$(cat "$PIDFILE" 2>/dev/null || true)
if [ -n "$old_pid" ] && [ "$old_pid" != "$$" ] \
   && grep -q 'autoban-scheduler\.sh' "/proc/${old_pid}/cmdline" 2>/dev/null; then
    exit 0
fi
printf '%s\n' "$$" > "$PIDFILE"
# Only remove the PID file if it still points to this process.
trap 'p=$(cat "$PIDFILE" 2>/dev/null); [ "$p" = "$$" ] && rm -f "$PIDFILE"; exit 0' TERM INT

setting() {
    sqlite3 -cmd '.timeout 5000' "$APP_DB" "SELECT value FROM settings WHERE key='$1';"
}

# Starts the guard of the nginx protection, also again after a crash. The SRM
# package does not contain it.
ensure_guard() {
    local pid
    [ -x "$GUARD" ] || return 0
    pid=$(cat "${PKG_VAR}/guard.pid" 2>/dev/null || true)
    if [ -n "$pid" ] && grep -q 'autoban-guard\.sh' "/proc/${pid}/cmdline" 2>/dev/null; then
        return 0
    fi
    nohup "$GUARD" >> "${PKG_VAR}/log/guard.log" 2>&1 &
}

# Starts the counter for attempts of blocked addresses if it is turned on, and ends it
# if it is turned off. On SRM ab-api is not root and cannot end it.
ensure_counter() {
    local pid state
    [ -x "$COUNTER" ] || return 0
    state=$(sqlite3 -cmd '.timeout 5000' "$APP_DB" "SELECT value FROM state WHERE key='hits_state';" 2>/dev/null)
    pid=$(cat "${PKG_VAR}/counter.pid" 2>/dev/null || true)
    if [ -n "$pid" ] && grep -q 'autoban-counter\.sh' "/proc/${pid}/cmdline" 2>/dev/null; then
        [ "$state" != off ] || kill "$pid" 2>/dev/null
        return 0
    fi
    [ "$state" = on ] || return 0
    nohup "$COUNTER" >/dev/null 2>&1 &
}

sleep_chunked() {
    local left="$1"
    while [ "$left" -gt 0 ]; do
        [ $((left % 30)) -ne 0 ] || { ensure_guard; ensure_counter; }
        if [ -f "${PKG_VAR}/scheduler.reload" ]; then
            rm -f "${PKG_VAR}/scheduler.reload"
            return
        fi
        sleep 1
        left=$((left - 1))
    done
}

# stdout/stderr zeigen auf scheduler.log. Nach dem Kürzen neu öffnen,
# sonst schreibt der Prozess weiter in die alte Datei.
trim_scheduler_log() {
    local log="${PKG_VAR}/log/scheduler.log"
    local lines
    [ -f "$log" ] || return 0
    lines=$(wc -l < "$log" | tr -d ' ')
    [ "${lines:-0}" -gt 5000 ] || return 0
    tail -n 5000 "$log" > "${log}.tmp" && mv "${log}.tmp" "$log" || return 0
    exec >>"$log" 2>&1
}

while true; do
    trim_scheduler_log
    ensure_guard
    ensure_counter
    enabled=$(setting scheduler_enabled 2>/dev/null || echo 0)
    interval=$(setting interval_minutes 2>/dev/null || echo 30)
    [[ "$interval" =~ ^[0-9]+$ ]] || interval=30
    [ "$interval" -lt 1 ] && interval=1
    if [ "$enabled" = "1" ] && [ -x "$SCRIPT" ]; then
        "$SCRIPT" || true
        sleep_chunked $((interval * 60))
    else
        # Kein Import, keine Quelle. Kurz warten, bis die Einstellung wieder an ist.
        sleep_chunked 30
    fi
done
