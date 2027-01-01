#!/bin/bash
# Guard for the nginx protection of Web Station and the reverse proxy (DSM only).
#
# Top rule: nobody may lose access to the device. Whenever something fails or is
# unclear, the rules are removed. Runs apart from the scheduler, because an import
# can take minutes. The scheduler starts it and starts it again if it dies.
#
# Keys in the table "state" of app.db:
#   nginx_state       off (default) | pending (waits for the confirmation) | on
#   nginx_deadline    pending only: end of the time limit as uptime in seconds,
#                     so that a clock change has no effect
#   nginx_boot        pending only: boot id, a restart ends the time limit
#   nginx_off_reason  why the guard turned the protection off
#   nginx_off_at      when it did (Unix time)
#   nginx_limited     1 = the user was told that the protection has been missing or
#                     incomplete for LIMITED_AFTER seconds, until it is complete again
# After changing nginx_state, create guard.reload to wake the guard up.
set -u
PKG_VAR="/var/packages/AutoBan/var"
TARGET="/var/packages/AutoBan/target"
if [ -n "${AUTOBAN_ROOT:-}" ]; then
    PKG_VAR="${AUTOBAN_ROOT}/var"
    TARGET="${AUTOBAN_ROOT}/target"
fi
APP_DB="${PKG_VAR}/app.db"
PIDFILE="${PKG_VAR}/guard.pid"
RELOAD="${PKG_VAR}/guard.reload"
LOG="${PKG_VAR}/log/guard.log"
ERR="${PKG_VAR}/tmp/guard.err"
# The variables below are only set by guard_test.sh
PROC="${AUTOBAN_PROC:-/proc}"
CONF_D="${AUTOBAN_NGINX_CONF_D:-/usr/local/etc/nginx/conf.d}"
RUN="${AUTOBAN_RUN:-/run}"
NOTIFY="${AUTOBAN_NOTIFY:-/usr/syno/bin/synodsmnotify}"
CURL="${AUTOBAN_CURL:-curl}"
TICKS="${AUTOBAN_GUARD_TICKS:-0}"

INTERVAL=60
# After a restart the device stays reachable without rules for this long. The
# time starts when DSM answers, not when the system starts, because some devices
# need many minutes to boot.
BOOT_DELAY=300
BOOTFILE="${PKG_VAR}/guard.boot" # boot id and uptime at which DSM answered first
CONFIRM_SECONDS=300
MAX_FAILS=3
BUSY_WAIT=900
LIMITED_AFTER=7200

case "$(uname -m)" in
    x86_64) bin=ab-helper-x86_64 ;;
    i686|i386) bin=ab-helper-i686 ;;
    aarch64|arm64) bin=ab-helper-aarch64 ;;
    armv7*|armv6l) bin=ab-helper-armv7 ;;
    *) bin=ab-helper-x86_64 ;;
esac
HELPER="${AUTOBAN_HELPER:-${TARGET}/bin/helper/${bin}}"

# Only one guard: if the PID file already points to a live one, exit.
old_pid=$(cat "$PIDFILE" 2>/dev/null || true)
if [ -n "$old_pid" ] && [ "$old_pid" != "$$" ] \
   && grep -q 'autoban-guard\.sh' "/proc/${old_pid}/cmdline" 2>/dev/null; then
    exit 0
fi
printf '%s\n' "$$" > "$PIDFILE"
# Leaves the rules alone. start-stop-status removes them when the package stops.
trap 'p=$(cat "$PIDFILE" 2>/dev/null); [ "$p" = "$$" ] && rm -f "$PIDFILE"; exit 0' TERM INT

fails=0         # failed attempts in a row
silent=0        # times DSM did not answer right after new rules were set
kept=0          # new lists that did not work and were rolled back
limited_since="" # uptime since which the protection is missing or incomplete
force_off=0     # app.db could not be written, do not turn it on again
last=""         # last logged result
wait_s=$INTERVAL

log() {
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

# stdout and stderr point to guard.log, so open it again after trimming.
trim_log() {
    local lines
    [ -f "$LOG" ] || return 0
    lines=$(wc -l < "$LOG" | tr -d ' ')
    [ "${lines:-0}" -gt 1000 ] || return 0
    tail -n 1000 "$LOG" > "${LOG}.tmp" && mv "${LOG}.tmp" "$LOG" || return 0
    exec >>"$LOG" 2>&1
}

sql() {
    [ -f "$APP_DB" ] || return 1
    sqlite3 -bail -cmd '.timeout 5000' "$APP_DB" "$1" 2>/dev/null
}

state_get() {
    sql "SELECT value FROM state WHERE key='$1';"
}

uptime_s() {
    local up rest
    read -r up rest < "$PROC/uptime" || return 1
    printf '%s' "${up%%.*}"
}

boot_id() {
    cat "$PROC/sys/kernel/random/boot_id" 2>/dev/null
}

# True once the login of DSM can work: nginx answers and has a service behind it.
dsm_answers() {
    local port code
    port=$(sed -n 's/^[[:blank:]]*listen \([0-9]*\) default_server;.*/\1/p' /etc/nginx/nginx.conf 2>/dev/null | head -n 1)
    code=$("$CURL" -s -m 5 -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:${port:-5000}/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth" 2>/dev/null)
    case "$code" in
        [1-4][0-9][0-9]) return 0 ;;
    esac
    return 1
}

# Succeeds when DSM has been reachable for BOOT_DELAY since the last restart.
boot_delay_over() {
    local boot now id="" since=""
    boot=$(boot_id)
    now=$(uptime_s) || return 1
    [ -n "$boot" ] || return 1
    [ -f "$BOOTFILE" ] && read -r id since < "$BOOTFILE"
    if [ "$id" != "$boot" ] || ! [[ "$since" =~ ^[0-9]{1,12}$ ]] || [ "$since" -gt "$now" ]; then
        dsm_answers && printf '%s %s\n' "$boot" "$now" > "$BOOTFILE"
        return 1
    fi
    [ $((now - since)) -ge "$BOOT_DELAY" ]
}

rules_present() {
    [ -e "$CONF_D/http.autoban.conf" ] || [ -e "$CONF_D/dsm.autoban.conf" ] \
        || [ -e "$RUN/autoban/list.conf" ] || [ -e "$RUN/autoban.stuck" ]
}

# Logs a result once, together with the messages of the helper.
log_change() {
    [ "$1" != "$last" ] || return 0
    last="$1"
    log "$1"
    [ -s "$ERR" ] && cat "$ERR"
    return 0
}

remove_rules() {
    rules_present || return 0
    "$HELPER" nginx-remove >/dev/null 2>"$ERR"
    local rc=$?
    log_change "rules removed ($1), exit code $rc"
    if [ "$rc" != 0 ]; then
        # nginx does not reload. Every attempt takes a while, so try less often.
        wait_s=300
    fi
}

# Text in the notification language, English if a translation is missing.
phrase() {
    local lang file line
    lang=$(sql "SELECT value FROM settings WHERE key='notify_lang';")
    if [ "${lang:-auto}" = auto ]; then
        lang=$(sed -n 's/^maillang="\{0,1\}\([a-z]*\)"\{0,1\}$/\1/p' /etc/synoinfo.conf 2>/dev/null | head -n 1)
    fi
    for file in "${TARGET}/ui/texts/${lang}/strings" "${TARGET}/ui/texts/enu/strings"; do
        line=$(grep -m1 "^$1=" "$file" 2>/dev/null) || continue
        line=${line#*=\"}
        printf '%s\n' "${line%\"}"
        return 0
    done
}

# $1 = key of the text
notify() {
    local text major
    [ -x "$NOTIFY" ] || return 0
    text=$(phrase "$1")
    [ -n "$text" ] || return 0
    major=$(sed -n 's/^majorversion="\([0-9]*\)".*/\1/p' /etc.defaults/VERSION 2>/dev/null | head -n 1)
    if [ "${major:-7}" -ge 7 ]; then
        "$NOTIFY" -c "SYNO.SDS.AutoBan.Application" @administrators \
            "AutoBan:app:app_name" "AutoBan:app:nginx_off" "$text" >/dev/null 2>&1
    else
        "$NOTIFY" @administrators "$(phrase app_name)" "$text" >/dev/null 2>&1
    fi
}

# Turns the protection off for good. $1 = state seen before, $2 = reason.
# Does nothing in app.db if the user changed the state in the meantime.
turn_off() {
    local now
    remove_rules "$2"
    sql "BEGIN IMMEDIATE;
INSERT OR REPLACE INTO state(key,value) SELECT 'nginx_off_reason','$2' FROM state WHERE key='nginx_state' AND value='$1';
INSERT OR REPLACE INTO state(key,value) SELECT 'nginx_off_at',strftime('%s','now') FROM state WHERE key='nginx_state' AND value='$1';
UPDATE state SET value='off' WHERE key='nginx_state' AND value='$1';
COMMIT;" >/dev/null
    # Read it back, otherwise a failed write would start everything again every minute.
    if ! now=$(state_get nginx_state) || [ "$now" = "$1" ]; then
        force_off=1
        log "turned off ($2), but app.db could not be written"
    elif [ "$now" != off ]; then
        return 0
    else
        log "turned off ($2)"
    fi
    # also in the log that the UI shows
    printf '%s WARN website protection turned off (%s), see guard.log in the support data\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" "$2" >> "${PKG_VAR}/log/autoban.log"
    fails=0
    silent=0
    kept=0
    limited_since=""
    notify msg_nginx_off
}

# Tells the user once if the protection is paused or uses a shortened list for long.
# $1 = answer of the helper, $2 = its exit code
watch_limited() {
    local now covered entries
    covered=$(sed -n 's/^covered=//p' <<< "$1")
    entries=$(sed -n 's/^entries=//p' <<< "$1")
    if [ "$2" = 0 ] && [ "${covered:-0}" -ge "${entries:-0}" ]; then
        limited_since=""
        [ -z "$(state_get nginx_limited)" ] || sql "DELETE FROM state WHERE key='nginx_limited';"
        return 0
    fi
    now=$(uptime_s) || return 0
    [ -n "$limited_since" ] || limited_since=$now
    [ $((now - limited_since)) -ge "$LIMITED_AFTER" ] || return 0
    [ -z "$(state_get nginx_limited)" ] || return 0
    # Only if this can be remembered, otherwise the message would come every minute.
    sql "INSERT INTO state(key,value) VALUES('nginx_limited','1');" || return 0
    log "limited for more than $LIMITED_AFTER s"
    notify msg_nginx_limited
}

# Succeeds while the time limit for the confirmation is running.
still_pending() {
    local deadline boot now
    deadline=$(state_get nginx_deadline) && boot=$(state_get nginx_boot) && now=$(uptime_s) || return 1
    [[ "$deadline" =~ ^[0-9]{1,12}$ ]] && [[ "$now" =~ ^[0-9]+$ ]] || return 1
    [ -n "$boot" ] && [ "$boot" = "$(boot_id)" ] || return 1
    local left=$((deadline - now))
    [ "$left" -gt 0 ] && [ "$left" -le "$CONFIRM_SECONDS" ] || return 1
    [ "$left" -ge "$wait_s" ] || wait_s=$left
}

# $1 = current state
check() {
    local out rc reason
    out=$("$HELPER" nginx-check 2>"$ERR")
    rc=$?
    reason=$(sed -n 's/^reason=//p' <<< "$out")
    log_change "exit code $rc, ${reason:-no answer from the helper}"
    if [ "$rc" = 0 ]; then
        fails=0
        silent=0
        [ "$reason" = kept_previous ] && kept=$((kept + 1))
        if [ "$kept" -ge "$MAX_FAILS" ]; then
            turn_off "$1" self_test_failed
        elif [ "$1" = on ]; then
            watch_limited "$out" 0
        fi
        return 0
    fi
    [ "$rc" != 4 ] || wait_s=300
    case "$reason" in
        autoblock_off|list_empty|nginx_not_running|nginx_config_broken|db_unreadable|allow_list_unreadable|dsm_no_answer|shutting_down)
            # Not caused by the rules, they come back when it is over.
            fails=0
            [ "$1" != on ] || watch_limited "$out" "$rc"
            ;;
        too_slow)
            # Even a much shorter list was too slow, so the device is probably just
            # busy. Every attempt costs time as well, so wait longer.
            fails=$((fails + 1))
            if [ "$1" != on ] || [ "$fails" -ge "$MAX_FAILS" ]; then
                turn_off "$1" "$reason"
            else
                wait_s=$BUSY_WAIT
                watch_limited "$out" "$rc"
            fi
            ;;
        dsm_silent)
            # DSM stopped answering right after new rules were set. Once can be chance,
            # so try again, but not forever. Only a successful check resets the number.
            silent=$((silent + 1))
            [ "$silent" -lt "$MAX_FAILS" ] || turn_off "$1" self_test_failed
            ;;
        too_many_rules|list_rejected|self_test_failed|trial_wrong_answer|no_nginx_hook)
            turn_off "$1" "$reason"
            ;;
        *)
            fails=$((fails + 1))
            [ "$fails" -lt "$MAX_FAILS" ] || turn_off "$1" "${reason:-internal}"
            ;;
    esac
}

tick() {
    local state delay=0
    wait_s=$INTERVAL
    boot_delay_over || delay=1
    if ! state=$(state_get nginx_state); then
        remove_rules "app.db not readable"
        return 0
    fi
    [ "$force_off" = 0 ] || state=off
    case "$state" in
        pending)
            if ! still_pending; then
                turn_off pending not_confirmed
                return 0
            fi
            ;;
        on)
            # Rules that are in place must still be checked, e.g. after an unblock.
            [ "$delay" = 0 ] || [ -e "$RUN/autoban/list.conf" ] || return 0
            ;;
        *)
            remove_rules "turned off"
            return 0
            ;;
    esac
    check "$state"
}

pause() {
    local left="$1" step
    while [ "$left" -gt 0 ]; do
        if [ -e "$RELOAD" ]; then
            rm -f "$RELOAD"
            force_off=0
            fails=0
            silent=0
            kept=0
            return 0
        fi
        step=$((left < 3 ? left : 3))
        # in the background, so that a signal is handled at once
        sleep "$step" &
        wait $!
        left=$((left - step))
    done
}

while true; do
    trim_log
    tick
    if [ "$TICKS" -gt 0 ]; then
        TICKS=$((TICKS - 1))
        [ "$TICKS" -gt 0 ] || { rm -f "$PIDFILE"; exit 0; }
        continue
    fi
    pause "$wait_s"
done
