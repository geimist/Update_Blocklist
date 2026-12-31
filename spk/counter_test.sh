#!/bin/bash
# Tests autoban-counter.sh with a fake helper. Runs anywhere, changes nothing on the system.
cd "$(dirname "$0")" || exit 1
T=$(mktemp -d "${TMPDIR:-/tmp}/counter-test.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/var/log"
DB=$T/var/app.db
fail=0
# Fake helper: every start runs the next line of the file "plan".
cat > "$T/helper" <<'H'
#!/bin/bash
T=$(dirname "$0"); echo "$*" >> "$T/calls"
line=$(sed -n "$(grep -c . "$T/calls")p" "$T/plan")
wait_signal() { trap 'echo "hit 7200 0 0 5"; exit 0' TERM; while :; do sleep 0.1; done; }
eval "$line"
H
chmod 755 "$T/helper"
sql() { sqlite3 "$DB" "$1"; }
setup() { rm -rf "$DB" "$T/calls" "$T/var/log/counter.log"; sqlite3 "$DB" < internal/appdb/schema.sql; sql "INSERT INTO state VALUES('hits_state','$1')"; cat > "$T/plan"; }
start() { AUTOBAN_ROOT=$T AUTOBAN_HELPER=$T/helper AUTOBAN_COUNTER_RETRY=1 bash APP/bin/autoban-counter.sh & pid=$!; }
ended() { local _; for _ in $(seq 50); do kill -0 "$pid" 2>/dev/null || return 0; sleep 0.1; done; kill -9 "$pid"; return 1; }
t() {
    if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: expected '$3', got '$2'"; cat "$T/var/log/counter.log"; fail=$((fail + 1)); fi
}
rows() { sql "SELECT hour, web_open, web_denied, other FROM hits ORDER BY hour" | tr '\n' ' '; }
calls() { cat "$T/calls" 2>/dev/null | grep -c .; }

setup off <<< 'wait_signal'
start; ended; t "turned off: does not start the helper" "$?$(calls)" "00"

setup on <<'P'
echo "hit 3600 1 2 3"; echo "hit 3600 10 0 0"; echo reload
echo "hit 7200 4 0 0"; wait_signal
P
start; sleep 1; t "running, PID file is there" "$(cat "$T/var/counter.pid")" "$pid"
t "sums of one hour are added up, new list starts at once" "$(rows)$(calls)" "3600|11|2|3 7200|4|0|0 2"
if [ -d /proc/self ]; then # without /proc it cannot see the first one
    AUTOBAN_ROOT=$T AUTOBAN_HELPER=$T/helper bash APP/bin/autoban-counter.sh; t "second counter ends at once" "$?$(calls)" "02"
fi
kill -TERM "$pid" 2>/dev/null; ended; t "ends after SIGTERM" "$?" "0"
t "PID file is gone" "$(find "$T/var" -name counter.pid)" ""

setup on <<< 'wait_signal'
start; sleep 0.7; kill -TERM "$pid"; ended; t "SIGTERM: last sums are stored" "$?$(rows)" "07200|0|0|5 "

setup on <<'P'
exit 1
echo "hit 3600 1 0 0; DROP TABLE hits 0"; echo "hit 3600 -1 0 0"; echo "hit x"; echo "hit 3600 0 0 1"; wait_signal
P
start; sleep 0.6; n=$(calls); sleep 1.2; t "helper failed: tries again after a pause" "$n$(calls)" "12"
t "only accepts numbers" "$(rows)" "3600|0|0|1 "
sql "UPDATE state SET value='off' WHERE key='hits_state'"; kill -TERM "$pid"; ended; t "turned off" "$?" "0"
echo "failed: $fail"
exit "$fail"
