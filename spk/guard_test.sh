#!/bin/bash
# Tests autoban-guard.sh with a fake helper. Runs anywhere, changes nothing on the system.
cd "$(dirname "$0")" || exit 1
T=$(mktemp -d "${TMPDIR:-/tmp}/guard-test.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
mkdir -p "$T"/{var/log,var/tmp,target/ui,conf.d,run,proc/sys/kernel/random}
cp -R APP/ui/texts "$T/target/ui/"
DB=$T/var/app.db
fail=0

# Fake helper: answers with the lines "RC REASON [COVERED ENTRIES]" of the file "answers", the last
# one again and again. Every check takes as many seconds of uptime as the file "step" says.
cat > "$T/helper" <<'H'
#!/bin/bash
T=$(dirname "$0"); echo "$1" >> "$T/calls"
if [ "$1" = nginx-remove ]; then rm -f "$T"/conf.d/*; exit "$(cat "$T/remove_rc" 2>/dev/null || echo 0)"; fi
read -r rc reason covered entries < "$T/answers"
if [ -f "$T/step" ]; then read -r up _ < "$T/proc/uptime"; echo "$((${up%.*} + $(cat "$T/step"))).0 1" > "$T/proc/uptime"; fi
[ "$(wc -l < "$T/answers")" -gt 1 ] && { tail -n +2 "$T/answers" > "$T/a2"; mv "$T/a2" "$T/answers"; }
if [ "$rc" = 0 ]; then touch "$T/conf.d/http.autoban.conf"; else rm -f "$T"/conf.d/*; fi
echo "reason=$reason"; [ -z "$entries" ] || printf 'covered=%s\nentries=%s\n' "$covered" "$entries"; exit "$rc"
H
printf '#!/bin/sh\necho "$@" >> "%s/notified"\n' "$T" > "$T/notify"
printf '#!/bin/sh\necho x >> "%s/curls"; cat "%s/http"\n' "$T" "$T" > "$T/curl"
chmod 755 "$T/helper" "$T/notify" "$T/curl"

sql() { sqlite3 "$DB" "$1"; }
# setup STATE ANSWER...
setup() {
    rm -rf "$T"/{calls,notified,remove_rc,curls,step} "$T/run/autoban" "$T"/conf.d/* "$DB"; sqlite3 "$DB" < internal/appdb/schema.sql
    echo "1000.50 2000.00" > "$T/proc/uptime"; echo boot-a > "$T/proc/sys/kernel/random/boot_id"
    echo 200 > "$T/http"; echo "boot-a 100" > "$T/var/guard.boot" # DSM has been answering for long
    [ -z "$1" ] || sql "INSERT INTO state VALUES('nginx_state','$1'),('nginx_deadline','1200'),('nginx_boot','boot-a');"
    shift; printf '%s\n' "$@" > "$T/answers"
}
count() { cat "$2" 2>/dev/null | grep -c "$1"; }
# go TICKS: result in R is "STATE REASON checks=N removes=N notified=N rules=N", "-" = not set
go() {
    AUTOBAN_ROOT=$T AUTOBAN_HELPER=$T/helper AUTOBAN_PROC=$T/proc AUTOBAN_NGINX_CONF_D=$T/conf.d AUTOBAN_RUN=$T/run \
        AUTOBAN_NOTIFY=$T/notify AUTOBAN_CURL=$T/curl AUTOBAN_GUARD_TICKS=$1 bash APP/bin/autoban-guard.sh > "$T/out" 2>&1
    local s="" r=""
    if [ -f "$DB" ]; then
        s=$(sql "SELECT value FROM state WHERE key='nginx_state'" 2>/dev/null)
        r=$(sql "SELECT value FROM state WHERE key='nginx_off_reason'" 2>/dev/null)
    fi
    R="${s:--} ${r:--} checks=$(count check "$T/calls") removes=$(count remove "$T/calls") notified=$(count . "$T/notified") rules=$(find "$T/conf.d" -type f | grep -c .)"
}
t() {
    if [ "$2" = "$R" ]; then echo "ok    $1"; else echo "FAIL  $1: expected '$2', got '$R'"; cat "$T/out"; fail=$((fail + 1)); fi
}
rules() { touch "$T/conf.d/http.autoban.conf"; }

setup "" "0 ok";                           go 2; t "never turned on: does nothing" "- - checks=0 removes=0 notified=0 rules=0"
setup off "0 ok"; rules;                   go 2; t "off: takes leftover rules away" "off - checks=0 removes=1 notified=0 rules=0"
setup on "0 ok";                           go 3; t "on" "on - checks=3 removes=0 notified=0 rules=1"
W="on - checks=0 removes=0 notified=0 rules=0"; A="on - checks=1 removes=0 notified=0 rules=1"
up() { echo "$1.0 1" > "$T/proc/uptime"; }
setup on "0 ok"; rm "$T/var/guard.boot"; echo 000 > "$T/http"
go 1;                                      t "restart: nginx does not answer yet" "$W"
up 2000; echo 502 > "$T/http"; go 1;       t "slow restart: DSM is not ready yet" "$W"
up 2100; echo 200 > "$T/http"; go 1;       t "slow restart: DSM answers, the time starts now" "$W"
up 2399; go 1;                             t "slow restart: 299 s later" "$W"
up 2400; go 1;                             t "slow restart: 300 s later" "$A"
[ "$(grep -c . "$T/curls")" = 3 ] && echo "ok    asks only until DSM answered" || { echo "FAIL  asked $(grep -c . "$T/curls") times"; fail=$((fail + 1)); }
setup on "0 ok"; echo "boot-old 100" > "$T/var/guard.boot"; go 1; t "time of an earlier start does not count" "$W"
setup on "0 ok"; echo "boot-a x" > "$T/var/guard.boot"; go 1; t "broken file: waits again" "$W"
setup on "0 ok"; rm "$T/var/guard.boot"; mkdir -p "$T/run/autoban"; touch "$T/run/autoban/list.conf"; go 1; t "rules in place are checked in any case" "$A"
setup off "0 ok"; rm "$T/var/guard.boot"; go 1; R=$(cat "$T/var/guard.boot"); t "time runs while the protection is off" "boot-a 1000"
setup pending "0 ok";                      go 2; t "pending, in time" "pending - checks=2 removes=0 notified=0 rules=1"
setup pending "0 ok"; rules; echo "1200.0 1" > "$T/proc/uptime"; go 2; t "pending, time is up" "off not_confirmed checks=0 removes=1 notified=1 rules=0"
setup pending "0 ok"; rules; echo boot-b > "$T/proc/sys/kernel/random/boot_id"; go 2; t "pending, restarted" "off not_confirmed checks=0 removes=1 notified=1 rules=0"
setup pending "0 ok"; echo "10.0 1" > "$T/proc/uptime"; go 1; t "pending, deadline too far away" "off not_confirmed checks=0 removes=0 notified=1 rules=0"
setup pending "0 ok"; sql "UPDATE state SET value='x' WHERE key='nginx_deadline'"; go 1; t "pending, deadline broken" "off not_confirmed checks=0 removes=0 notified=1 rules=0"
for r in autoblock_off list_empty nginx_not_running nginx_config_broken db_unreadable allow_list_unreadable dsm_no_answer shutting_down; do
    setup on "3 $r";                       go 5; t "pause and go on: $r" "on - checks=5 removes=0 notified=0 rules=0"
done
setup on "0 ok" "3 autoblock_off" "3 autoblock_off" "0 ok"; go 4; t "auto block off and on again" "on - checks=4 removes=0 notified=0 rules=1"
setup on "3 dsm_silent" "0 ok";            go 3; t "DSM silent once after new rules: goes on" "on - checks=3 removes=0 notified=0 rules=1"
setup on "3 dsm_silent" "3 dsm_no_answer" "3 dsm_silent" "3 dsm_no_answer" "3 dsm_silent"; go 7; t "DSM silent again and again: off" "off self_test_failed checks=5 removes=0 notified=1 rules=0"
grep -q "WARN website protection turned off (self_test_failed)" "$T/var/log/autoban.log" && echo "ok    reason in the log of the UI" || { echo "FAIL  reason is missing in autoban.log"; fail=$((fail + 1)); }
for r in too_many_rules list_rejected self_test_failed trial_wrong_answer no_nginx_hook; do
    setup on "3 $r";                       go 5; t "off at once: $r" "off $r checks=1 removes=0 notified=1 rules=0"
done
for r in too_slow trial_failed write_failed reload_failed something_new; do
    setup on "3 $r";                       go 5; t "off after 3 times: $r" "off $r checks=3 removes=0 notified=1 rules=0"
done
setup pending "3 too_slow";                go 5; t "too slow before the confirmation" "off too_slow checks=1 removes=0 notified=1 rules=0"
setup on "3 too_slow" "3 too_slow" "0 ok"; go 5; t "busy for a while, goes on" "on - checks=5 removes=0 notified=0 rules=1"
setup on "1";                              go 5; t "helper without an answer" "off internal checks=3 removes=0 notified=1 rules=0"
setup on "3 trial_failed" "3 trial_failed" "0 ok" "3 trial_failed" "3 trial_failed" "0 ok"; go 6; t "single failures do not add up" "on - checks=6 removes=0 notified=0 rules=1"
setup on "0 kept_previous" "0 ok" "0 kept_previous" "0 ok" "0 kept_previous"; go 6; t "new lists fail again and again" "off self_test_failed checks=5 removes=1 notified=1 rules=0"
setup on "4 autoblock_off";                go 2; t "stuck, but only paused" "on - checks=2 removes=0 notified=0 rules=0"
setup off "0 ok"; rules; echo 4 > "$T/remove_rc"; touch "$T/run/autoban.stuck"; go 3; t "off, but stuck: tries again" "off - checks=0 removes=3 notified=0 rules=0"; rm -f "$T/run/autoban.stuck"
setup on "0 ok"; rules; rm -f "$DB";       go 2; t "app.db missing" "- - checks=0 removes=1 notified=0 rules=0"; [ ! -e "$DB" ] || { echo "FAIL  created app.db"; fail=$((fail + 1)); }
setup on "0 ok"; rules; echo garbage > "$DB"; go 2; t "app.db broken" "- - checks=0 removes=1 notified=0 rules=0"
setup on "3 too_many_rules"; sql "CREATE TRIGGER x BEFORE UPDATE ON state BEGIN SELECT RAISE(ABORT,'x'); END; CREATE TRIGGER y BEFORE INSERT ON state BEGIN SELECT RAISE(ABORT,'x'); END;"; go 4; t "off cannot be saved: does not try again" "on - checks=1 removes=0 notified=1 rules=0"

# limited for long: one message, until the protection is complete again
long() { echo 3000 > "$T/step"; }
setup on "0 ok 5 9"; long;                 go 3; t "shortened list, 6000 s" "on - checks=3 removes=0 notified=0 rules=1"
setup on "0 ok 5 9"; long;                 go 8; t "shortened list, one message after 2 hours" "on - checks=8 removes=0 notified=1 rules=1"
grep -q 'zwei Stunden\|two hours' "$T/notified" && echo "ok    text of the message" || { echo "FAIL  text: $(cat "$T/notified")"; fail=$((fail + 1)); }
go 5; t "restarted guard does not repeat it" "on - checks=13 removes=0 notified=1 rules=1"
setup on "3 autoblock_off"; long;          go 8; t "paused for long" "on - checks=8 removes=0 notified=1 rules=0"
setup on "0 ok 5 9" "0 ok 5 9" "0 ok 9 9" "0 ok 5 9" "0 ok 5 9" "0 ok 5 9" "0 ok 9 9"; long; go 8; t "shortened now and then" "on - checks=8 removes=0 notified=0 rules=1"
setup on "0 ok 9 9"; long; sql "INSERT INTO state VALUES('nginx_limited','1')"; go 1; R=$(sql "SELECT count(*) FROM state WHERE key='nginx_limited'"); t "complete again: may tell next time" "0"

# text of the message, English as a fallback
for l in ger:Schutz fre:protection; do
    setup on "3 too_many_rules"; sql "UPDATE settings SET value='${l%:*}' WHERE key='notify_lang'"; go 1
    grep -q "${l#*:}" "$T/notified" && echo "ok    message in ${l%:*}" || { echo "FAIL  message in ${l%:*}: $(cat "$T/notified")"; fail=$((fail + 1)); }
done

# signal, wake-up and single instance
if [ -d /proc/self ]; then
    setup on "0 ok"
    run() { AUTOBAN_ROOT=$T AUTOBAN_HELPER=$T/helper AUTOBAN_PROC=$T/proc AUTOBAN_NGINX_CONF_D=$T/conf.d AUTOBAN_RUN=$T/run AUTOBAN_NOTIFY=$T/notify AUTOBAN_CURL=$T/curl bash APP/bin/autoban-guard.sh > "$T/out" 2>&1; }
    run & sleep 1; run; R=$?; t "second instance ends" "0"
    touch "$T/var/guard.reload"; sleep 4; R=$(grep -c check "$T/calls"); t "guard.reload wakes it up" "2"
    kill "$(cat "$T/var/guard.pid")"; sleep 1; R="$(find "$T/var/guard.pid" "$T/conf.d" -type f 2>/dev/null)"; t "signal: ends, rules stay for the stop script" "$T/conf.d/http.autoban.conf"
fi
echo "failed: $fail"
exit "$fail"
