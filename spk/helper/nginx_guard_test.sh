#!/bin/bash
# Emergency tests for the nginx verbs of ab-helper. ONLY FOR TEST DEVICES:
# kills nginx, breaks its config and turns auto block off for a moment.
# Every change is undone at the end. DSM restarts packages when nginx is killed, those
# that stay stopped are started again.
#
#   nginx_guard_test.sh HELPER HELPER_LOW_RULES HELPER_LOW_COST
#
# HELPER_LOW_RULES is built with -DMAX_RULES=100L, HELPER_LOW_COST with
# -DMAX_COST_US=-1L. "ok" always includes that the DSM interface answers.
H=$1 HR=$2 HC=$3
DB=/etc/synoautoblock.db
D=/usr/local/etc/nginx/conf.d
BAD=$D/http.zz-autoban-test.conf
SOCK=/run/autoban-test.sock
QUIET=$D/dsm.zz-autoban-test.conf
FLAG=/run/autoban-test.quiet
BLOCKED=203.0.113.9
PORT=$(sed -n 's/^[[:blank:]]*listen \([0-9]*\) default_server;.*/\1/p' /etc/nginx/nginx.conf | head -n 1)
fail=0

[ "$(id -u)" = 0 ] && [ -x "$H" ] && [ -x "$HR" ] && [ -x "$HC" ] || { echo "usage: see the header"; exit 2; }
[ -e $D/http.autoban.conf ] && { echo "protection is active, turn it off first"; exit 2; }

sql() { sqlite3 -cmd '.timeout 10000' $DB "$1"; }
code() { curl -s -m 5 -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" "http://127.0.0.1:$2"; }
web() { code "$1" 80/webdefault/images/logo.jpg; }
dsm() { code $BLOCKED "$PORT/"; }
row() { sql "INSERT OR REPLACE INTO AutoBlockIP(IP,RecordTime,ExpireTime,Deny,IPStd,Type,Meta) VALUES('$1',1,$2,$3,'test',$4,'$5');"; }
unrow() { sql "DELETE FROM AutoBlockIP WHERE IPStd='test';"; }
# own list, so that the result does not depend on the list of the device. Only odd
# addresses, so that they cannot be merged and the list is too big for "no space left".
fill() { sql "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<4999) INSERT OR REPLACE INTO AutoBlockIP(IP,RecordTime,ExpireTime,Deny,IPStd,Type,Meta) SELECT '198.19.'||(i/125)||'.'||(i%125*2+1),1,0,1,'fill',0,'' FROM n;"; }
workers() { ps -ef | grep '[n]ginx: worker process' | grep -v 'shutting down' | awk '{print $2}' | sort | tr '\n' ' '; }
autoblock() { /usr/syno/bin/synowebapi --exec api=SYNO.Core.Security.AutoBlock method=set version=1 enable=$1 attempts=10 within_mins=5 expire_day=0 >/dev/null 2>&1; }
# DSM can take more than 10 s to start a killed nginx again.
up() { for _ in $(seq 200); do [ "$(dsm)" = 200 ] && return 0; sleep 0.2; done; return 1; }
clean() { ! ls $D/*autoban.conf $D/autoban.tmp /run/autoban /var/tmp/nginx/autoban-trial >/dev/null 2>&1; }
# When nginx is killed, DSM restarts all packages that need it at the same time. Some can
# fail then (seen with File Station and Container Manager), and DSM does not try again.
running() { local p; for p in /var/packages/*/; do p=$(basename "$p"); /usr/syno/bin/synopkg is_onoff "$p" >/dev/null 2>&1 && echo "$p"; done; }
missing() { local p now; now=" $(running | tr '\n' ' ')"; for p in $PACKAGES; do case "$now" in *" $p "*) ;; *) echo "$p" ;; esac; done; }
# Waits until DSM is done, then starts the packages it left stopped, one after the other.
packages_back() {
    local s=$SECONDS quiet=0 p
    while sleep 1; [ $((SECONDS - s)) -lt 240 ]; do
        if systemctl list-jobs --no-legend 2>/dev/null | grep -q '[0-9]'; then quiet=0; continue; fi
        quiet=$((quiet + 1))
        [ $quiet -lt 5 ] || [ -n "$(missing)" ] || break
        [ $quiet -lt 20 ] || break
    done
    for p in $(missing); do
        for _ in 1 2 3; do
            /usr/syno/bin/synopkg start "$p" >/dev/null 2>&1
            /usr/syno/bin/synopkg is_onoff "$p" >/dev/null 2>&1 && { echo "note  DSM left $p stopped, started it again"; continue 2; }
            sleep 5
        done
        echo "FAIL  $p does not start any more, please start it in the Package Center"; fail=$((fail + 1))
    done
    KILLED=
}
# The guard of an installed package removes rules every minute while the protection is off.
# It would remove the rules of this test, and a config test at that moment fails.
AUTOBAN=
/usr/syno/bin/synopkg is_onoff AutoBan >/dev/null 2>&1 && AUTOBAN=1 && /usr/syno/bin/synopkg stop AutoBan >/dev/null 2>&1
PACKAGES=$(running) KILLED=
finish() {
    rm -f $BAD $BAD.off $SOCK $SOCK.old $QUIET $FLAG
    unrow; sql "DELETE FROM AutoBlockIP WHERE IPStd='fill';"
    [ -n "$AB_OFF" ] && autoblock true
    grep -q " /run/autoban " /proc/mounts && umount /run/autoban
    "$H" nginx-remove >/dev/null 2>&1
    [ -z "$KILLED" ] || packages_back
    [ -z "$AUTOBAN" ] || /usr/syno/bin/synopkg start AutoBan >/dev/null 2>&1
}
trap finish EXIT
trap 'exit 1' INT TERM HUP

# run HELPER VERB, sets REASON and RC
go() { local out; out=$("$1" "$2" 2>/tmp/ab-test-err); RC=$?; REASON=$(sed -n 's/^reason=//p' <<< "$out"); }
# t NAME EXPECTED ACTUAL
t() {
    local d; d=$(dsm)
    if [ "$2" = "$3" ] && [ "$d" = 200 ]; then
        echo "ok    $1"
    else
        echo "FAIL  $1: expected '$2', got '$3', DSM $d"; tail -n 3 /tmp/ab-test-err; fail=$((fail + 1))
    fi
}

[ "$(dsm)" = 200 ] || { echo "DSM does not answer on port $PORT"; exit 2; }
fill
row $BLOCKED 0 1 0 ''

go "$H" nginx-apply;                              t "apply" "0 ok 403 200" "$RC $REASON $(web $BLOCKED) $(web 198.18.0.7)"
sql "DELETE FROM AutoBlockIP WHERE IP='$BLOCKED'"
go "$H" nginx-check;                              t "unblocked address is free at once" "0 ok 200" "$RC $REASON $(web $BLOCKED)"
row $BLOCKED 0 1 0 ''
go "$H" nginx-check;                              t "new block waits (15 minutes)" "0 ok 200" "$RC $REASON $(web $BLOCKED)"
go "$H" nginx-apply;                              t "apply does not wait" "0 ok 403" "$RC $REASON $(web $BLOCKED)"
row 203.0.113.0 0 0 3 255.255.255.0
go "$H" nginx-check;                              t "allowed network wins at once" "0 ok 200" "$RC $REASON $(web $BLOCKED)"
sql "DELETE FROM AutoBlockIP WHERE IP='203.0.113.0'"; row 203.0.113.5 0 0 2 203.0.113.12
go "$H" nginx-apply;                              t "allowed range wins" "0 ok 200" "$RC $REASON $(web $BLOCKED)"
row 203.0.113.77 0 0 1 ''
go "$H" nginx-check;                              t "unknown allow entry turns it off" "3 allow_list_unreadable yes" "$RC $REASON $(clean && echo yes)"
unrow; row $BLOCKED 0 1 0 ''

go "$H" nginx-apply
AB_OFF=1; autoblock false
go "$H" nginx-check;                              t "auto block turned off" "3 autoblock_off 200 yes" "$RC $REASON $(web $BLOCKED) $(clean && echo yes)"
autoblock true; AB_OFF=
go "$H" nginx-check;                              t "auto block back on" "0 ok 403" "$RC $REASON $(web $BLOCKED)"

KILLED=1
kill -9 "$(cat /run/nginx.pid)"; sleep 1; up;     t "nginx killed, comes back with the rules" "403" "$(web $BLOCKED)"
# On DSM 6 the workers can outlive the killed master, with the old rules and all ports.
go "$H" nginx-remove; up;                         t "master killed: removed rules are really gone" "0 removed 200" "$RC $REASON $(web $BLOCKED)"
go "$H" nginx-apply;                              t "apply after that" "0 ok 403" "$RC $REASON $(web $BLOCKED)"
packages_back
# A killed nginx leaves its unix socket behind and cannot start again as long as it exists.
echo "server { listen unix:$SOCK; }" > $BAD; "$H" nginx-remove >/dev/null 2>&1; "$H" nginx-apply >/dev/null 2>&1
[ -e /run/autoban/list.conf ] || { echo "FAIL  no rules before the next step"; fail=$((fail + 1)); }
echo 'deny broken' >> /run/autoban/list.conf
KILLED=1; killall -9 nginx; sleep 2
go "$H" nginx-check; up;                          t "nginx killed, list damaged, socket left behind" "yes" "$(clean && echo yes)"
# DSM 6 starts nginx with a minimal config then. The helper must bring back the normal one.
                                                  t "websites are back as well" "200" "$(web $BLOCKED)"
rm -f $BAD
packages_back
go "$H" nginx-apply;                              t "apply after that" "0 ok" "$RC $REASON"

# The same without the socket: DSM restarts nginx by itself before the helper looks.
echo 'deny broken' >> /run/autoban/list.conf
KILLED=1; killall -9 nginx; sleep 5
go "$H" nginx-check; up;                          t "nginx restarted by DSM with a damaged list" "yes 200" "$(clean && echo yes) $(web $BLOCKED)"
packages_back
go "$H" nginx-apply;                              t "apply after that" "0 ok 403" "$RC $REASON $(web $BLOCKED)"

echo 'broken' > $BAD
row 203.0.113.10 0 1 0 ''
go "$H" nginx-apply;                              t "somebody else's broken file" "4 nginx_config_broken yes" "$RC $REASON $(clean && echo yes)"
rm -f $BAD
go "$H" nginx-remove;                             t "rules gone after the repair" "0 removed 200" "$RC $REASON $(web $BLOCKED)"
go "$H" nginx-apply;                              t "file repaired" "0 ok" "$RC $REASON"

go "$HR" nginx-apply;                             t "fixed limit" "3 too_many_rules yes" "$RC $REASON $(clean && echo yes)"
go "$HC" nginx-apply;                             t "measured limit" "3 too_slow yes" "$RC $REASON $(clean && echo yes)"

mkdir -p /run/autoban && mount -t tmpfs -o size=64k tmpfs /run/autoban
go "$H" nginx-apply;                              t "no space left" "3 write_failed" "$RC $REASON"
umount /run/autoban; rmdir /run/autoban 2>/dev/null

sqlite3 $DB "BEGIN EXCLUSIVE; SELECT 1;" ".shell sleep 3" "COMMIT;" >/dev/null &
go "$H" nginx-apply; wait $!;                     t "database busy for 3 s" "0 ok" "$RC $REASON"

# kill the helper at different moments, nginx must always be able to start
bad=0
for ms in 0.02 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 0.9 1.0 1.2; do
    "$H" nginx-remove >/dev/null 2>&1
    "$H" nginx-apply >/dev/null 2>&1 & p=$!
    sleep $ms; kill -9 $p 2>/dev/null; wait $p 2>/dev/null
    nginx -t -q -c /etc/nginx/nginx.conf 2>/tmp/ab-test-err || { bad=$((bad + 1)); grep emerg /tmp/ab-test-err; }
    [ -e $D/http.autoban.conf ] && [ ! -e $D/dsm.autoban.conf ] && bad=$((bad + 100))
done
sleep 1
t "helper killed 12 times, config stays valid" "0 0" "$bad $(ps -ef | grep -c '[a]utoban-trial')"
go "$H" nginx-apply;                              t "apply after that" "0 ok 403" "$RC $REASON $(web $BLOCKED)"
for _ in 1 2 3; do "$H" nginx-apply >/dev/null 2>&1 & done; wait
go "$H" nginx-status;                             t "three runs at once" "0 ok" "$RC $REASON"

# DSM does not answer the self-test although it answered just before, e.g. a busy device.
# With the flag nginx closes the connection for the address of the self-test only.
# Without the file cache, because each worker would remember that the flag is missing.
cat > $QUIET <<'CONF'
open_file_cache off;
set $abtest "";
if (-e /run/autoban-test.quiet) { set $abtest A; }
if ($remote_addr = 192.0.2.1) { set $abtest "${abtest}B"; }
if ($abtest = AB) { return 444; }
CONF
# Without rules, so that apply reloads nginx and it reads the new file.
"$H" nginx-remove >/dev/null 2>&1; go "$H" nginx-apply; touch $FLAG
t "DSM silent for the self-test (precondition)" "000" "$(for _ in $(seq 20); do code 192.0.2.1 "$PORT/"; echo; done | sort -u)"
go "$H" nginx-check;                              t "DSM silent, rules not new: only a pause" "3 dsm_no_answer yes" "$RC $REASON $(clean && echo yes)"
rm -f $FLAG; go "$H" nginx-apply; "$H" nginx-check >/dev/null 2>&1; touch $FLAG
go "$H" nginx-check;                              t "the same in the short check" "3 dsm_no_answer yes" "$RC $REASON $(clean && echo yes)"
go "$H" nginx-apply;                              t "DSM silent after new rules" "3 dsm_silent yes" "$RC $REASON $(clean && echo yes)"
rm -f $FLAG $QUIET
go "$H" nginx-apply;                              t "DSM answers again" "0 ok 403" "$RC $REASON $(web $BLOCKED)"

# A crashed nginx leaves its unix socket behind, then nginx ignores every reload.
echo "server { listen unix:$SOCK; }" > $BAD; "$H" nginx-remove >/dev/null 2>&1; "$H" nginx-apply >/dev/null 2>&1
mv $SOCK $SOCK.old; mv $BAD $BAD.off; "$H" nginx-remove >/dev/null 2>&1; "$H" nginx-apply >/dev/null 2>&1
mv $SOCK.old $SOCK; mv $BAD.off $BAD
w=$(workers); { systemctl reload nginx || initctl reload nginx; } >/dev/null 2>&1; sleep 4
t "unused socket blocks the reload (precondition)" "$w" "$(workers)"
go "$H" nginx-remove;                             t "remove in spite of that" "0 removed 200 yes" "$RC $REASON $(web $BLOCKED) $(clean && echo yes)"
rm -f $BAD
go "$H" nginx-apply;                              t "apply after that" "0 ok 403" "$RC $REASON $(web $BLOCKED)"

go "$H" nginx-remove;                             t "remove" "0 removed 200 yes" "$RC $REASON $(web $BLOCKED) $(clean && echo yes)"
echo "failed: $fail"
exit $fail
