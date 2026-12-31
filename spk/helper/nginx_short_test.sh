#!/bin/bash
# Tests the short check and the shortened list of ab-helper. ONLY FOR TEST DEVICES
# with a big block list (50,000 entries or more). Stop the package first. Changes
# the block list for a moment, takes about a minute.
#
#   nginx_short_test.sh HELPER HELPER_SLOW
#
# HELPER_SLOW is built with -DMAX_COST_US=250L -DRETRY_S=20 -DTHROTTLE_S=1. The
# number has to be smaller than the cost of the full list on this device.
H=$1 HS=$2
DB=/etc/synoautoblock.db STATUS=/run/autoban.status STAMP=/run/autoban/stamp LIST=/run/autoban/list.conf
TESTED=/run/autoban/tested LOG=/var/log/nginx/error.log OTHER=/usr/local/etc/nginx/conf.d/autoban-test.none
A=203.0.113.9 B=203.0.113.20 NET6=3fff:abcd::1
fail=0
[ "$(id -u)" = 0 ] && [ -x "$H" ] && [ -x "$HS" ] || { echo "usage: see the header"; exit 2; }
[ -e /usr/local/etc/nginx/conf.d/http.autoban.conf ] && { echo "protection is active, stop the package first"; exit 2; }
IF=lo # IPv6 can be turned off on the others

sql() { sqlite3 -cmd '.timeout 10000' $DB "$1"; }
row() { sql "INSERT OR REPLACE INTO AutoBlockIP(IP,RecordTime,ExpireTime,Deny,IPStd,Type,Meta) VALUES('$1',1,0,1,'test',0,'');"; }
unrow() { sql "DELETE FROM AutoBlockIP WHERE IPStd='test'${1:+ AND IP='$1'};"; }
web() { curl -s -m 5 -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" http://127.0.0.1:80/webdefault/images/logo.jpg; }
get() { sed -n "s/^$1=//p" $STATUS; }
finish() { unrow; rm -f $OTHER /usr/local/etc/nginx/conf.d/http.a-autoban-test.conf; ip -6 addr del $NET6/64 dev "$IF" 2>/dev/null; "$H" nginx-remove >/dev/null 2>&1; }
trap finish EXIT
trap 'exit 1' INT TERM HUP
# run HELPER VERB, sets REASON, RC, KIND (short|full) and MS (CPU time)
go() {
    local out a b s=$STAMP.none
    [ -e $STAMP ] && s=$(stat -c %i:%Y $STAMP)
    a=$(awk '{print $16+$17}' /proc/$$/stat)
    out=$("$1" "$2" 2>/tmp/ab-short-err); RC=$?
    b=$(awk '{print $16+$17}' /proc/$$/stat); MS=$(((b - a) * 10))
    REASON=$(sed -n 's/^reason=//p' <<< "$out"); KIND=full
    [ -e $STAMP ] && [ "$s" = "$(stat -c %i:%Y $STAMP)" ] && KIND=short
}
# lines of the self-test in the log of nginx, DSM 7 writes them with a delay
logged() { sleep 2; grep -c 'client: 192\.0\.2\.1,' $LOG; }
t() { if [ "$2" = "$3" ]; then echo "ok    $1 ($MS ms CPU)"; else echo "FAIL  $1: expected '$2', got '$3'"; tail -n 3 /tmp/ab-short-err; cat $STATUS; fail=$((fail + 1)); fi; }

unrow; row $A; row $B; sleep 3
go "$H" nginx-apply;  t "apply, own block works" "0 ok 403" "$RC $REASON $(web $A)"
echo "      $(get entries) entries, $(get covered) covered, $(get rules) rules, $(get cost_us) us"
t "everything is covered" "$(get entries)" "$(get covered)"
go "$H" nginx-check;  t "first check is complete" "0 full" "$RC $KIND"
go "$H" nginx-check;  t "second check is short" "0 short" "$RC $KIND"
n=$(logged); go "$H" nginx-check; go "$H" nginx-check
t "short checks leave no lines in the log of nginx" "0 short $n" "$RC $KIND $(logged)"
rm -f $STAMP; go "$H" nginx-check
t "neither does a complete check without a change" "0 full $n" "$RC $KIND $(logged)"
: > $OTHER; go "$H" nginx-check
t "websites are tested after a change of the nginx config" "0 yes" "$RC $([ "$(logged)" -gt "$n" ] && echo yes)"
n=$(logged); go "$H" nginx-check; t "and then not again" "0 $n" "$RC $(logged)"
read -r key at < $TESTED; echo "$key $((at - 3600))" > $TESTED; go "$H" nginx-check
t "websites are tested again after an hour" "0 yes" "$RC $([ "$(logged)" -gt "$n" ] && echo yes)"
echo "allow 192.0.2.1;" > /usr/local/etc/nginx/conf.d/http.a-autoban-test.conf; nginx -s reload; sleep 2
go "$H" nginx-check; t "rules without effect are noticed after a change" "3 self_test_failed" "$RC $REASON"
rm -f /usr/local/etc/nginx/conf.d/http.a-autoban-test.conf; go "$H" nginx-apply; t "apply again" "0 ok 403" "$RC $REASON $(web $A)"
sleep 1; go "$H" nginx-check; go "$H" nginx-check
unrow $A
go "$H" nginx-check;  t "unblocked at once" "0 full 200 403" "$RC $KIND $(web $A) $(web $B)"
row $A; go "$H" nginx-check; unrow $B
go "$H" nginx-check;  t "two changes within a second" "0 full 200" "$RC $KIND $(web $B)"
row $B; sleep 3; go "$H" nginx-check; go "$H" nginx-check
t "short, new block still waits" "0 short 200 403" "$RC $KIND $(web $B) $(web $A)"
read -r _ until _ < <(tail -n 1 $STAMP); t "next complete check when the wait is over" "yes" "$([ "$until" -le $(($(stat -c %Y $LIST) + 900)) ] && echo yes)"
if ip -6 addr add $NET6/64 dev "$IF" 2>/dev/null; then
    go "$H" nginx-check; t "new local IPv6 network is allowed at once" "0 full 1" "$RC $KIND $(grep -c '^allow 3fff:abcd::/64;' $LIST)"
    ip -6 addr del $NET6/64 dev "$IF"
else
    echo "FAIL  no IPv6 address could be added to '$IF'"; fail=$((fail + 1))
fi
sleep 1; go "$H" nginx-check; go "$H" nginx-check
echo "deny 198.51.100.1; #0" >> $LIST
go "$H" nginx-check;  t "changed rule file is noticed" "full" "$KIND"
"$H" nginx-remove >/dev/null 2>&1

sleep 3
go "$HS" nginx-apply; t "too slow: shortened, own blocks stay" "0 ok 403 403" "$RC $REASON $(web $A) $(web $B)"
echo "      $(get entries) entries, $(get covered) covered, $(get rules) rules, $(get cost_us) us"
t "only a part is covered" "yes" "$([ "$(get covered)" -lt "$(get entries)" ] && [ "$(get covered)" -gt 1000 ] && [ "$(get cost_us)" -le 250 ] && echo yes)"
go "$HS" nginx-check; go "$HS" nginx-check; t "short check of the shortened list" "0 short" "$RC $KIND"
i=$(stat -c %i $LIST); at=$(get limited_at); sleep 21
go "$HS" nginx-check; t "tries again, still too slow: rules stay" "0 ok $i yes" "$RC $REASON $(stat -c %i $LIST) $([ "$(get limited_at)" -gt "$at" ] && echo yes)"
unrow $B
go "$HS" nginx-check; t "unblocking works with a shortened list" "0 200 403" "$RC $(web $B) $(web $A)"
sleep 2; sed -i 's/^limited_at=.*/limited_at=1/' $STATUS; rm -f $STAMP; touch -d '1 hour ago' $LIST
go "$H" nginx-check;  t "fast enough again: full list is back" "0 $(get entries) 0" "$RC $(get covered) $(get limit)"
echo "failed: $fail"
exit $fail
