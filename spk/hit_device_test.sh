#!/bin/bash
# Tests the counter for attempts of blocked addresses with the installed package.
# Only on a DSM test device: stops the package and changes the block list for a moment.
# Sums counted so far and the switch are put back at the end. Takes about 3 minutes. Run as root:
#   hit_device_test.sh HIT_SEND          (built from helper/hit_send.c)
SEND=${1:?path of hit_send}
export PATH=$PATH:/usr/syno/bin:/usr/syno/sbin
P=/var/packages/AutoBan; DB=$P/var/app.db; LIVE=/run/autoban.hits; fail=0
[ "$(id -u)" = 0 ] && [ -x "$SEND" ] || { echo "run as root, with the path of hit_send"; exit 2; }
IP=$(ip -4 addr show scope global | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | head -n 1)
A=203.0.113.77; B=203.0.113.78; SIX=3fff:77::1 OK6=3fff:78::1 # reserved for documentation
case "$(uname -m)" in x86_64) arch=x86_64 ;; i686) arch=i686 ;; aarch64) arch=aarch64 ;; *) arch=armv7 ;; esac
sys() { sqlite3 -cmd '.timeout 5000' /etc/synoautoblock.db "$1"; }
app() { sqlite3 -cmd '.timeout 5000' "$DB" "$1"; }
block() { sys "INSERT OR REPLACE INTO AutoBlockIP(IP,RecordTime,ExpireTime,Deny,IPStd,Type,Meta) VALUES('$1',1,0,1,'test',0,'');"; }
api() {
    local body="$2" m=GET; [ -z "$body" ] || m=POST
    printf '%s' "$body" | su -s /bin/sh AutoBan -c "AUTOBAN_SKIP_AUTH=1 GATEWAY_INTERFACE=CGI/1.1 SERVER_PROTOCOL=HTTP/1.1 REMOTE_ADDR=127.0.0.1 \
        REQUEST_METHOD=$m CONTENT_TYPE=application/json CONTENT_LENGTH=${#body} QUERY_STRING='$1' SCRIPT_NAME=/index.cgi $P/target/bin/ui-bin/ab-api-$arch"
}
# New blocks can wait 15 minutes for nginx, so apply them at once.
rules() { [ ! -e /run/autoban/list.conf ] || "$P/target/bin/helper/ab-helper-$arch" nginx-apply >/dev/null 2>&1; }
worker() { for p in /proc/[0-9]*; do { tr '\0' ' ' < "$p/cmdline"; } 2>/dev/null | grep -q "ab-helper-$arch count-hits" && echo "${p#/proc/}"; done; }
live() { sed -n 's/^\(web_open\|web_denied\|other\)=0*\([0-9]\)/\2/p' $LIVE 2>/dev/null | tr '\n' ' '; }
stored() { app "SELECT ifnull(sum(web_open),0)||' '||ifnull(sum(web_denied),0)||' '||ifnull(sum(other),0)||' ' FROM hits"; }
t() { # NAME SECONDS CONDITION
    local i=0
    until eval "$3"; do
        [ "$i" -lt "$2" ] || { echo "FAIL  $1 (live $(live)stored $(stored)worker $(worker))"; fail=$((fail + 1)); return; }
        sleep 1; i=$((i + 1))
    done
    echo "ok    $1 ($i s)"
}
cleanup() {
    ip route del blackhole $B/32 2>/dev/null
    sys "DELETE FROM AutoBlockIP WHERE IPStd='test'"
    api action=hits '{"do":"off"}' >/dev/null; sleep 2
    app "DELETE FROM hits; INSERT INTO hits SELECT * FROM hits_saved; DROP TABLE hits_saved; DELETE FROM state WHERE key='hits_state'"
    [ "$WAS" != on ] || api action=hits '{"do":"on"}' >/dev/null
}
app "SELECT 1 FROM hits_saved LIMIT 1" >/dev/null 2>&1 && { echo "table hits_saved is left from an aborted run, look at it first"; exit 2; }
WAS=$(app "SELECT value FROM state WHERE key='hits_state'")
api action=hits '{"do":"off"}' >/dev/null; sleep 2 # stores the sums of this hour
app "CREATE TABLE hits_saved AS SELECT * FROM hits" || exit 2
trap cleanup EXIT

app "DELETE FROM hits"
sys "DELETE FROM AutoBlockIP WHERE IPStd='test'"; block $A; block $SIX; block $OK6
sys "UPDATE AutoBlockIP SET Deny=0 WHERE IP='$OK6'" # on the allow list
rules
# The first field changes with the protection, so remember which one counts.
# shellcheck disable=SC2034 # used in the conditions
if [ -e /run/autoban/list.conf ]; then web='0 5 ' web2='0 6 '; else web='5 0 ' web2='6 0 '; fi
api action=hits '{"do":"on"}' | tail -n 1 | grep -q '"enabled":true' && echo "ok    turned on through the API" || { echo "FAIL  API"; fail=1; }
t "helper runs" 5 '[ -n "$(worker)" ]'
ids() { sed -n 's/^[UG]id:[[:blank:]]*//p' "/proc/$(worker)/status" 2>/dev/null; }
t "without root" 20 '[ -n "$(ids)" ] && ! ids | grep -qw 0'
"$SEND" $A "$IP" 443 3 >/dev/null; "$SEND" $A "$IP" 443 3 >/dev/null; "$SEND" $A "$IP" 5000 4 >/dev/null; "$SEND" $A "$IP" 443 9 16 40000 >/dev/null
"$SEND" $SIX ::1 80 2 >/dev/null; "$SEND" $OK6 ::1 80 7 >/dev/null; "$SEND" $B "$IP" 443 5 >/dev/null
t "IPv4 and IPv6, ports, repeats, allow list, other addresses" 3 '[ "$(live)" = "${web}4 " ]'
t "API adds the current hour" 1 'api "action=hits&days=7" | tail -n 1 | grep -q "\"other\":4"'
w=$(worker); block $B; rules
t "new list is read" 75 '[ -n "$(worker)" ] && [ "$(worker)" != "$w" ]'; sleep 4
"$SEND" $B "$IP" 443 1 >/dev/null; t "new address counts, sums are kept" 3 '[ "$(live)" = "${web2}4 " ]'
kill -9 "$(cat $P/var/counter.pid)"; t "script killed: helper ends as well" 5 '[ -z "$(worker)" ]'
t "script killed: comes back, sums are kept" 40 '[ -n "$(worker)" ] && [ "$(live)" = "${web2}4 " ]'
w=$(worker); sleep 4; c() { awk '{print $14+$15}' "/proc/$w/stat"; }; a=$(c)
sleep 10; b=$(c); echo "      idle: $((b - a)) ticks of CPU time in 10 s"
# The device answers every packet. Without this route the answers flood the router.
ip route add blackhole $B/32
"$SEND" $B "$IP" 443 60000 2 100 12000 >/dev/null; d=$(c); ip route del blackhole $B/32
echo "      flood of 12,000 packets/s: $((d - b)) ticks, live $(live)"
synopkg stop AutoBan >/dev/null 2>&1; t "package stopped: sums are stored" 1 '[ -z "$(worker)" ] && [ "$(stored | cut -d" " -f3)" = 4 ] && [ "$(live)" = "0 0 0 " ]'
synopkg start AutoBan >/dev/null 2>&1; t "package started: counts again" 35 '[ -n "$(worker)" ]'
api action=hits '{"do":"off"}' >/dev/null; t "turned off" 5 '[ -z "$(worker)" ] && [ ! -e $P/var/counter.pid ]'
tail -n 5 $P/var/log/counter.log
echo "failed: $fail"
exit "$fail"
