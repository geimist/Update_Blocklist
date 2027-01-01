#!/bin/bash
# Tests guard and package scripts with the installed package. ONLY FOR TEST DEVICES:
# kills nginx, stops the package and changes auto block. Everything is undone at the end.
# DSM restarts packages when nginx is killed, those that stay stopped are started again.
# Run as root. Needs Web Station. DSM must have been reachable for 5 minutes since the
# last restart. Takes about 3 minutes.
P=/var/packages/AutoBan
DB=$P/var/app.db
SYS=/etc/synoautoblock.db
D=/usr/local/etc/nginx/conf.d
PKG=/usr/syno/bin/synopkg
BLOCKED=203.0.113.9
PORT=$(sed -n 's/^[[:blank:]]*listen \([0-9]*\) default_server;.*/\1/p' /etc/nginx/nginx.conf | head -n 1)
fail=0

[ "$(id -u)" = 0 ] && [ -x $P/target/bin/autoban-guard.sh ] || { echo "needs root and a package with the guard"; exit 2; }
read -r id since < $P/var/guard.boot
[ "$id" = "$(cat /proc/sys/kernel/random/boot_id)" ] && [ "$(($(cut -d. -f1 /proc/uptime) - since))" -ge 300 ] \
    || { echo "wait until DSM has been reachable for 5 minutes"; exit 2; }
[ -z "$(sqlite3 $DB "SELECT 1 FROM state WHERE key='nginx_state' AND value<>'off'")" ] || { echo "protection is on, turn it off first"; exit 2; }

app() { sqlite3 -cmd '.timeout 10000' $DB "$1"; }
sys() { sqlite3 -cmd '.timeout 10000' $SYS "$1"; }
code() { curl -s -m 5 -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $BLOCKED" "http://127.0.0.1:$1"; }
web() { code 80/webdefault/images/logo.jpg; }
state() { app "SELECT value FROM state WHERE key='nginx_state'"; }
guard() { for p in /proc/[0-9]*; do grep -q 'autoban-guard\.sh' "$p/cmdline" 2>/dev/null && echo "${p#/proc/}"; done | head -n 1; }
clean() { [ ! -e $D/http.autoban.conf ] && [ ! -e $D/dsm.autoban.conf ] && [ ! -e /run/autoban/list.conf ] && [ ! -e /run/autoban.stuck ]; }
block() { sys "INSERT OR REPLACE INTO AutoBlockIP(IP,RecordTime,ExpireTime,Deny,IPStd,Type,Meta) VALUES('$BLOCKED',1,0,1,'test',0,'');"; }
unblock() { sys "DELETE FROM AutoBlockIP WHERE IPStd='test';"; }
autoblock() { /usr/syno/bin/synowebapi --exec api=SYNO.Core.Security.AutoBlock method=set version=1 "enable=$1" attempts=10 within_mins=5 expire_day=0 >/dev/null 2>&1; }
wake() { touch $P/var/guard.reload; }
# enable SECONDS: what the UI will do when the user turns the protection on
enable() {
    app "INSERT OR REPLACE INTO state VALUES('nginx_state','pending'),('nginx_deadline','$(($(cut -d. -f1 /proc/uptime) + $1))'),('nginx_boot','$(cat /proc/sys/kernel/random/boot_id)');"
    wake
}
# t NAME SECONDS CONDITION: waits until the condition is met. DSM must always answer.
t() {
    local s=$SECONDS d
    until eval "$3"; do
        [ $((SECONDS - s)) -lt "$2" ] || { echo "FAIL  $1: not within $2 s (web $(web), state $(state), DSM $(code "$PORT/"))"; tail -n 5 $P/var/log/guard.log; fail=$((fail + 1)); return; }
        sleep 1
    done
    for _ in 1 2 3 4 5; do d=$(code "$PORT/"); [ "$d" = 200 ] && break; sleep 1; done
    if [ "$d" = 200 ]; then echo "ok    $1 ($((SECONDS - s)) s)"; else echo "FAIL  $1: DSM answers $d"; fail=$((fail + 1)); fi
}
was=$(sed -n 's/^autoblock_attempts="\([0-9]*\)".*/\1/p' /etc/synoinfo.conf)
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
PACKAGES=$(running) KILLED=
finish() {
    unblock
    app "DELETE FROM state WHERE key LIKE 'nginx%';"; wake
    if [ "${was:-0}" != 0 ]; then autoblock true; else autoblock false; fi
    $PKG start AutoBan >/dev/null 2>&1
    for _ in $(seq 30); do clean && break; sleep 1; done
    clean || $P/target/bin/helper/ab-helper-"$(uname -m)" nginx-remove
    [ -z "$KILLED" ] || packages_back
}
trap finish EXIT
trap 'exit 1' INT TERM HUP

[ "${was:-0}" != 0 ] || autoblock true
block
$PKG start AutoBan >/dev/null 2>&1
t "guard runs as the package user" 35 '[ "$(stat -c %U /proc/"$(guard)" 2>/dev/null)" = AutoBan ]'
t "never turned on: no rules" 1 'clean'
enable 300;                    t "turned on, waits for the confirmation" 40 '[ "$(web)" = 403 ]'
app "UPDATE state SET value='on' WHERE key='nginx_state'"; wake; sleep 4
t "confirmed" 1 '[ "$(web)" = 403 ] && [ "$(state)" = on ]'
old=$(guard); kill -9 "$old";  t "guard killed, comes back" 40 '[ -n "$(guard)" ] && [ "$(guard)" != "$old" ]'
autoblock false;               t "auto block turned off" 80 '[ "$(web)" = 200 ] && clean'
autoblock true; wake;          t "auto block back on" 40 '[ "$(web)" = 403 ]'
unblock; wake;                 t "unblocked" 40 '[ "$(web)" = 200 ]'
block; $PKG stop AutoBan >/dev/null 2>&1
t "package stopped" 1 'clean && [ -z "$(guard)" ] && [ "$(web)" = 200 ] && [ "$(state)" = on ]'
$PKG start AutoBan >/dev/null 2>&1; t "package started" 40 '[ "$(web)" = 403 ]'
# Before nginx starts again systemd stops the packages that depend on it. The fcgiwrap
# service of Web Station sometimes ignores that and is only killed after 90 s.
KILLED=1; killall -9 nginx;    t "nginx killed" 150 '[ "$(code "$PORT/")" = 200 ] && [ "$(web)" = 403 ]'
packages_back
su -s /bin/sh AutoBan -c "SYNOPKG_PKGNAME=AutoBan $P/scripts/preuninst" >/dev/null 2>&1
t "script before uninstalling" 1 'clean && [ -z "$(guard)" ] && [ "$(web)" = 200 ]'
$PKG stop AutoBan >/dev/null 2>&1; $PKG start AutoBan >/dev/null 2>&1
enable 12;                     t "not confirmed: rules active first" 12 '[ "$(web)" = 403 ]'
t "not confirmed: off after the time limit" 40 '[ "$(web)" = 200 ] && clean && [ "$(state)" = off ]'
echo "failed: $fail"
exit "$fail"
