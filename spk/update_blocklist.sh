#!/bin/bash
# shellcheck disable=SC1091

#################################################################################################################################################
# AutoBan-Paketskript (DSM 7 SPK). Kanonische Datei: spk/update_blocklist.sh                                                                   #
# Das Standalone-Skript im Repo-Root (update_blocklist.sh) bleibt in der klassischen Form für Nutzer ohne SPK.                                 #
# Änderungen an der Ablauf-Logik hier und dort parallel nachziehen.                                                                             #
#                                                                                                                                               #
# Im Paket: Einstellungen/Zustand/Statistik in /var/packages/AutoBan/var/app.db; System-DB nur über setuid ab-helper.                            #
#                                                                                                                                               #
# version 0.13 by geimist       29.10.2026 / DSM 7  ➜ Paketmodus AutoBan, app.db, Helper, Log getrennt von Statistik                            #
# version 0.14 by geimist       29.10.2026 / DSM 7  ➜ optional IPv6 import (import_ipv6), off by default                                       #
# version 0.15 by geimist       09.11.2026 / DSM 7  ➜ Ablauf erst nach erfolgreichem Download, in einer Transaktion                           #
# version 0.16 by geimist       09.11.2026 / DSM 7  ➜ monatliche Telemetrie kann works=0|1 der aktuellen Version mitsenden                      #
# version 0.17 by geimist       03.12.2026 / DSM 7  ➜ GeoIP über die DSM-Bereichsdateien xt_geoip, ohne MaxMind-Python                          #
# version 0.18 by geimist       03.12.2026 / DSM 7  ➜ GeoIP-Filter bleibt in einem Python-Lauf, ohne Shell-Schleife pro Adresse                 #
# version 0.19 by geimist       28.12.2026 / DSM 7  ➜ several blocklist.de types can be combined (blocklist_typ, comma-separated)             #
# version 0.20 by geimist       29.12.2026 / DSM 7  ➜ fix garbled extra source URLs if tr has no character classes (old BusyBox)              #
# version 0.21 by geimist       02.01.2027 / DSM 7  ➜ wait for app.db while another part of AutoBan uses it, runs got lost before             #
#################################################################################################################################################
# One script for DSM 7, DSM 6 and SRM 1.x (DSM 5.2). The lines marked "SRM 1.x" are capability checks for the
# older BusyBox (no comm, mktemp, readlink -f, tr classes, "date -d +N days", new-style timeout). They only act when the
# tool is missing or fails, so they change nothing on DSM 6 and 7. The one real switch is $dsm: below 6 (SRM)
# app.db is not tightened to 0600 because ab-api does not run as root there.

# DSM major version: 7 or 6 on DSM, 5 on SRM 1.x. Used for the app.db permissions and the notification command.
# Defaults to 7 if it cannot be read.
dsm=$(/usr/syno/bin/synogetkeyvalue /etc.defaults/VERSION majorversion 2>/dev/null)
case "$dsm" in ''|*[!0-9]*) dsm=7 ;; esac

# --- Standalone-Voreinstellungen (im Paket kommen die Werte aus app.db) ---
# Deny=1 Blacklist / Deny=0 Whitelist
Deny=1
# blocklist.de types: all ssh mail apache imap ftp sip bots strongips ircbot bruteforcelogin
# Separate several types with commas, e.g. "ssh,mail". "all" can only be combined with strongips.
BLOCKLIST_TYP="all"
# Hauptliste. Leer lässt die Adresse aus dem Typ entstehen.
SOURCE_URL=""
# Zusätzliche Listen, eine http(s)-URL pro Zeile. Im Paket steht hier ein JSON-Array.
EXTRA_SOURCES=""
# IP nach x Tagen löschen, 0 = dauerhaft
DELETE_IP_AFTER=7
# 0 = nur IPv4, 1 = IPv4 und IPv6
IMPORT_IPV6=0
# 0 still / 1 Kurzinfo / 2 ausführlich
LOGLEVEL=1
PROGRESSBAR=0
MAX_ATTEMPTS=5
FAIL_ALERT_AFTER=3
RECOVERY_ALERT_AFTER=6
DEBUG_PERF=0
# 0 einzelner Host / 2 Bereich / 3 Netzmaske (META muss dann gesetzt sein)
TYPE=0
META=''
# GeoIP: off | blockonly | blockother
useGeoIP="off"
# Länderbereiche der DSM-Firewall. Eine Datei pro Land: CC.iv4 und CC.iv6.
# DSM 6 legt sie nach /usr/share/xt_geoip, DSM 7 nach /var/db/geoip-database/xt_geoip.
_dsm_major=$(sed -n 's/^productversion="\([0-9]*\).*/\1/p' /etc.defaults/VERSION 2>/dev/null | head -n1)
if [ "$_dsm_major" = "6" ]; then
    GeoIP_DIR="/usr/share/xt_geoip"
else
    GeoIP_DIR="/var/db/geoip-database/xt_geoip"
fi
unset _dsm_major
countries=(DE CN)

# Zustand über Läufe hinweg (Standalone: synosetkeyvalue schreibt diese Zeilen neu)
FailStreak=0
SuccessStreak=0
AlertState=0

# --- Ab hier Ablauf. Paketpfade und Helfer ------------------------------------------------

PACKAGE_MODE=0
PKG_VAR=""
PKG_TARGET=""
APP_DB=""
LOG_FILE=""
SYS_DB="/etc/synoautoblock.db"
HELPER="${AUTOBAN_HELPER:-}"
BACKUP_DIR=""
work_tmp=""
STARTED=0
STARTED_MS=0

skipByGeoIP=0
attempts=0
countadded=0
countofdiffs=0
countbefore=0
countafter=0
CountExpiredIP=0
online_count=0

# SRM 1.x: BusyBox has no comm. Same results for sorted, unique input files (the -12 and -23 forms used here).
if ! command -v comm >/dev/null 2>&1; then
    comm() {
        case "$1" in
            -12) awk -v f="$3" 'BEGIN{while((getline l < f)>0) b[l]=1} ($0 in b)' "$2" ;;
            -23) awk -v f="$3" 'BEGIN{while((getline l < f)>0) b[l]=1} !($0 in b)' "$2" ;;
            *) return 1 ;;
        esac
    }
fi

resolve_self() {
    if command -v readlink >/dev/null 2>&1 && readlink -f "$1" >/dev/null 2>&1; then
        readlink -f "$1"
        return
    fi
    # SRM 1.x: BusyBox readlink has no -f. Resolve the directory part with pwd -P.
    local d
    if d=$(cd "$(dirname "$1")" 2>/dev/null && pwd -P) && [ -n "$d" ]; then
        printf '%s/%s\n' "$d" "$(basename "$1")"
        return
    fi
    python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1"
}

detect_mode() {
    local src
    src=$(resolve_self "$0")
    if [ -n "${AUTOBAN_ROOT:-}" ]; then
        PACKAGE_MODE=1
        PKG_VAR="${AUTOBAN_ROOT}/var"
        PKG_TARGET="${AUTOBAN_ROOT}/target"
    elif [[ "$src" == *"/var/packages/AutoBan/"* || "$src" == *"@appstore/AutoBan/"* ]]; then
        PACKAGE_MODE=1
        PKG_VAR="/var/packages/AutoBan/var"
        PKG_TARGET="${src%/bin/*}"
    fi
    if [ "$PACKAGE_MODE" = 1 ]; then
        APP_DB="${PKG_VAR}/app.db"
        LOG_FILE="${PKG_VAR}/log/autoban.log"
        BACKUP_DIR="${PKG_VAR}/db_backups"
        SYS_DB="${AUTOBAN_SYSDB:-/etc/synoautoblock.db}"
        if [ -z "$HELPER" ]; then
            HELPER="$(helper_path)"
        fi
    fi
}

helper_path() {
    local machine bin
    machine=$(uname -m)
    case "$machine" in
        x86_64) bin="ab-helper-x86_64" ;;
        i686|i386) bin="ab-helper-i686" ;;
        aarch64|arm64) bin="ab-helper-aarch64" ;;
        armv7*|armv6l) bin="ab-helper-armv7" ;;
        *) bin="ab-helper-x86_64" ;;
    esac
    printf '%s\n' "${PKG_TARGET}/bin/helper/${bin}"
}

log() {
    local level="$1"
    shift
    local line show=0
    line="$(date '+%Y-%m-%d %H:%M:%S') ${level} $*"
    case "$level" in
        ERROR|WARN) show=1 ;;
        INFO) [ "${LOGLEVEL}" -ge 1 ] && show=1 ;;
        DEBUG) [ "${LOGLEVEL}" -ge 2 ] && show=1 ;;
    esac
    [ "$show" = 1 ] || return 0
    if [ "$PACKAGE_MODE" = 1 ] && [ -n "$LOG_FILE" ]; then
        printf '%s\n' "$line" >> "$LOG_FILE"
    fi
    printf '%s\n' "$*" >&2
}

# shellcheck disable=SC2329  # aufgerufen über trap cleanup
trim_log() {
    [ "$PACKAGE_MODE" = 1 ] && [ -f "$LOG_FILE" ] || return 0
    local lines
    lines=$(wc -l < "$LOG_FILE" | tr -d ' ')
    [ "${lines:-0}" -gt 1000 ] || return 0
    tail -n 1000 "$LOG_FILE" > "${LOG_FILE}.tmp" && mv "${LOG_FILE}.tmp" "$LOG_FILE"
}

# The UI, the guard and the counter use the same database, so wait until it is free.
app_sql() {
    sqlite3 -cmd '.timeout 10000' "$APP_DB" "$@"
}

init_app_db() {
    mkdir -p "${PKG_VAR}/log" "${PKG_VAR}/db_backups" "${PKG_VAR}/tmp" "${PKG_VAR}/perf"
    local existed=0
    [ -f "$APP_DB" ] && existed=1
    # Gleiches Schema wie spk/internal/appdb/schema.sql
    app_sql <<'SQL'
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  online_count INTEGER NOT NULL,
  diffs INTEGER NOT NULL,
  added INTEGER NOT NULL,
  expired INTEGER NOT NULL,
  geoip_skip INTEGER NOT NULL,
  count_before INTEGER NOT NULL,
  count_after INTEGER NOT NULL,
  status TEXT NOT NULL,
  message TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS run_days (
  day TEXT PRIMARY KEY,
  online_count INTEGER NOT NULL,
  added INTEGER NOT NULL,
  count_after INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS hits (
  hour INTEGER PRIMARY KEY,
  web_open INTEGER NOT NULL,
  web_denied INTEGER NOT NULL,
  other INTEGER NOT NULL
);
INSERT OR IGNORE INTO settings(key, value) VALUES
  ('interval_minutes','30'),('blocklist_typ','all'),
  ('source_url','https://lists.blocklist.de/lists/all.txt'),('extra_sources','[]'),
  ('delete_ip_after','7'),('loglevel','1'),('geoip_mode','off'),
  ('geoip_countries','["DE","CN"]'),('max_attempts','5'),
  ('fail_alert_after','3'),('recovery_alert_after','6'),('notify_lang','auto'),
  ('scheduler_enabled','1'),('debug_perf','0'),('deny','1'),
  ('progressbar','0'),('type','0'),('meta',''),
  ('import_ipv6','0');
INSERT OR IGNORE INTO state(key, value) VALUES
  ('fail_streak','0'),('success_streak','0'),('alert_state','0');
SQL
    if [ "$existed" = 1 ]; then
        app_sql "INSERT OR IGNORE INTO settings(key, value) VALUES('telemetry_enabled','0');"
    else
        app_sql "INSERT OR IGNORE INTO settings(key, value) VALUES('telemetry_enabled','1');"
    fi
    # SRM 1.x runs this as root but ab-api (web UI) is not root and must still open app.db.
    # postinst sets the access there, so do not tighten it on every run.
    [ "$dsm" -lt 6 ] || chmod 600 "$APP_DB" 2>/dev/null || true
}

setting_get() {
    app_sql "SELECT value FROM settings WHERE key='$1';"
}

state_get() {
    local val
    val=$(app_sql "SELECT value FROM state WHERE key='$1';")
    if [[ "$val" =~ ^[0-9]+$ ]]; then
        printf '%s' "$val"
    else
        printf '%s' "$2"
    fi
}

state_set() {
    local key="$1" value="$2"
    [[ "$value" =~ ^[0-9]+$ ]] || return 1
    # DSM 6 liefert SQLite 3.10. UPSERT (ON CONFLICT DO UPDATE) gibt es erst ab 3.24.
    app_sql "INSERT OR REPLACE INTO state(key,value) VALUES('${key}','${value}');"
}

state_get_text() {
    app_sql "SELECT value FROM state WHERE key='$1';"
}

state_set_text() {
    local key="$1" value="$2"
    value=${value//\'/\'\'}
    app_sql "INSERT OR REPLACE INTO state(key,value) VALUES('${key}','${value}');"
}

telemetry_new_uuid() {
    # No tr with [:space:] or [:upper:] here: without class support it deletes the letters themselves.
    local u=""
    if [ -r /proc/sys/kernel/random/uuid ]; then
        u=$(cat /proc/sys/kernel/random/uuid)
    elif command -v uuidgen >/dev/null 2>&1; then
        u=$(uuidgen)
    fi
    u=${u//[[:space:]]/}
    u=${u,,}
    [[ "$u" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]] || return 1
    printf '%s' "$u"
}

telemetry_endpoint() {
    local file="${PKG_TARGET}/share/telemetry.json"
    local url=""
    [ -r "$file" ] || return 1
    if command -v python3 >/dev/null 2>&1; then
        url=$(python3 -c 'import json,sys
try:
    print(json.load(open(sys.argv[1], encoding="utf-8")).get("endpoint","").strip())
except Exception:
    print("")' "$file" 2>/dev/null) || url=""
    else
        url=$(sed -n 's/.*"endpoint"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$file" | head -n1)
    fi
    [[ "$url" == https://* ]] || return 1
    printf '%s' "$url"
}

telemetry_kv() {
    local file="$1" key="$2"
    # SRM 1.x VERSION file contains productversion and buildnumber without " ".
    # The following is compatible for DSM and SRM
    /usr/syno/bin/synogetkeyvalue "$file" "$key" 2>/dev/null
}

# syno_hw_version hängt bei manchen Plus-Modellen ein -j an (DS916+-j).
# upnpmodelname ist der Modellname ohne dieses Suffix. Echte j-Modelle heißen DS216j.
telemetry_device() {
    local model=""
    if [ -x /usr/syno/bin/synogetkeyvalue ]; then
        model=$(/usr/syno/bin/synogetkeyvalue /etc.defaults/synoinfo.conf upnpmodelname 2>/dev/null || true)
    fi
    model=${model//[[:space:]]/}
    if [ -z "$model" ]; then
        model=$(cat /proc/sys/kernel/syno_hw_version 2>/dev/null || true)
        model=${model//[[:space:]]/}
        model=${model%-j}
    fi
    printf '%s' "$model"
}

telemetry_maybe_send() {
    [ "$PACKAGE_MODE" = 1 ] || return 0
    local enabled month last uid endpoint body dest
    enabled=$(setting_get telemetry_enabled)
    [ "$enabled" = "1" ] || return 0
    month=$(date +%Y-%m)
    last=$(state_get_text telemetry_month)
    [ "$last" = "$month" ] && return 0
    endpoint=$(telemetry_endpoint) || {
        log DEBUG "telemetry skipped: no https endpoint"
        return 0
    }
    uid=$(state_get_text telemetry_uuid)
    if [ -z "$uid" ]; then
        uid=$(telemetry_new_uuid) || {
            log DEBUG "telemetry skipped: no uuid"
            return 0
        }
        state_set_text telemetry_uuid "$uid"
    fi
    local device dsm dsm_build version arch works stored stored_ver
    device=$(telemetry_device)
    dsm=$(telemetry_kv /etc.defaults/VERSION productversion)
    dsm_build=$(telemetry_kv /etc.defaults/VERSION buildnumber)
    version=$(telemetry_kv /var/packages/AutoBan/INFO version)
    arch=$(uname -m)
    [ -n "$device" ] && [ -n "$version" ] && [ -n "$arch" ] || {
        log DEBUG "telemetry skipped: missing device, version or arch"
        return 0
    }
    works=""
    stored=$(state_get_text telemetry_works)
    stored_ver=$(state_get_text telemetry_works_version)
    if [ "$stored_ver" = "$version" ] && { [ "$stored" = "0" ] || [ "$stored" = "1" ]; }; then
        works="$stored"
    fi
    dest="${PKG_VAR}/tmp/telemetry.out"
    mkdir -p "${PKG_VAR}/tmp"
    if command -v python3 >/dev/null 2>&1; then
        if ! python3 -c 'import sys,urllib.parse,urllib.request
url, dest = sys.argv[1], sys.argv[2]
q = {
    "uuid": sys.argv[3], "device": sys.argv[4], "dsm": sys.argv[5],
    "dsm_build": sys.argv[6], "version": sys.argv[7], "arch": sys.argv[8],
}
if len(sys.argv) > 9 and sys.argv[9] in ("0", "1"):
    q["works"] = sys.argv[9]
q = urllib.parse.urlencode(q)
req = urllib.request.Request(url + "?" + q)
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        open(dest, "wb").write(r.read())
except Exception:
    sys.exit(1)
' "$endpoint" "$dest" "$uid" "$device" "$dsm" "$dsm_build" "$version" "$arch" "$works"; then
            log DEBUG "telemetry request failed"
            rm -f "$dest"
            return 0
        fi
    elif command -v wget >/dev/null 2>&1; then
        tel_url="${endpoint}?uuid=${uid}&device=${device}&dsm=${dsm}&dsm_build=${dsm_build}&version=${version}&arch=${arch}"
        [ -z "$works" ] || tel_url="${tel_url}&works=${works}"
        if ! wget -q --timeout=10 --tries=1 -O "$dest" "$tel_url"; then
            log DEBUG "telemetry request failed"
            rm -f "$dest"
            return 0
        fi
    elif command -v curl >/dev/null 2>&1; then
        tel_url="${endpoint}?uuid=${uid}&device=${device}&dsm=${dsm}&dsm_build=${dsm_build}&version=${version}&arch=${arch}"
        [ -z "$works" ] || tel_url="${tel_url}&works=${works}"
        if ! curl -fsS --max-time 10 -o "$dest" "$tel_url"; then
            log DEBUG "telemetry request failed"
            rm -f "$dest"
            return 0
        fi
    else
        return 0
    fi
    body=$(cat "$dest" 2>/dev/null || true)
    rm -f "$dest"
    if printf '%s' "$body" | grep -q '"status"[[:space:]]*:[[:space:]]*"success"'; then
        state_set_text telemetry_month "$month"
        log DEBUG "telemetry sent for ${month}"
    else
        log DEBUG "telemetry rejected"
    fi
}

json_lines() {
    # Gibt JSON-Array-Elemente zeilenweise aus. Ohne Python: eine Zeile pro bereits getrenntem Eintrag.
    local raw="$1"
    if [ -z "$raw" ] || [ "$raw" = "[]" ]; then
        return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import json,sys
raw=sys.stdin.read().strip()
try:
    data=json.loads(raw)
except Exception:
    data=None
if isinstance(data, list):
    print("\n".join(str(x) for x in data))
else:
    print(raw)' <<<"$raw"
    else
        printf '%s\n' "$raw" | tr -d '[]"' | tr ',' '\n'
    fi
}

load_package_config() {
    init_app_db
    Deny=$(setting_get deny)
    BLOCKLIST_TYP=$(setting_get blocklist_typ)
    SOURCE_URL=$(setting_get source_url)
    EXTRA_SOURCES=$(setting_get extra_sources)
    DELETE_IP_AFTER=$(setting_get delete_ip_after)
    LOGLEVEL=$(setting_get loglevel)
    PROGRESSBAR=$(setting_get progressbar)
    MAX_ATTEMPTS=$(setting_get max_attempts)
    FAIL_ALERT_AFTER=$(setting_get fail_alert_after)
    RECOVERY_ALERT_AFTER=$(setting_get recovery_alert_after)
    NOTIFY_LANG=$(setting_get notify_lang)
    DEBUG_PERF=$(setting_get debug_perf)
    TYPE=$(setting_get type)
    META=$(setting_get meta)
    useGeoIP=$(setting_get geoip_mode)
    IMPORT_IPV6=$(setting_get import_ipv6)
    local country_lines=()
    while IFS= read -r line; do
        [ -n "$line" ] && country_lines+=("$line")
    done < <(json_lines "$(setting_get geoip_countries)")
    [ "${#country_lines[@]}" -gt 0 ] && countries=("${country_lines[@]}")
    FailStreak=$(state_get fail_streak 0)
    SuccessStreak=$(state_get success_streak 0)
    AlertState=$(state_get alert_state 0)
}

# --- Systemdatenbank: Standalone spricht sqlite3, das Paket nur den Helper ---

helper_call() {
    if [ ! -x "$HELPER" ]; then
        log ERROR "ab-helper not found or not executable (${HELPER})"
        exit 1
    fi
    "$HELPER" --db "$SYS_DB" --backup-dir "$BACKUP_DIR" --tmp-dir "${PKG_VAR}/tmp" "$@"
}

db_ensure() {
    if [ "$PACKAGE_MODE" = 1 ]; then
        helper_call ensure-schema
    else
        [ -f "$SYS_DB" ] || sqlite3 "$SYS_DB" 'CREATE TABLE AutoBlockIP(IP varchar(50) PRIMARY KEY,RecordTime date NOT NULL,ExpireTime date NOT NULL,Deny boolean NOT NULL,IPStd varchar(50) NOT NULL,Type INTEGER,Meta varchar(256))'
    fi
}

db_backup() {
    [ "$PACKAGE_MODE" = 1 ] || return 0
    [ -f "$SYS_DB" ] || return 0
    helper_call backup
}

db_count() {
    if [ "$PACKAGE_MODE" = 1 ]; then
        helper_call count
    else
        sqlite3 "$SYS_DB" "SELECT count(IP) FROM AutoBlockIP WHERE Deny='1'"
    fi
}

db_export_rows() {
    local dest="$1"
    if [ "$PACKAGE_MODE" = 1 ]; then
        helper_call export-rows > "$dest"
    else
        sqlite3 "$SYS_DB" "SELECT IP || char(9) || ExpireTime FROM AutoBlockIP WHERE Deny='1';" > "$dest"
    fi
}

# Online-Liste und lokaler Export sind sortiert. Der Diff enthält nur neue
# Adressen und abgelaufene, die noch online sind. Gültige Zeilen bleiben unberührt.
build_workset() {
    local rows="$1" online="$2" now="$3"
    local all_out="$4" expired_out="$5" insert_out="$6" renew_out="$7" delete_out="$8" diff_out="$9"
    local raw_all="${work_tmp}/local.unsorted"
    local raw_expired="${work_tmp}/expired.unsorted"
    : > "$raw_all"
    : > "$raw_expired"
    # SRM 1.x: BusyBox awk does not understand -F '\t' and would leave the whole line in $1,
    # so no address would ever match the online list. A real tab character works everywhere.
    local tab
    tab=$(printf '\t')
    awk -F "$tab" -v now="$now" -v all="$raw_all" -v expired="$raw_expired" '
        {
            ip = $1
            expiry = $2
            gsub(/^[ \t]+|[ \t]+$/, "", ip)
            gsub(/^[ \t]+|[ \t]+$/, "", expiry)
            if (ip == "") next
            print ip > all
            if (expiry ~ /^[0-9]+$/ && (expiry + 0) > 0 && (expiry + 0) <= (now + 0))
                print ip > expired
        }
    ' "$rows" || return 1
    sort -u "$raw_all" > "$all_out" || return 1
    sort -u "$raw_expired" > "$expired_out" || return 1
    comm -23 "$online" "$all_out" > "$insert_out" || return 1
    comm -12 "$expired_out" "$online" > "$renew_out" || return 1
    comm -23 "$expired_out" "$online" > "$delete_out" || return 1
    sort -m "$insert_out" "$renew_out" > "$diff_out" || return 1
}

# Accepted ist der Diff nach GeoIP. Herausgefilterte Erneuerungen werden mitgelöscht.
split_accepted() {
    local accepted="$1" insert_c="$2" renew_c="$3" delete_base="$4"
    local renew_out="$5" insert_out="$6" delete_out="$7"
    local sorted="${work_tmp}/accepted.sorted"
    local rejected="${work_tmp}/renew.rejected"
    sort -u "$accepted" > "$sorted" || return 1
    comm -12 "$renew_c" "$sorted" > "$renew_out" || return 1
    comm -23 "$renew_c" "$sorted" > "$rejected" || return 1
    comm -12 "$insert_c" "$sorted" > "$insert_out" || return 1
    sort -m "$delete_base" "$rejected" > "$delete_out" || return 1
}

filter_addrs() {
    # list writes canonical addresses. sql writes one INSERT statement.
    # IPv6 stays out unless IMPORT_IPV6=1. sql reads AB_RECORD, AB_EXPIRE, AB_DENY, AB_TYPE, AB_META.
    local job="$1" use6=0
    [ "${IMPORT_IPV6}" = 1 ] && use6=1
    awk -v ipv6="$use6" -v job="$job" '
function hexdigits(n, width,    digits, out, d, v) {
    digits = "0123456789abcdef"
    v = n + 0
    out = ""
    if (v < 0) v = 0
    if (v == 0) out = "0"
    while (v > 0) {
        d = v % 16
        out = substr(digits, d + 1, 1) out
        v = int(v / 16)
    }
    while (width > 0 && length(out) < width) out = "0" out
    return out
}
function hexup(n, width,    s, i, c, up) {
    s = hexdigits(n, width)
    up = ""
    for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c >= "a" && c <= "f") c = substr("ABCDEF", index("abcdef", c), 1)
        up = up c
    }
    return up
}
function is_ipv4(s,    a, i, n, v, ch, c) {
    n = split(s, a, ".")
    if (n != 4) return 0
    for (i = 1; i <= 4; i++) {
        if (a[i] == "" || length(a[i]) > 3) return 0
        v = 0
        for (ch = 1; ch <= length(a[i]); ch++) {
            c = substr(a[i], ch, 1)
            if (c < "0" || c > "9") return 0
            v = v * 10 + (c - "0")
        }
        if (v > 255) return 0
        a[i] = v
    }
    return 1
}
function v4_text(s,    a) {
    split(s, a, ".")
    return (a[1] + 0) "." (a[2] + 0) "." (a[3] + 0) "." (a[4] + 0)
}
function v4_std(s,    a) {
    split(s, a, ".")
    return "0000:0000:0000:0000:0000:FFFF:" hexup(a[1] + 0, 2) hexup(a[2] + 0, 2) ":" hexup(a[3] + 0, 2) hexup(a[4] + 0, 2)
}
function parse_v6(s, g, head, tail,    pos, n, seen, hn, tn, i, v, digits, c, h, v1, v2, zeros, idx, dot, oct, a) {
    if (s == "" || index(s, "%") > 0 || length(s) > 45 || index(s, ":") == 0) return 0
    n = length(s)
    pos = 1
    seen = 0
    hn = 0
    tn = 0
    if (substr(s, 1, 1) == ":") {
        if (substr(s, 2, 1) != ":") return 0
        seen = 1
        pos = 3
        if (pos > n) {
            for (i = 1; i <= 8; i++) g[i] = 0
            return 1
        }
    }
    while (pos <= n) {
        if (substr(s, pos, 1) == ":") return 0
        dot = 0
        for (i = pos; i <= n; i++) {
            c = substr(s, i, 1)
            if (c == ":") break
            if (c == ".") { dot = 1; break }
        }
        if (dot) {
            oct = substr(s, pos)
            if (!is_ipv4(oct)) return 0
            split(oct, a, ".")
            v1 = (a[1] + 0) * 256 + (a[2] + 0)
            v2 = (a[3] + 0) * 256 + (a[4] + 0)
            if (seen) {
                if (tn > 6) return 0
                tn++; tail[tn] = v1
                tn++; tail[tn] = v2
            } else {
                if (hn > 6) return 0
                hn++; head[hn] = v1
                hn++; head[hn] = v2
            }
            break
        }
        v = 0
        digits = 0
        while (pos <= n) {
            c = tolower(substr(s, pos, 1))
            h = index("0123456789abcdef", c)
            if (h == 0) break
            v = v * 16 + (h - 1)
            digits++
            pos++
            if (digits > 4) return 0
        }
        if (digits == 0) return 0
        if (seen) {
            if (tn >= 8) return 0
            tn++
            tail[tn] = v
        } else {
            if (hn >= 8) return 0
            hn++
            head[hn] = v
        }
        if (pos > n) break
        if (substr(s, pos, 1) != ":") return 0
        pos++
        if (pos <= n && substr(s, pos, 1) == ":") {
            if (seen) return 0
            seen = 1
            pos++
            if (pos > n) break
        } else if (pos > n) return 0
    }
    if (!seen) {
        if (hn != 8) return 0
        for (i = 1; i <= 8; i++) g[i] = head[i]
        return 1
    }
    if (hn + tn > 7) return 0
    zeros = 8 - hn - tn
    idx = 1
    for (i = 1; i <= hn; i++) { g[idx] = head[i]; idx++ }
    for (i = 1; i <= zeros; i++) { g[idx] = 0; idx++ }
    for (i = 1; i <= tn; i++) { g[idx] = tail[i]; idx++ }
    return idx == 9
}
function is_mapped(g) {
    return g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0 && g[6] == 65535
}
function mapped_v4(g) {
    return int(g[7] / 256) "." (g[7] % 256) "." int(g[8] / 256) "." (g[8] % 256)
}
function canon_v6(g,    i, j, best, bestlen, len, out, need) {
    best = -1
    bestlen = 0
    i = 1
    while (i <= 8) {
        if (g[i] != 0) { i++; continue }
        j = i
        while (j <= 8 && g[j] == 0) j++
        len = j - i
        if (len > bestlen) { best = i; bestlen = len }
        i = j
    }
    if (bestlen < 2) best = -1
    out = ""
    need = 0
    i = 1
    while (i <= 8) {
        if (best > 0 && i == best) {
            out = out ":"
            i += bestlen
            if (i > 8) { out = out ":"; break }
            out = out ":"
            need = 0
            continue
        }
        if (need) out = out ":"
        out = out hexdigits(g[i], 0)
        need = 1
        i++
    }
    return out
}
function v6_std(g) {
    return hexup(g[1], 4) ":" hexup(g[2], 4) ":" hexup(g[3], 4) ":" hexup(g[4], 4) ":" hexup(g[5], 4) ":" hexup(g[6], 4) ":" hexup(g[7], 4) ":" hexup(g[8], 4)
}
function canonical(s, stdp, g,    ip) {
    sub(/\r$/, "", s)
    if (index(s, ":") == 0) {
        if (!is_ipv4(s)) return ""
        ip = v4_text(s)
        stdp[0] = v4_std(ip)
        return ip
    }
    if (!parse_v6(s, g)) return ""
    if (is_mapped(g)) {
        ip = mapped_v4(g)
        stdp[0] = v4_std(ip)
        return ip
    }
    if (ipv6 != 1) return ""
    ip = canon_v6(g)
    stdp[0] = v6_std(g)
    return ip
}
BEGIN {
    n = 0
    if (job == "sql") {
        rec = ENVIRON["AB_RECORD"]
        expire = ENVIRON["AB_EXPIRE"]
        denyv = ENVIRON["AB_DENY"]
        typ = ENVIRON["AB_TYPE"]
        meta = ENVIRON["AB_META"]
        gsub(/\047/, "\047\047", meta)
    }
}
{
    line = $0
    sub(/^[ \t]+/, "", line)
    sub(/[ \t]+$/, "", line)
    if (line == "") next
    ip = canonical(line, std)
    if (ip == "") next
    if (job == "sql") {
        n++
        if (n == 1)
            printf "INSERT OR IGNORE INTO AutoBlockIP (IP, RecordTime, ExpireTime, Deny, IPStd, Type, Meta) VALUES "
        else
            printf ","
        printf "(\047%s\047,\047%s\047,\047%s\047,\047%s\047,\047%s\047,\047%s\047,\047%s\047)", ip, rec, expire, denyv, std[0], typ, meta
    } else
        print ip
}
END {
    if (job == "sql" && n > 0) printf ";\n"
}
'
}

write_apply_sql() {
    local del="$1" renew="$2" ins="$3" record="$4" expire="$5" out="$6"
    {
        printf '.bail on\nBEGIN;\n'
        awk -v now="$record" '
            {
                ip = $0
                gsub(/^[ \t]+|[ \t]+$/, "", ip)
                if (ip !~ /^[0-9A-Fa-f:.]+$/) next
                printf "DELETE FROM AutoBlockIP WHERE IP=\047%s\047 AND Deny=\0471\047 AND ExpireTime != \0470\047 AND ExpireTime <= %s;\n", ip, now
            }
        ' "$del"
        AB_META="$META" awk -v now="$record" -v rec="$record" -v expiry="$expire" -v deny="$Deny" -v typ="$TYPE" '
            BEGIN {
                meta = ENVIRON["AB_META"]
                gsub(/\047/, "\047\047", meta)
            }
            {
                ip = $0
                gsub(/^[ \t]+|[ \t]+$/, "", ip)
                if (ip !~ /^[0-9A-Fa-f:.]+$/) next
                printf "UPDATE AutoBlockIP SET RecordTime=\047%s\047, ExpireTime=\047%s\047, Deny=\047%s\047, Type=\047%s\047, Meta=\047%s\047 WHERE IP=\047%s\047 AND Deny=\0471\047 AND ExpireTime != \0470\047 AND ExpireTime <= %s;\n", rec, expiry, deny, typ, meta, ip, now
            }
        ' "$renew"
        if [ -s "$renew" ]; then
            AB_RECORD="$record" AB_EXPIRE="$expire" AB_DENY="$Deny" AB_TYPE="$TYPE" AB_META="$META" \
                filter_addrs sql < "$renew"
        fi
        if [ -s "$ins" ]; then
            AB_RECORD="$record" AB_EXPIRE="$expire" AB_DENY="$Deny" AB_TYPE="$TYPE" AB_META="$META" \
                filter_addrs sql < "$ins"
        fi
        printf 'COMMIT;\n'
    } > "$out"
}

db_apply() {
    local del="$1" renew="$2" ins="$3" record="$4" expire="$5"
    if [ "$PACKAGE_MODE" = 1 ]; then
        helper_call apply-batch "$del" "$renew" "$ins" "$record" "$expire" "$Deny" "$TYPE" "$META"
    else
        local sql="${work_tmp}/apply.sql"
        write_apply_sql "$del" "$renew" "$ins" "$record" "$expire" "$sql"
        sqlite3 "$SYS_DB" < "$sql"
    fi
}

future_unix() {
    local days="$1"
    if [ "$days" = "0" ]; then
        printf '0\n'
        return
    fi
    local out now
    now=$(date +%s)
    # SRM 1.x: BusyBox date cannot parse "+N days". Accept the result only if it is a later timestamp.
    out=$(date -d "+${days} days" +%s 2>/dev/null) || out=""
    if [[ "$out" =~ ^[0-9]+$ ]] && [ "$out" -gt "$now" ]; then
        printf '%s\n' "$out"
    else
        printf '%s\n' "$(( now + days * 86400 ))"
    fi
}

fetch_to() {
    local url="$1" dest="$2"
    if [ -f "$url" ]; then
        cp "$url" "$dest"
        return $?
    fi
    if command -v wget >/dev/null 2>&1; then
        # SRM 1.x has a BusyBox timeout with a different syntax, so check that "timeout 1 true" works.
        if command -v timeout >/dev/null 2>&1 && timeout 1 true 2>/dev/null; then
            timeout 60 wget -q --timeout=10 --tries=5 -O "$dest" "$url"
        else
            wget -q --timeout=10 --tries=5 -O "$dest" "$url"
        fi
    else
        curl -fsSL --max-time 60 -o "$dest" "$url"
    fi
}

# Prints the known types in a fixed order, separated by commas. Falls back to "all".
# "all" already contains the other lists, only strongips has additional addresses.
normalize_types() {
    local raw=",${1//[[:space:]]/,}," order typ out=""
    case "$raw" in
        *,all,*) order="all strongips" ;;
        *) order="ssh mail apache imap ftp sip bots strongips ircbot bruteforcelogin" ;;
    esac
    for typ in $order; do
        case "$raw" in
            *",${typ},"*) out="${out:+${out},}${typ}" ;;
        esac
    done
    printf '%s\n' "${out:-all}"
}

# An empty SOURCE_URL means that BLOCKLIST_TYP selects the lists. This also applies to the blocklist.de folder.
# The address of a single known list takes precedence over the type. Any other address stays a custom list.
resolve_source() {
    local typ
    case "$SOURCE_URL" in
        https://lists.blocklist.de|https://lists.blocklist.de/|https://lists.blocklist.de/lists|https://lists.blocklist.de/lists/)
            SOURCE_URL=""
            ;;
        https://lists.blocklist.de/lists/*.txt)
            typ="${SOURCE_URL##*/}"
            typ="${typ%.txt}"
            case "$typ" in
                all|ssh|mail|apache|imap|ftp|sip|bots|strongips|ircbot|bruteforcelogin)
                    BLOCKLIST_TYP="$typ"
                    SOURCE_URL=""
                    ;;
            esac
            ;;
    esac
    BLOCKLIST_TYP=$(normalize_types "$BLOCKLIST_TYP")
}

# Loads every selected blocklist.de list. One missing list fails the whole download.
# Some lists are empty at times (e.g. ircbot). That is fine as long as another list has addresses.
download_types() {
    local typ url dest failed types="${BLOCKLIST_TYP//,/ }" merged="${work_tmp}/types.txt"
    attempts=0
    while [ "$attempts" -lt "$MAX_ATTEMPTS" ]; do
        failed=0
        : > "$merged"
        for typ in $types; do
            url="https://lists.blocklist.de/lists/${typ}.txt"
            dest="${work_tmp}/type_${typ}.txt"
            # already loaded in an earlier attempt
            if [ ! -s "$dest" ]; then
                if ! fetch_to "$url" "$dest" || { [ "$typ" = all ] && [ ! -s "$dest" ]; }; then
                    rm -f "$dest"
                    failed=1
                    log WARN "source not loaded (attempt $((attempts + 1))/${MAX_ATTEMPTS}): ${url}"
                    continue
                fi
            fi
            # sort ends the last line, so that lists are not joined within a line
            sort -u "$dest" >> "$merged"
        done
        if [ "$failed" = 0 ] && [ -s "$merged" ]; then
            for typ in $types; do
                [ -s "${work_tmp}/type_${typ}.txt" ] || log WARN "blocklist.de list is empty: ${typ}"
            done
            cat "$merged"
            return 0
        fi
        attempts=$((attempts + 1))
        [ "$failed" = 0 ] && log WARN "selected lists are empty (attempt ${attempts}/${MAX_ATTEMPTS}): ${BLOCKLIST_TYP}"
        [ "$attempts" -lt "$MAX_ATTEMPTS" ] && sleep 5
    done
    return 1
}

download_primary() {
    local url dest="${work_tmp}/primary.txt"
    if [ -n "${AUTOBAN_SOURCE_URL:-}" ]; then
        url="$AUTOBAN_SOURCE_URL"
    elif [ -n "${SOURCE_URL:-}" ]; then
        url="$SOURCE_URL"
    else
        download_types
        return $?
    fi
    attempts=0
    while [ "$attempts" -lt "$MAX_ATTEMPTS" ]; do
        if fetch_to "$url" "$dest" && [ -s "$dest" ]; then
            cat "$dest"
            return 0
        fi
        attempts=$((attempts + 1))
        log WARN "source not loaded (attempt ${attempts}/${MAX_ATTEMPTS}): ${url}"
        [ "$attempts" -lt "$MAX_ATTEMPTS" ] && sleep 5
    done
    return 1
}

download_extra() {
    local url dest="${work_tmp}/extra.txt" line
    [ -n "$EXTRA_SOURCES" ] || return 0
    while IFS= read -r line; do
        # SRM 1.x: tr without class support would delete the characters ":space" from the URL
        url=${line//[[:space:]]/}
        [ -n "$url" ] || continue
        if fetch_to "$url" "$dest" && [ -s "$dest" ]; then
            cat "$dest"
            log INFO "extra source loaded: ${url}"
        else
            log WARN "extra source skipped: ${url}"
        fi
        rm -f "$dest"
    done < <(json_lines "$EXTRA_SOURCES")
}

geoip_python() {
    if command -v python3 >/dev/null 2>&1; then
        printf '%s\n' python3
    elif command -v python >/dev/null 2>&1; then
        printf '%s\n' python
    fi
}

setup_geoip_batch() {
    cat > "$1" <<'PYEOF'
from __future__ import print_function
import os
import sys
import struct
import bisect

def load_ranges(path, width):
    data = open(path, 'rb').read()
    rec = 8 if width == 4 else 32
    if len(data) % rec != 0:
        sys.stderr.write('bad range file %s\n' % path)
        sys.exit(1)
    count = len(data) // rec
    begins = []
    ends = []
    prev = -1
    if width == 4:
        nums = struct.unpack('<%dI' % (count * 2), data) if count else ()
        for i in range(count):
            start = nums[i * 2]
            end = nums[i * 2 + 1]
            if start > end or start < prev:
                sys.stderr.write('bad range order %s\n' % path)
                sys.exit(1)
            begins.append(start)
            ends.append(end)
            prev = start
    else:
        for i in range(count):
            words = struct.unpack('<8I', data[i * 32:(i + 1) * 32])
            start = (words[0] << 96) | (words[1] << 64) | (words[2] << 32) | words[3]
            end = (words[4] << 96) | (words[5] << 64) | (words[6] << 32) | words[7]
            if start > end or start < prev:
                sys.stderr.write('bad range order %s\n' % path)
                sys.exit(1)
            begins.append(start)
            ends.append(end)
            prev = start
    return begins, ends

def contains(begins, ends, value):
    i = bisect.bisect_right(begins, value) - 1
    if i < 0:
        return False
    return value <= ends[i]

def ipv4_to_int(text):
    parts = text.split('.')
    if len(parts) != 4:
        return None
    value = 0
    for part in parts:
        if not part.isdigit():
            return None
        octet = int(part)
        if octet > 255:
            return None
        value = (value << 8) | octet
    return value

def ipv6_to_int(text):
    if text.count('::') > 1:
        return None
    if '::' in text:
        left, right = text.split('::', 1)
        left_parts = [p for p in left.split(':') if p != '']
        right_parts = [p for p in right.split(':') if p != '']
        missing = 8 - len(left_parts) - len(right_parts)
        if missing < 1:
            return None
        parts = left_parts + (['0'] * missing) + right_parts
    else:
        parts = text.split(':')
    if len(parts) != 8:
        return None
    value = 0
    for part in parts:
        if part == '' or len(part) > 4:
            return None
        try:
            group = int(part, 16)
        except ValueError:
            return None
        if group > 0xFFFF:
            return None
        value = (value << 16) | group
    return value

def main():
    if len(sys.argv) != 5:
        sys.stderr.write('usage: xt_geoip.py DIR CC[,CC] IPV6 MODE\n')
        sys.exit(1)
    directory = sys.argv[1]
    want_ipv6 = sys.argv[3] == '1'
    mode = sys.argv[4]
    if mode != 'blockonly' and mode != 'blockother':
        sys.stderr.write('bad mode %s\n' % mode)
        sys.exit(1)
    countries = []
    for raw in sys.argv[2].split(','):
        code = raw.strip().upper()
        if not code:
            continue
        if len(code) != 2 or not code.isalpha():
            sys.stderr.write('bad country %s\n' % raw)
            sys.exit(1)
        countries.append(code)
    if not countries:
        sys.stderr.write('no countries\n')
        sys.exit(1)
    if not os.path.isdir(directory):
        sys.stderr.write('GeoIP directory missing %s\n' % directory)
        sys.exit(1)
    books = []
    for code in countries:
        v4_path = os.path.join(directory, code + '.iv4')
        if not os.path.isfile(v4_path):
            sys.stderr.write('missing %s\n' % v4_path)
            sys.exit(1)
        v6_ranges = None
        if want_ipv6:
            v6_path = os.path.join(directory, code + '.iv6')
            if not os.path.isfile(v6_path):
                sys.stderr.write('missing %s\n' % v6_path)
                sys.exit(1)
            v6_ranges = load_ranges(v6_path, 6)
        books.append((code, load_ranges(v4_path, 4), v6_ranges))
    for line in sys.stdin:
        ip = line.strip()
        if not ip:
            continue
        found = 'empty'
        if ':' in ip:
            if not want_ipv6:
                continue
            value = ipv6_to_int(ip)
            if value is None:
                continue
            for code, _v4, v6_ranges in books:
                if contains(v6_ranges[0], v6_ranges[1], value):
                    found = code
                    break
        else:
            value = ipv4_to_int(ip)
            if value is None:
                continue
            for code, v4_ranges, _v6 in books:
                if contains(v4_ranges[0], v4_ranges[1], value):
                    found = code
                    break
        if mode == 'blockonly':
            if found == 'empty':
                continue
        elif found != 'empty':
            continue
        print(ip)

if __name__ == '__main__':
    main()
PYEOF
}

progressbar() {
    local _progress _done _left _fill _empty
    _progress=$((($1 * 100) / $2))
    _done=$((_progress * 4 / 10))
    _left=$((40 - _done))
    _fill=$(printf "%${_done}s")
    _empty=$(printf "%${_left}s")
    printf "\rProgress :    [%s%s] %s%% (%s/%s)" "${_fill// /#}" "${_empty// /-}" "$_progress" "$1" "$2"
}

persist_var() {
    local key="$1" value="$2"
    printf -v "$key" '%s' "$value"
    if [ "$PACKAGE_MODE" = 1 ]; then
        local dbkey
        case "$key" in
            FailStreak) dbkey=fail_streak ;;
            SuccessStreak) dbkey=success_streak ;;
            AlertState) dbkey=alert_state ;;
            *) return 0 ;;
        esac
        state_set "$dbkey" "$value"
    else
        command -v synosetkeyvalue >/dev/null 2>&1 || return 0
        synosetkeyvalue "$0" "$key" "$value"
    fi
}

sql_escape() {
    printf '%s' "$1" | sed "s/'/''/g"
}

epoch_ms() {
    local raw
    raw=$(date +%s%3N 2>/dev/null || true)
    if [[ "$raw" =~ ^[0-9]{13,}$ ]]; then
        printf '%s' "$raw"
        return
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import time; print(int(time.time()*1000))'
        return
    fi
    printf '%s000' "$(date +%s)"
}

record_run() {
    local status="$1" message="$2" dur
    [ "$PACKAGE_MODE" = 1 ] || return 0
    dur=$(( $(epoch_ms) - STARTED_MS ))
    message=$(sql_escape "$message")
    day=$(date +%Y-%m-%d)
    # Fensterfunktionen und UPSERT brauchen SQLite 3.25 bzw. 3.24. DSM 6 hat 3.10.
    app_sql <<SQL || log WARN "the run could not be stored in the AutoBan database"
INSERT INTO runs(started_at,duration_ms,online_count,diffs,added,expired,geoip_skip,count_before,count_after,status,message)
VALUES(${STARTED},${dur},${online_count},${countofdiffs},${countadded},${CountExpiredIP},${skipByGeoIP},${countbefore},${countafter},'${status}','${message}');
INSERT OR REPLACE INTO run_days(day, online_count, added, count_after)
SELECT d.day,
       (SELECT online_count FROM runs
         WHERE date(started_at,'unixepoch','localtime') = d.day
         ORDER BY started_at DESC, id DESC LIMIT 1),
       (SELECT SUM(added) FROM runs
         WHERE date(started_at,'unixepoch','localtime') = d.day),
       (SELECT count_after FROM runs
         WHERE date(started_at,'unixepoch','localtime') = d.day
         ORDER BY started_at DESC, id DESC LIMIT 1)
FROM (SELECT DISTINCT date(started_at,'unixepoch','localtime') AS day FROM runs) AS d;
DELETE FROM runs WHERE started_at < strftime('%s','now','localtime','start of day','utc','-1 day');
SQL
}

# DSM löst AutoBan:app:* über ui/texts/<sprache>/strings auf.
# import_failed und import_recovered sind dort nur "{0}". Den eigentlichen Satz
# liest das Skript aus msg_* in der gewählten Sprache und übergibt ihn als Argument.
notify_phrase() {
    local key="$1" arg="$2" lang file line val
    lang="${NOTIFY_LANG:-auto}"
    # auto: the "maillang" value in /etc/synoinfo.conf (the system notification language)
    if [ "$lang" = auto ]; then
        lang=$(sed -n 's/^maillang="\{0,1\}\([a-z]*\)"\{0,1\}$/\1/p' /etc/synoinfo.conf 2>/dev/null | head -n 1)
    fi
    file="${PKG_TARGET}/ui/texts/${lang}/strings"
    [ -f "$file" ] || file="${PKG_TARGET}/ui/texts/enu/strings"
    [ -f "$file" ] || file="${PKG_TARGET}/ui/texts/ger/strings"
    [ -f "$file" ] || return 0
    line=$(grep -m1 "^${key}=" "$file" || true)
    val=${line#*=}
    val=${val#\"}
    val=${val%\"}
    printf '%s\n' "${val//\{0\}/$arg}"
}

notify_dsm() {
    local kind="$1" phrase key
    [ "$PACKAGE_MODE" = 1 ] || return 0
    [ -x /usr/syno/bin/synodsmnotify ] || return 0
    case "$kind" in
        fail)
            key="import_failed"
            phrase=$(notify_phrase msg_import_failed "$FailStreak")
            ;;
        recovery)
            key="import_recovered"
            phrase=$(notify_phrase msg_import_recovered "")
            ;;
        *)
            return 0
            ;;
    esac
    [ -n "$phrase" ] || return 0
    if [ "$dsm" -ge 7 ]; then
        /usr/syno/bin/synodsmnotify -c "SYNO.SDS.AutoBan.Application" @administrators \
            "AutoBan:app:app_name" "AutoBan:app:${key}" "$phrase" || true
    else
        /usr/syno/bin/synodsmnotify @administrators \
            "$(notify_phrase app_name "")" "$phrase" || true
    fi
}

function_exit() {
    local ExitCode="$1"
    [ "$ExitCode" = 1 ] || return 0
    persist_var SuccessStreak 0
    if [ "$AlertState" != 1 ]; then
        persist_var FailStreak "$((FailStreak + 1))"
        if [ "$FailStreak" -ge "$FAIL_ALERT_AFTER" ]; then
            persist_var AlertState 1
            notify_dsm fail
            exit 1
        fi
    fi
    exit 0
}

finish_run() {
    local status="ok" message="ok"
    persist_var FailStreak 0
    if [ "$AlertState" = 1 ]; then
        persist_var SuccessStreak "$((SuccessStreak + 1))"
        if [ "$SuccessStreak" -ge "$RECOVERY_ALERT_AFTER" ]; then
            persist_var AlertState 0
            persist_var SuccessStreak 0
            status="recovery"
            message="recovered"
            log INFO "The block list is reachable again."
            record_run "$status" "$message"
            notify_dsm recovery
            exit 2
        fi
        message="recovering ${SuccessStreak}/${RECOVERY_ALERT_AFTER}"
        log INFO "run ok (${SuccessStreak}/${RECOVERY_ALERT_AFTER}), recovery not reported yet."
    fi
    record_run "$status" "$message"
    exit 0
}

LOCK_DIR=""
acquire_lock() {
    local lock="${PKG_VAR:-/tmp}/run.lock"
    [ "$PACKAGE_MODE" = 1 ] || lock="/tmp/update_blocklist.lock"
    if command -v flock >/dev/null 2>&1; then
        exec 9>"$lock"
        if ! flock -n 9; then
            log INFO "A run is already in progress."
            exit 0
        fi
    else
        LOCK_DIR="${lock}.d"
        if ! mkdir "$LOCK_DIR" 2>/dev/null; then
            log INFO "A run is already in progress."
            exit 0
        fi
    fi
    if [ "$PACKAGE_MODE" = 1 ]; then
        printf '%s\n' "$$" > "${PKG_VAR}/run.pid"
    fi
}

# shellcheck disable=SC2329  # aufgerufen über trap EXIT
cleanup() {
    [ -n "$work_tmp" ] && rm -rf "$work_tmp"
    [ "$PACKAGE_MODE" = 1 ] && rm -f "${PKG_VAR}/run.pid"
    [ -n "$LOCK_DIR" ] && rmdir "$LOCK_DIR" 2>/dev/null || true
    trim_log
}
trap cleanup EXIT

valid_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local o
    IFS=. read -r o1 o2 o3 o4 <<<"$1"
    for o in "$o1" "$o2" "$o3" "$o4"; do
        [ "$o" -le 255 ] || return 1
    done
}

accept_ip() {
    valid_ipv4 "$1" && return 0
    [ "$IMPORT_IPV6" = 1 ] || return 1
    [[ "$1" =~ ^[0-9a-f:]+$ ]] || return 1
    [[ "$1" == *:* ]]
}

# --- Start -------------------------------------------------------------------------------------------------------

detect_mode
STARTED=$(date +%s)
STARTED_MS=$(epoch_ms)

if [ "$PACKAGE_MODE" = 1 ]; then
    load_package_config
else
    if [ "$(id -u)" != "0" ]; then
        echo "WARNING: this script must run from root!" >&2
        exit 1
    fi
fi

[[ "${FAIL_ALERT_AFTER}" =~ ^[1-9][0-9]*$ ]] || FAIL_ALERT_AFTER=1
[[ "${RECOVERY_ALERT_AFTER}" =~ ^[1-9][0-9]*$ ]] || RECOVERY_ALERT_AFTER=3
[[ "${FailStreak}" =~ ^[0-9]+$ ]] || FailStreak=0
[[ "${SuccessStreak}" =~ ^[0-9]+$ ]] || SuccessStreak=0
[ "${AlertState}" = 1 ] || AlertState=0
[[ "${MAX_ATTEMPTS}" =~ ^[1-9][0-9]*$ ]] || MAX_ATTEMPTS=5
[[ "${DELETE_IP_AFTER}" =~ ^[0-9]+$ ]] || DELETE_IP_AFTER=7
[ "$IMPORT_IPV6" = 1 ] || IMPORT_IPV6=0
[[ "${LOGLEVEL}" =~ ^[0-2]$ ]] || LOGLEVEL=1

resolve_source

acquire_lock
log INFO "run started (type ${BLOCKLIST_TYP}, expire after ${DELETE_IP_AFTER} days, GeoIP ${useGeoIP}, IPv6 ${IMPORT_IPV6})"
telemetry_maybe_send

if [ "$PACKAGE_MODE" = 1 ]; then
    mkdir -p "${PKG_VAR}/tmp"
    work_tmp=$(mktemp -d "${PKG_VAR}/tmp/run.XXXXXXXX" 2>/dev/null) || work_tmp=""
    # SRM 1.x has no mktemp
    if [ -z "$work_tmp" ]; then
        work_tmp="${PKG_VAR}/tmp/run.$$.$(date +%s)"
        mkdir -p "$work_tmp" || { log ERROR "cannot create temp directory"; exit 1; }
    fi
else
    work_tmp=$(mktemp -d -t autoban.XXXXXXXX 2>/dev/null) || work_tmp=""
    if [ -z "$work_tmp" ]; then
        work_tmp="/tmp/autoban.$$.$(date +%s)"
        mkdir -p "$work_tmp" || { echo "cannot create temp directory" >&2; exit 1; }
    fi
fi

rows_list="${work_tmp}/rows.txt"
online_list="${work_tmp}/online.txt"
blocklist_list="${work_tmp}/diff.txt"
insert_list="${work_tmp}/insert.txt"
all_ips="${work_tmp}/local.txt"
expired_ips="${work_tmp}/expired.txt"
insert_candidates="${work_tmp}/insert.candidates.txt"
renew_candidates="${work_tmp}/renew.candidates.txt"
delete_base="${work_tmp}/delete.base.txt"
renew_final="${work_tmp}/renew.txt"
insert_final="${work_tmp}/insert.final.txt"
delete_final="${work_tmp}/delete.txt"
: > "$insert_list"

if [ -f "$SYS_DB" ]; then
    db_backup || { record_run fail "backup failed"; log ERROR "system database backup failed"; function_exit 1; }
    fi
db_ensure || { record_run fail "schema failed"; log ERROR "system database not prepared"; function_exit 1; }
if [ "$PACKAGE_MODE" = 1 ] && [ ! -f "${BACKUP_DIR}/pristine.db" ]; then
    db_backup || true
fi

countbefore=$(db_count | tr -d ' ')
countbefore=${countbefore:-0}
UNIXTIME=$(date +%s)
UNIXTIME_DELETE_IP=$(future_unix "$DELETE_IP_AFTER")

if ! download_primary > "${work_tmp}/primary_raw.txt"; then
    record_run fail "download failed"
    log ERROR "Block list could not be loaded."
    function_exit 1
fi
sort -u "${work_tmp}/primary_raw.txt" > "${work_tmp}/primary_sorted.txt"
download_extra | cat - "${work_tmp}/primary_sorted.txt" | filter_addrs list | sort -u > "$online_list"
online_count=$(wc -l < "$online_list" | tr -d ' ')

db_export_rows "$rows_list" || { record_run fail "export failed"; log ERROR "system database could not be read"; function_exit 1; }
build_workset "$rows_list" "$online_list" "$UNIXTIME" \
    "$all_ips" "$expired_ips" "$insert_candidates" "$renew_candidates" "$delete_base" "$blocklist_list" \
    || { record_run fail "workset failed"; log ERROR "working set could not be built"; function_exit 1; }
CountExpiredIP=$(wc -l < "$expired_ips" | tr -d ' ')
CountExpiredIP=${CountExpiredIP:-0}
countofdiffs=$(wc -l < "$blocklist_list" | tr -d ' ')
log INFO "online ${online_count}, new ${countofdiffs}, expired ${CountExpiredIP}"

geoip_filtered=0
if [ "$useGeoIP" = "blockonly" ] || [ "$useGeoIP" = "blockother" ]; then
    geoip_py=$(geoip_python)
    if [ ! -d "$GeoIP_DIR" ] || [ -z "$geoip_py" ]; then
        log WARN "GeoIP unavailable, filter off"
        useGeoIP="off"
    else
        geoip_helper="${work_tmp}/geoip_lookup.py"
        geoip_results="${work_tmp}/geoip_results.txt"
        geoip_err="${work_tmp}/geoip_err.txt"
        setup_geoip_batch "$geoip_helper"
        cc_csv=$(IFS=,; printf '%s' "${countries[*]}")
        ipv6_flag=0
        [ "$IMPORT_IPV6" = 1 ] && ipv6_flag=1
        if ! "$geoip_py" "$geoip_helper" "$GeoIP_DIR" "$cc_csv" "$ipv6_flag" "$useGeoIP" < "$blocklist_list" > "$geoip_results" 2>"$geoip_err"; then
            log WARN "GeoIP run failed, filter off"
            if [ -s "$geoip_err" ]; then
                while IFS= read -r line; do
                    [ -n "$line" ] && log WARN "GeoIP ${line}"
                done < "$geoip_err"
            fi
            useGeoIP="off"
        else
            mv "$geoip_results" "$insert_list"
            countadded=$(wc -l < "$insert_list" | tr -d ' ')
            countadded=${countadded:-0}
            skipByGeoIP=$((countofdiffs - countadded))
            geoip_filtered=1
            log INFO "GeoIP kept ${countadded}, skipped ${skipByGeoIP}"
        fi
    fi
fi

if [ "$geoip_filtered" != 1 ]; then
progress_start=0
progress_end="${countofdiffs:-0}"
while IFS= read -r BLOCKED_IP; do
    [ -n "$BLOCKED_IP" ] || continue
    if ! accept_ip "$BLOCKED_IP"; then
        log DEBUG "skipping invalid IP ${BLOCKED_IP}"
        continue
    fi
    printf '%s\n' "$BLOCKED_IP" >> "$insert_list"
    countadded=$((countadded + 1))
    if [ "$PACKAGE_MODE" != 1 ] && [ "$LOGLEVEL" -eq 1 ] && [ "$PROGRESSBAR" -eq 1 ] && [ "${progress_end}" -gt 0 ]; then
        progress_start=$((progress_start + 1))
        progressbar "$progress_start" "$progress_end"
    fi
done < "$blocklist_list"
fi

split_accepted "$insert_list" "$insert_candidates" "$renew_candidates" "$delete_base" \
    "$renew_final" "$insert_final" "$delete_final" \
    || { record_run fail "workset failed"; log ERROR "working set could not be built"; function_exit 1; }
delete_count=$(wc -l < "$delete_final" | tr -d ' ')
renew_count=$(wc -l < "$renew_final" | tr -d ' ')
insert_count=$(wc -l < "$insert_final" | tr -d ' ')
delete_count=${delete_count:-0}
renew_count=${renew_count:-0}
insert_count=${insert_count:-0}
if [ "$delete_count" -ge 1 ] || [ "$renew_count" -ge 1 ] || [ "$insert_count" -ge 1 ]; then
    log INFO "writing delete ${delete_count}, renew ${renew_count}, insert ${insert_count}"
    db_apply "$delete_final" "$renew_final" "$insert_final" "$UNIXTIME" "$UNIXTIME_DELETE_IP" >/dev/null \
        || { record_run fail "apply failed"; log ERROR "system database was not updated"; function_exit 1; }
fi
countafter=$(db_count | tr -d ' ')
countafter=${countafter:-0}

if [ "$PACKAGE_MODE" != 1 ] && { [ "$LOGLEVEL" -eq 1 ] || [ "$LOGLEVEL" -eq 2 ]; }; then
    printf '\nstats:--------------------------------\n'
    printf 'duration of the process:      %s\n' "$(( $(epoch_ms) - STARTED_MS ))ms"
    printf 'count of IPs in list:         %s\n' "$online_count"
    printf 'count of diffs:               %s\n' "$countofdiffs"
    printf 'added IPs:                    %s\n' "$countadded"
    printf 'IP skipped by GeoIP:          %s\n' "$skipByGeoIP"
    printf 'expired IPs:                  %s (removed or renewed, expiry %s days)\n' "$CountExpiredIP" "$DELETE_IP_AFTER"
    printf 'blocked IPs:                  before: %s / current: %s\n' "$countbefore" "$countafter"
fi

log INFO "done: added ${countadded}, GeoIP skipped ${skipByGeoIP}, stock ${countbefore} -> ${countafter}"
if [ "$DEBUG_PERF" = 1 ]; then
    mkdir -p "${PKG_VAR:-$work_tmp}/perf"
    perf_file="${PKG_VAR:-$work_tmp}/perf/last.ndjson"
    printf '{"duration_ms":%s,"online":%s,"diffs":%s,"added":%s}\n' \
        "$(( $(epoch_ms) - STARTED_MS ))" "$online_count" "$countofdiffs" "$countadded" >> "$perf_file"
fi
finish_run
