#!/bin/bash
# shellcheck disable=SC1091

#################################################################################################################################################
#                                                                                                                                               #
# Script import IP's from blocklist.de                                                                                                          #
#                                                                                                                                               #
# https://www.synology-forum.de/threads/staendige-anmeldeversuche-am-dsm.122250/page-2#post-1015901               #
# version 0.1 by Ruedi61        15.11.2016 / DSM 6.0.3                                                                                          #
# version 0.2 by AndiHeitzer    18.09.2019 / DSM 6.2.1  ➜ add further Vars for DB                                                               #
# version 0.3 by geimist        28.09.2019 / DSM 6.2.1  ➜ add stats / loglevel / speed improvement / delete expired IPs                         #
# version 0.4 by geimist        24.05.2022 / DSM 7.1    ➜ speed improvement over 5x                                                             #
#                                                         (for 10000 IPs only 107 seconds are needed instead of 658 seconds)                    #
# version 0.5 by geimist        16.10.2022 / DSM 7.1    ➜ permanent block does not work properly                                                #
# version 0.6 by geimist        17.10.2022 / DSM 7.1    ➜ GeoIP verification added (ATTENTION: this reduces the speed significantly)            #
# version 0.7 by geimist        02.09.2023 / DSM 7.2    ➜ Error while checking the download of the block list                                   #
#                                                       ➜ Adjustment of the code so that it passes shellcheck                                   #
# version 0.8 by geimist        11.09.2023 / DSM 7.2    ➜ loop with defined number of attempts (MAX_ATTEMPTS) to load the block list            #
# version 0.9 by geimist        23.03.2024 / DSM 7.2    ➜ The exit status 1 (abnormal) will only be one time if blocklist.de is not available.  #
# version 0.9.1 by geimist      24.03.2024 / DSM 7.2    ➜ An additional message is displayed when the script has been run normally again.       #
# version 0.10 by geimist       29.04.2025 / DSM 7.2    ➜ improved timout                                                                       #
# version 0.10.1 by geimist     29.04.2025 / DSM 7.2    ➜ minor bugfixes                                                                       #
# version 0.11 by geimist       16.08.2026 / DSM 7.4    ➜ fix: trap/exit-codes, pipefail, SQL-guard, IPv4-validation order, GeoIP batch        #
# version 0.12 by geimist       28.10.2026 / DSM 7.4    ➜ exit 1/2 only after consecutive failures / successes                                  #
# version 0.13 by geimist       29.10.2026 / DSM 7.4    ➜ optional IPv6 import (IMPORT_IPV6=1), off by default                                  #
# version 0.14 by geimist       09.11.2026 / DSM 7.4    ➜ expired IPs are removed or renewed in one transaction after a successful download   #
# version 0.15 by geimist       03.12.2026 / DSM 7.4    ➜ GeoIP uses the DSM xt_geoip country files, no MaxMind Python module                     #
# version 0.16 by geimist       03.12.2026 / DSM 7.4    ➜ GeoIP filter stays in one Python run, no per-IP shell loop                             #
# version 0.17 by geimist       28.12.2026 / DSM 7.4    ➜ several blocklist.de types can be combined, e.g. BLOCKLIST_TYP="ssh,mail"             #
#                                                                                                                                               #
#################################################################################################################################################

# Deny=1 ➜ Blacklist / Deny=0 ➜ Whitelist
    Deny=1
# Download from www.blocklist.de | Select Typ: {all} {ssh} {mail} {apache} {imap} {ftp} {sip} {bots} {strongips} {ircbot} {bruteforcelogin} 
# Separate several types with commas, e.g. "ssh,mail". "all" contains every other list, only strongips can add addresses to it.
    BLOCKLIST_TYP="all" 
# Delete IP after x Day's OR use 0 for permanent block 
    DELETE_IP_AFTER=7
# 0 = IPv4 only / 1 = also import IPv6
    IMPORT_IPV6=0
# Loglevel 1: Show Stats at the bottom / Loglevel 2: Show all / Loglevel 0: disable
    LOGLEVEL=1
    PROGRESSBAR=0
    MAX_ATTEMPTS=5  # max. number of attempts to load the block list
# Notification hysteresis (consecutive runs). Stops exit 1/2 flapping when blocklist.de is only briefly unreachable.
# FAIL_ALERT_AFTER=1      → first failed run already reports exit 1
# RECOVERY_ALERT_AFTER=3  → exit 2 only after 3 successful runs in a row
    FAIL_ALERT_AFTER=3
    RECOVERY_ALERT_AFTER=6
# Performance-Debug: 1 = Phasen-Timing als NDJSON (Datei neben dem Skript)
    DEBUG_PERF=0
    DEBUG_PERF_LOG=""   # leer = ${own_path}/update_blocklist_perf.ndjson; sonst eigener Pfad

# 0=Single Host / 1=? / 2=IP-Range (META must be set) / 3=subnetmask (META must be set)
    TYPE=0 
# e.g. subnetmask / upper IP-Range
    META=''

# GeoIP implementation:
    # defined countries are: blockonly | blockother | off
    # blockonly     only the defined countries should be included
    # blockother    only all other countries are to be included
    useGeoIP="off"
    # DSM firewall country ranges, one pair of files per country: CC.iv4 and CC.iv6
    # DSM 6: /usr/share/xt_geoip    DSM 7: /var/db/geoip-database/xt_geoip
    _dsm_major=$(sed -n 's/^productversion="\([0-9]*\).*/\1/p' /etc.defaults/VERSION 2>/dev/null | head -n1)
    if [ "$_dsm_major" = "6" ]; then
        GeoIP_DIR="/usr/share/xt_geoip"
    else
        GeoIP_DIR="/var/db/geoip-database/xt_geoip"
    fi
    unset _dsm_major
    countries=(DE CN)    # ISO style - example: countries=(DE CN)

#############################################################################################################################################
# Do NOT change after here!
    skipByGeoIP=0
    attempts=0
# Persisted across runs via synosetkeyvalue (rewrites these assignments in this file).
# FailStreak: consecutive failed runs since the last success
# SuccessStreak: consecutive successful runs while an alert is open
# AlertState: 0 = no open alert / 1 = exit 1 was already reported
    FailStreak=0
    SuccessStreak=0
    AlertState=0

    [[ "${FAIL_ALERT_AFTER}" =~ ^[1-9][0-9]*$ ]] || FAIL_ALERT_AFTER=1
    [[ "${RECOVERY_ALERT_AFTER}" =~ ^[1-9][0-9]*$ ]] || RECOVERY_ALERT_AFTER=3
    [[ "${FailStreak}" =~ ^[0-9]+$ ]] || FailStreak=0
    [[ "${SuccessStreak}" =~ ^[0-9]+$ ]] || SuccessStreak=0
    [ "${AlertState}" = 1 ] || AlertState=0

if [ "$(whoami)" != "root" ]; then
    echo "WARNING: this script must run from root!" >&2
    exit 1
fi

# Pipeline-Exit-Status zuverlässig auswerten (z. B. Download-Fehler erkennen)
set -o pipefail

    own_path="${0%/*}"
    [ "${own_path}" = "${0}" ] && own_path="."

# Performance-Instrumentierung (DEBUG_PERF=1): Phasen-Timing als NDJSON + [PERF] auf stderr
_perf_now_ms() {
    local t
    t=$(date +%s%3N 2>/dev/null) || true
    if [[ "${t}" =~ ^[0-9]+$ ]]; then
        printf '%s' "${t}"
    else
        printf '%s' "$(($(date +%s) * 1000))"
    fi
}
_perf_phase_start_ms=0
_perf_run_id="run_$(date +%s)"
_perf_log_file=""
perf_init() {
    [ "${DEBUG_PERF}" = 1 ] || return 0
    if [ -n "${DEBUG_PERF_LOG}" ]; then
        _perf_log_file="${DEBUG_PERF_LOG}"
    else
        _perf_log_file="${own_path}/update_blocklist_perf.ndjson"
    fi
    : > "${_perf_log_file}" 2>/dev/null || _perf_log_file="/tmp/update_blocklist_perf.ndjson"
    : > "${_perf_log_file}"
    perf_log "init" "start" "logFile=${_perf_log_file}" "bash=${BASH_VERSION:-unknown}" "host=$(uname -n 2>/dev/null || echo unknown)" "arch=$(uname -m 2>/dev/null || echo unknown)"
}
perf_log() {
    # usage: perf_log phase event [key=value ...]
    [ "${DEBUG_PERF}" = 1 ] || return 0
    local phase="$1" event="$2"
    shift 2
    local ts data_json pair k v first=1
    ts=$(_perf_now_ms)
    data_json="{"
    for pair in "$@"; do
        k="${pair%%=*}"
        v="${pair#*=}"
        v="${v//\\/\\\\}"
        v="${v//\"/\\\"}"
        if [ "${first}" = 1 ]; then
            first=0
        else
            data_json+=","
        fi
        data_json+="\"${k}\":\"${v}\""
    done
    data_json+="}"
    printf '{"runId":"%s","phase":"%s","event":"%s","data":%s,"timestamp":%s}\n' \
        "${_perf_run_id}" "${phase}" "${event}" "${data_json}" "${ts}" >> "${_perf_log_file}" 2>/dev/null || true
}
perf_phase_begin() {
    [ "${DEBUG_PERF}" = 1 ] || return 0
    _perf_phase_start_ms=$(_perf_now_ms)
    perf_log "$1" "begin"
}
perf_phase_end() {
    [ "${DEBUG_PERF}" = 1 ] || return 0
    local phase="$1"
    shift
    local now dur
    now=$(_perf_now_ms)
    dur=$((now - _perf_phase_start_ms))
    perf_log "${phase}" "end" "durationMs=${dur}" "$@"
    printf '[PERF] %-28s %8s ms' "${phase}" "${dur}" >&2
    if [ "$#" -gt 0 ]; then
        printf '  (%s)' "$*" >&2
    fi
    printf '\n' >&2
}
    perf_init

persist_var() {
    # Write key=value back into this script only when the value changed.
    # synosetkeyvalue rewrites the matching assignment; unchanged runs stay untouched.
    local key="$1" value="$2"
    [ "${!key}" = "${value}" ] && return 0
    printf -v "${key}" '%s' "${value}"
    synosetkeyvalue "$0" "${key}" "${value}"
}

function_exit() {
    # Exit 1 only after FAIL_ALERT_AFTER consecutive failures.
    # Further failures stay silent (exit 0) until a recovery has been reported.
    local ExitCode="$1"

    if [ "${ExitCode}" != 1 ]; then
        return 0
    fi

    persist_var SuccessStreak 0

    if [ "${AlertState}" != 1 ]; then
        persist_var FailStreak "$((FailStreak + 1))"
        if [ "${FailStreak}" -ge "${FAIL_ALERT_AFTER}" ]; then
            persist_var AlertState 1
            exit 1
        fi
    fi

    exit 0
}

finish_run() {
    # Successful run. Exit 2 only after RECOVERY_ALERT_AFTER consecutive successes
    # while an alert is still open. Otherwise exit 0 (no DSM notification).
    persist_var FailStreak 0

    if [ "${AlertState}" = 1 ]; then
        persist_var SuccessStreak "$((SuccessStreak + 1))"
        if [ "${SuccessStreak}" -ge "${RECOVERY_ALERT_AFTER}" ]; then
            persist_var AlertState 0
            persist_var SuccessStreak 0
            printf "\n\nINFO: The script could be executed normally again.\n"
            exit 2
        fi
        printf "\n\nINFO: The script ran normally (%s/%s consecutive successes, recovery not reported yet).\n" \
            "${SuccessStreak}" "${RECOVERY_ALERT_AFTER}"
    fi

    exit 0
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
# https://blog.cscholz.io/bash-progress-or-spinner/
# Um die Progressbar darzustellen, muss ein Zähler (_start) und der Maximalwert (_end) definiert werden.
#   _start=0
#   _end=$(wc -l $1)
#######################################
# Display a progress bar
# Arguments:
#   $1 Current loop number
#   $2 max. no of loops (1005)
# Returns:
#   None
#######################################

# Process data
    _progress=$((($1 * 100) / $2))
    _done=$((_progress * 4 / 10))
    _left=$((40 - _done))

# Build progressbar string lengths
_fill=$(printf "%${_done}s")
_empty=$(printf "%${_left}s")

printf "\rProgress :    [${_fill// /#}${_empty// /-}] ${_progress}%% ($1/$2)"

}

sec_to_time() {
    local seconds=$1
    local sign=""
    if [[ ${seconds:0:1} == "-" ]]; then
        seconds=${seconds:1}
        sign="-"
    fi
    local hours=$(( seconds / 3600 ))
    local minutes=$(( (seconds % 3600) / 60 ))
    seconds=$(( seconds % 60 ))
    printf "%s%02d:%02d:%02d" "$sign" $hours $minutes $seconds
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

# Online list and the local export are sorted. The diff is only new addresses
# plus expired ones that are still online. Rows that are still valid are not rewritten.
build_workset() {
    local rows="$1" online="$2" now="$3"
    local all_out="$4" expired_out="$5" insert_out="$6" renew_out="$7" delete_out="$8" diff_out="$9"
    local raw_all="${work_tmp}/local.unsorted"
    local raw_expired="${work_tmp}/expired.unsorted"
    : > "$raw_all"
    : > "$raw_expired"
    awk -F '\t' -v now="$now" -v all="$raw_all" -v expired="$raw_expired" '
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

# Accepted is the diff after GeoIP. Renewals filtered out there are deleted with the rest.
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

# Loads every list in BLOCKLIST_TYP and writes the merged result to $1. One missing list fails the whole download.
# Some lists are empty at times (e.g. ircbot). That is fine as long as another list has addresses.
download_types() {
    local out="$1" types typ dest failed=0
    types="${BLOCKLIST_TYP//,/ }"
    case " ${types} " in
        *" all "*)
            case " ${types} " in
                *" strongips "*) types="all strongips" ;;
                *) types="all" ;;
            esac
            ;;
    esac
    : > "${out}"
    for typ in ${types}; do
        dest="${work_tmp}/type_${typ}.txt"
        # already loaded in an earlier attempt
        if [ ! -s "${dest}" ]; then
            if ! timeout 60 wget -q --timeout=10 --tries=5 -nv -O "${dest}" "https://lists.blocklist.de/lists/${typ}.txt" \
                || { [ "${typ}" = all ] && [ ! -s "${dest}" ]; }; then
                rm -f "${dest}"
                echo "list not loaded: ${typ}"
                failed=1
                continue
            fi
            [ -s "${dest}" ] || echo "list is empty: ${typ}"
        fi
        # sort ends the last line, so that lists are not joined within a line
        sort -u "${dest}" >> "${out}"
    done
    sort -u -o "${out}" "${out}"
    return "${failed}"
}

# create temporary working directory & prepare variables
# ---------------------------------------------------------------------
    work_tmp=$(mktemp -d -t tmp.XXXXXXXXXX)
    trap 'rm -rf "${work_tmp}"' EXIT

    online_list="${work_tmp}/online_list.txt"
    blocklist_list="${work_tmp}/blocklist.txt"
    sql_statement="${work_tmp}/apply.sql"
    rows_list="${work_tmp}/rows.txt"
    all_ips="${work_tmp}/local.txt"
    expired_ips="${work_tmp}/expired.txt"
    insert_candidates="${work_tmp}/insert.candidates.txt"
    renew_candidates="${work_tmp}/renew.candidates.txt"
    delete_base="${work_tmp}/delete.base.txt"
    renew_final="${work_tmp}/renew.txt"
    insert_final="${work_tmp}/insert.final.txt"
    delete_final="${work_tmp}/delete.txt"

    countadded=0
    db_path="/etc/synoautoblock.db"

    UNIXTIME=$(date +%s)
    
    if [ "${DELETE_IP_AFTER}" = 0 ]; then
        UNIXTIME_DELETE_IP=0
    else
        UNIXTIME_DELETE_IP=$(date -d "+${DELETE_IP_AFTER} days" +%s) 
    fi
    
    [ ! -f "${db_path}" ] && sqlite3 "${db_path}" 'CREATE TABLE AutoBlockIP(IP varchar(50) PRIMARY KEY,RecordTime date NOT NULL,ExpireTime date NOT NULL,Deny boolean NOT NULL,IPStd varchar(50) NOT NULL,Type INTEGER,Meta varchar(256))'

# count blocked IPs before:
    perf_phase_begin "sqlite_count_before"
    countbefore=$(sqlite3 "${db_path}" "SELECT count(IP) FROM AutoBlockIP WHERE Deny='1' " )
    perf_phase_end "sqlite_count_before" "countbefore=${countbefore}"

# load online IP-list:
    perf_phase_begin "download_blocklist"
    while [ "${attempts}" -lt "${MAX_ATTEMPTS}" ]; do
        download_types "${online_list}"
        exit_status=$?
        # Check the exit status and file size
        if [ "${exit_status}" -eq 0 ] && [ -s "${online_list}" ]; then
            # The list was loaded successfully.
            break
        else
            attempts=$((attempts+1))
            echo "Failure on attempt ${attempts}"
            if [ "${attempts}" -lt "${MAX_ATTEMPTS}" ]; then
                # "Next try ..."
                sleep 5  # Waiting time before next attempt (optional)
            else
                echo "Block list could not be loaded. Maximum number (${MAX_ATTEMPTS}) of attempts reached."
                function_exit 1
            fi
        fi
    done
    [ "${IMPORT_IPV6}" = 1 ] || IMPORT_IPV6=0
    filter_addrs list < "${online_list}" | sort -u > "${online_list}.norm"
    mv "${online_list}.norm" "${online_list}"
    _online_lines=$(wc -l < "${online_list}" | tr -d ' ')
    _online_bytes=$(wc -c < "${online_list}" | tr -d ' ')
    perf_phase_end "download_blocklist" "attempts=${attempts}" "onlineLines=${_online_lines}" "onlineBytes=${_online_bytes}"

    echo "count of IPs in list:         ${_online_lines}"

# Snapshot after a successful download. A failed download leaves the live database untouched.
    perf_phase_begin "sqlite_export_rows"
    if ! sqlite3 "${db_path}" "SELECT IP || char(9) || ExpireTime FROM AutoBlockIP WHERE Deny='1';" > "${rows_list}"; then
        echo "system database could not be read"
        function_exit 1
    fi
    _db_bytes=$(wc -c < "${db_path}" 2>/dev/null | tr -d ' ')
    perf_phase_end "sqlite_export_rows" "rowBytes=$(wc -c < "${rows_list}" | tr -d ' ')" "dbBytes=${_db_bytes:-0}"

    perf_phase_begin "workset"
    build_workset "${rows_list}" "${online_list}" "${UNIXTIME}" \
        "${all_ips}" "${expired_ips}" "${insert_candidates}" "${renew_candidates}" "${delete_base}" "${blocklist_list}" \
        || { echo "working set could not be built"; function_exit 1; }
    CountExpiredIP=$(wc -l < "${expired_ips}" | tr -d '[:space:]')
    CountExpiredIP=${CountExpiredIP:-0}
    perf_phase_end "workset" "expired=${CountExpiredIP}"

# count of diffs:
    countofdiffs=$(wc -l < "${blocklist_list}" | tr -d ' ')
    echo "${countofdiffs} IPs are different do local block list"
    perf_log "diff_count" "ready" "countofdiffs=${countofdiffs}" "useGeoIP=${useGeoIP}"

# progressbar / stats:
    progress_start=0
    progress_end="${countofdiffs}"

    : > "${work_tmp}/accepted.txt"

# GeoIP: ein Python-Lauf schreibt nur die Adressen, die zum Modus passen.
    geoip_filtered=0
    if [ "${useGeoIP}" = blockonly ] || [ "${useGeoIP}" = blockother ]; then
        perf_phase_begin "geoip_batch_lookup"
        geoip_py=$(geoip_python)
        if [ ! -d "${GeoIP_DIR}" ] || [ -z "${geoip_py}" ]; then
            echo "(GeoIP unavailable at ${GeoIP_DIR} / GeoIP filter disabled)"
            useGeoIP=off
        else
            geoip_helper="${work_tmp}/geoip_lookup.py"
            geoip_results="${work_tmp}/geoip_results.txt"
            geoip_err="${work_tmp}/geoip_err.txt"
            setup_geoip_batch "${geoip_helper}"
            cc_csv=$(IFS=,; printf '%s' "${countries[*]}")
            ipv6_flag=0
            [ "${IMPORT_IPV6}" = 1 ] && ipv6_flag=1
            if ! "${geoip_py}" "${geoip_helper}" "${GeoIP_DIR}" "${cc_csv}" "${ipv6_flag}" "${useGeoIP}" < "${blocklist_list}" > "${geoip_results}" 2>"${geoip_err}"; then
                echo "(GeoIP run failed / GeoIP filter disabled)"
                [ -s "${geoip_err}" ] && sed 's/^/  /' "${geoip_err}"
                useGeoIP=off
            else
                mv "${geoip_results}" "${work_tmp}/accepted.txt"
                countadded=$(wc -l < "${work_tmp}/accepted.txt" | tr -d '[:space:]')
                countadded=${countadded:-0}
                skipByGeoIP=$((countofdiffs - countadded))
                geoip_filtered=1
            fi
        fi
        perf_phase_end "geoip_batch_lookup" "kept=${countadded}" "skipped=${skipByGeoIP}"
    fi

if [ "${geoip_filtered}" != 1 ]; then
_loop_i=0
_loop_t0=$(_perf_now_ms)
perf_phase_begin "loop_process_diffs"

while read -r BLOCKED_IP ; do
    if [ "${DEBUG_PERF}" = 1 ]; then
        _loop_i=$((_loop_i + 1))
        if [ $((_loop_i % 1000)) -eq 0 ]; then
            _now=$(_perf_now_ms)
            perf_log "loop_process_diffs" "checkpoint" "processed=${_loop_i}" "countadded=${countadded}" "elapsedMs=$((_now - _loop_t0))"
            printf '[PERF] loop checkpoint             %8s ms  (processed=%s countadded=%s)\n' "$((_now - _loop_t0))" "${_loop_i}" "${countadded}" >&2
        fi
    fi

    # Addresses were normalized above. Anything else is skipped.
    if [[ ! "${BLOCKED_IP}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] \
        && { [ "${IMPORT_IPV6}" != 1 ] || [[ ! "${BLOCKED_IP}" =~ ^[0-9a-f:]+$ ]] || [[ "${BLOCKED_IP}" != *:* ]]; }; then
        [ "${LOGLEVEL}" -eq 2 ] && echo "skip invalid IP: ${BLOCKED_IP}"
        continue
    fi

    printf '%s\n' "${BLOCKED_IP}" >> "${work_tmp}/accepted.txt"
    countadded=$((countadded + 1))

    if [ "${LOGLEVEL}" -eq 2 ]; then
        echo "IP added to Database!    -->  ${BLOCKED_IP}"
    elif [ "${LOGLEVEL}" -eq 1 ] && [ "${PROGRESSBAR}" -eq 1 ]; then
        # progressbar:
        progress_start=$((progress_start+1))
        progressbar "${progress_start}" "${progress_end}"
    fi

done < "${blocklist_list}"
perf_phase_end "loop_process_diffs" "processed=${_loop_i:-0}" "countadded=${countadded}"
fi

split_accepted "${work_tmp}/accepted.txt" "${insert_candidates}" "${renew_candidates}" "${delete_base}" \
    "${renew_final}" "${insert_final}" "${delete_final}" \
    || { echo "working set could not be built"; function_exit 1; }
delete_count=$(wc -l < "${delete_final}" | tr -d '[:space:]')
renew_count=$(wc -l < "${renew_final}" | tr -d '[:space:]')
insert_count=$(wc -l < "${insert_final}" | tr -d '[:space:]')
delete_count=${delete_count:-0}
renew_count=${renew_count:-0}
insert_count=${insert_count:-0}
if [ "${delete_count}" -ge 1 ] || [ "${renew_count}" -ge 1 ] || [ "${insert_count}" -ge 1 ]; then
    perf_phase_begin "sqlite_prepare_sql"
    write_apply_sql "${delete_final}" "${renew_final}" "${insert_final}" "${UNIXTIME}" "${UNIXTIME_DELETE_IP}" "${sql_statement}"
    _sql_bytes=$(wc -c < "${sql_statement}" | tr -d ' ')
    perf_phase_end "sqlite_prepare_sql" "sqlBytes=${_sql_bytes}" "delete=${delete_count}" "renew=${renew_count}" "insert=${insert_count}"
    printf "\n\nwrite DB ...\n"
    perf_phase_begin "sqlite_apply"
    if ! sqlite3 "${db_path}" < "${sql_statement}"; then
        echo "system database was not updated"
        function_exit 1
    fi
    perf_phase_end "sqlite_apply" "countadded=${countadded}"
fi

perf_log "run" "complete" "totalSec=$(($(date +%s)-UNIXTIME))" "countofdiffs=${countofdiffs}" "countadded=${countadded}" "countbefore=${countbefore}" "expired=${CountExpiredIP}" "perfLog=${_perf_log_file}"
[ "${DEBUG_PERF}" = 1 ] && printf '[PERF] log file: %s\n' "${_perf_log_file}" >&2

# stats …
if [ "${LOGLEVEL}" -eq 1 ] || [ "${LOGLEVEL}" -eq 2 ]; then 
    echo -e; echo -e; 
    echo "stats:--------------------------------"
    echo "duration of the process:      $(sec_to_time "$(($(date +%s)-UNIXTIME))" )" 
    echo "count of IPs in list:         $(wc -l < "${online_list}" | tr -d ' ')"
    echo "count of diffs:               ${countofdiffs}"
    echo "added IPs:                    ${countadded}"
    echo "IP skipped by GeoIP:          ${skipByGeoIP}"
    echo "expired IPs:                  ${CountExpiredIP} (removed or renewed, expiry ${DELETE_IP_AFTER} days)"
    echo "blocked IPs:                  before: ${countbefore} / current: $(sqlite3 "${db_path}" "SELECT count(IP) FROM AutoBlockIP WHERE Deny='1' " )"
fi

finish_run
