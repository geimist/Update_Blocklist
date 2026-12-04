#!/bin/bash
# /volume1/DEV/measure_sync_rss.sh
# RAM-Spitze eines update_blocklist.sh-Laufs messen.
#
# In einer SSH-Sitzung starten, den Sync in einer zweiten Sitzung anstoßen,
# danach hier mit Ctrl+C beenden. Gemessen wird der Prozessbaum des
# Sync-Skripts (Bash plus Kinder: sort, awk, sqlite3, wget, python3,
# ab-helper, …), nicht der Idle-Verbrauch des Pakets.
#
# Braucht Bash 4 (assoziative Arrays) und /proc. Beides ist auf DSM vorhanden.
# Aufruf:  tools/measure_sync_rss.sh [Intervall_in_Sekunden]
#           Standardintervall ist 0.25. Kleiner tastet genauer, kostet mehr CPU.

if [ -z "${BASH_VERSION}" ] || [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
    echo "Bash 4 oder neuer erforderlich." >&2
    exit 1
fi

interval="${1:-0.25}"
if ! [[ "${interval}" =~ ^[0-9]*\.?[0-9]+$ ]] || [ "${interval}" = "0" ] || [ "${interval}" = "0.0" ]; then
    echo "Intervall muss eine positive Sekundenzahl sein (z. B. 0.25)." >&2
    exit 1
fi

pagesize=$(getconf PAGESIZE 2>/dev/null || echo 4096)
self=$$

declare -A peak_kb
declare -A peak_args
sum_peak=0
sum_peak_at=""
samples=0
seen_root=0
running=1

stop() { running=0; }
trap stop INT TERM

# /proc/PID/stat: "pid (comm) state ppid … rss …"
# comm kann Leerzeichen enthalten; das letzte ")" schließt es ab.
# Rückgabe über Globals: ps_comm ps_ppid ps_rss_kb
parse_stat() {
    local line="$1" rest
    ps_comm=""
    ps_ppid=""
    ps_rss_kb=""
    rest="${line#*(}"
    ps_comm="${rest%%)*}"
    rest="${line##*)}"
    # shellcheck disable=SC2086
    set -- ${rest}
    [ "$#" -ge 22 ] || return 1
    ps_ppid="$2"
    ps_rss_kb=$(( ${22} * pagesize / 1024 ))
}

sample_once() {
    local pid line cmd parent changed now_sum now_root comm_key args
    local -a pids=()
    local -A ppid_of=() rss_of=() comm_of=() keep=()

    for pid in /proc/[0-9]*; do
        pid="${pid#/proc/}"
        [ "${pid}" = "${self}" ] && continue
        # stderr zuerst umleiten: fehlt die Datei, käme die Meldung sonst
        # vor der Umleitung aufs Terminal (Prozess zwischenzeitlich beendet).
        IFS= read -r line 2>/dev/null < "/proc/${pid}/stat" || continue
        parse_stat "${line}" || continue
        pids+=("${pid}")
        ppid_of["${pid}"]="${ps_ppid}"
        rss_of["${pid}"]="${ps_rss_kb}"
        comm_of["${pid}"]="${ps_comm}"
    done

    for pid in "${pids[@]}"; do
        case "${comm_of[${pid}]}" in
            bash|sh|update_block*)
                cmd=""
                while IFS= read -r -d '' args || [ -n "${args}" ]; do
                    cmd+="${args} "
                done 2>/dev/null < "/proc/${pid}/cmdline" || true
                case "${cmd}" in
                    *measure_sync_rss*) ;;
                    *update_blocklist*) keep["${pid}"]=1 ;;
                esac
                ;;
        esac
    done

    # Kinder und Enkel (timeout → wget, Pipelines, ab-helper, sqlite3, …)
    changed=1
    while [ "${changed}" = 1 ]; do
        changed=0
        for pid in "${pids[@]}"; do
            [ -n "${keep[${pid}]}" ] && continue
            parent="${ppid_of[${pid}]}"
            if [ -n "${parent}" ] && [ -n "${keep[${parent}]}" ]; then
                keep["${pid}"]=1
                changed=1
            fi
        done
    done

    now_sum=0
    now_root=0
    state=nein
    for pid in "${pids[@]}"; do
        [ -n "${keep[${pid}]}" ] || continue
        now_root=1
        now_sum=$((now_sum + rss_of[${pid}]))
        comm_key="${comm_of[${pid}]}"
        [ -n "${comm_key}" ] || comm_key="?"
        if [ -z "${peak_kb[${comm_key}]}" ] || [ "${rss_of[${pid}]}" -gt "${peak_kb[${comm_key}]}" ]; then
            peak_kb["${comm_key}"]="${rss_of[${pid}]}"
            args=""
            while IFS= read -r -d '' args || [ -n "${args}" ]; do
                break
            done 2>/dev/null < "/proc/${pid}/cmdline" || true
            args="${args##*/}"
            [ -n "${args}" ] || args="${comm_key}"
            peak_args["${comm_key}"]="${args}"
        fi
    done

    if [ "${now_root}" = 1 ]; then
        seen_root=1
        state=ja
    fi
    if [ "${now_sum}" -gt "${sum_peak}" ]; then
        sum_peak=${now_sum}
        sum_peak_at=$(date '+%H:%M:%S')
    fi
    samples=$((samples + 1))
    printf '\rSync läuft: %s   jetzt %6d kB   Spitze %6d kB   Proben %d   ' \
        "${state}" "${now_sum}" "${sum_peak}" "${samples}"
}

report() {
    local key kb
    printf '\n\n'
    if [ "${seen_root}" = 0 ]; then
        echo "Kein update_blocklist-Prozess gesehen."
        echo "Monitor zuerst starten, Sync danach in einer zweiten Sitzung anstoßen."
        return
    fi
    echo "Spitze gleichzeitig (Summe des Prozessbaums): ${sum_peak} kB  ($((sum_peak / 1024)).$(( (sum_peak % 1024) * 10 / 1024 )) MB)"
    [ -n "${sum_peak_at}" ] && echo "Zeitpunkt der Spitze: ${sum_peak_at}"
    echo "Proben: ${samples}  (Intervall ${interval}s)"
    echo
    echo "Höchstwert je Prozessname (nicht gleichzeitig):"
    printf '  %-16s %10s   %s\n' "NAME" "PEAK kB" "PROGRAMM"
    for key in "${!peak_kb[@]}"; do
        printf '%010d\t%s\t%s\n' "${peak_kb[${key}]}" "${key}" "${peak_args[${key}]}"
    done | sort -nr | while IFS=$'\t' read -r kb key args; do
        kb=$((10#$kb))
        printf '  %-16s %10d   %s\n' "${key}" "${kb}" "${args}"
    done
    echo
    echo "Die Summe ist der Wert, der neben dem übrigen System im RAM lag."
    echo "Kurze Prozesse zwischen zwei Proben fehlen in beiden Werten."
}

if [ "${MEASURE_SELF_TEST}" = 1 ]; then
    parse_stat '1234 (sort) S 99 1234 1234 0 -1 4194304 1 2 3 4 5 6 7 8 20 0 1 0 100 200 300'
    [ "${ps_comm}" = "sort" ] && [ "${ps_ppid}" = "99" ] && [ "${ps_rss_kb}" = "$((300 * pagesize / 1024))" ] || {
        echo "parser mismatch: comm=${ps_comm} ppid=${ps_ppid} rss=${ps_rss_kb}" >&2
        exit 1
    }
    parse_stat '7 (ab helper) R 3 1 1 0 -1 0 1 2 3 4 5 6 7 8 20 0 1 0 100 200 4'
    [ "${ps_comm}" = "ab helper" ] && [ "${ps_ppid}" = "3" ] && [ "${ps_rss_kb}" = "$((4 * pagesize / 1024))" ] || {
        echo "parser mismatch with space in comm" >&2
        exit 1
    }
    echo "ok"
    exit 0
fi

echo "Messe den Prozessbaum von update_blocklist.sh alle ${interval}s."
echo "Sync jetzt in einer anderen Sitzung starten. Beenden mit Ctrl+C."
echo

while [ "${running}" = 1 ]; do
    sample_once
    sleep "${interval}" || true
done

report
