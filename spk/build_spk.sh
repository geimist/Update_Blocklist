#!/bin/sh
# Packt AutoBan_DSM6_<version>.spk bzw. AutoBan_DSM7_<version>.spk
#
# Aufruf:
#   ./build_spk.sh [version] [--dsm6|--dsm7] [--beta]
#   ./build_spk.sh --dsm6 1.2.2
#   ./build_spk.sh -v=1.2.2 --dsm7
#
# Ohne Schalter oder mit --dsm7: INFO für DSM 7
#   os_min_ver="7.0-40000"
#   os_max_ver="7.9-999999"
#   Datei: AutoBan_DSM7_<version>.spk
#
# Mit --dsm6: INFO für DSM 6 (DSM 7 lehnt os_min_ver 6.x als ungültiges Dateiformat ab)
#   os_min_ver="6.0-7321"
#   os_max_ver="6.9-99999"
#   Datei: AutoBan_DSM6_<version>.spk
#
# --beta sets beta="yes" in the packed INFO, otherwise it is always "no".
# Beta builds ask at the top of the UI whether AutoBan works.
#
# Dieselbe Vorlage spk/PKG/ wird verwendet. Nur INFO wird in der Stage angepasst.
# Binaries und package.tgz entstehen einmal; für beide DSM-Pakete das Skript
# nacheinander aufrufen (SKIP_BINARIES=1 beim zweiten Lauf spart den Rebuild).

set -eu
root=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$root/.." && pwd)
version=""
dsm=7
beta=no
for arg in "$@"; do
    case "$arg" in
        --dsm6) dsm=6 ;;
        --dsm7) dsm=7 ;;
        --beta) beta=yes ;;
        -v=*) version=${arg#-v=} ;;
        -h|--help)
            sed -n '2,24p' "$0"
            exit 0
            ;;
        -*)
            echo "unbekanntes Argument: $arg" >&2
            exit 1
            ;;
        *)
            if [ -n "$version" ]; then
                echo "überzählige Versionsangabe: $arg" >&2
                exit 1
            fi
            version=$arg
            ;;
    esac
done
[ -n "$version" ] || version=1.0.0

if [ "$dsm" = 6 ]; then
    os_min_ver="6.0-7321"
    os_max_ver="6.9-99999"
    dsm_tag=DSM6
else
    os_min_ver="7.0-40000"
    os_max_ver="7.9-999999"
    dsm_tag=DSM7
fi
out="$repo/AutoBan_${dsm_tag}_${version}.spk"

"$root/generate_icons.sh"
if [ "${SKIP_BINARIES:-}" != 1 ]; then
    "$root/build_binaries.sh"
fi

mkdir -p "$root/APP/bin" "$root/APP/share"
# Paketskript liegt unter spk/update_blocklist.sh – nicht das Standalone-Skript im Repo-Root.
cp "$root/update_blocklist.sh" "$root/APP/bin/update_blocklist.sh"
cp "$root/internal/appdb/schema.sql" "$root/APP/share/schema.sql"
cp "$root/telemetry.json" "$root/APP/share/telemetry.json"
chmod 755 "$root/APP/bin/update_blocklist.sh" "$root/APP/bin/autoban-scheduler.sh" "$root/APP/bin/autoban-guard.sh" "$root/APP/bin/autoban-counter.sh" "$root/APP/ui/index.cgi"
chmod -R 755 "$root/APP/ui/texts"
chmod 755 "$root/PKG/scripts/"* "$root/PKG/scripts/backup/"*

# macOS-tar schreibt sonst AppleDouble (._INFO) und Pax-Header. DSM meldet das als ungültiges Dateiformat.
# Vorgehen wie in synOCR/build_spk.sh: ustar, keine xattrs, Einträge heißen INFO und nicht ./INFO.
export COPYFILE_DISABLE=1
tar_opts="--format=ustar"
if tar --help 2>&1 | grep -q -- '--no-xattrs'; then
    tar_opts="$tar_opts --no-xattrs"
fi
if tar --help 2>&1 | grep -q -- '--no-mac-metadata'; then
    tar_opts="$tar_opts --no-mac-metadata"
fi

# Version und DSM-Grenzen in INFO setzen, ohne die Vorlage dauerhaft zu verbiegen.
stage=$(mktemp -d "${TMPDIR:-/tmp}/autoban-spk.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
cp -R "$root/PKG/." "$stage/"
find "$stage" "$root/APP" -name '._*' -delete
find "$stage" "$root/APP" -name '.DS_Store' -delete
if command -v xattr >/dev/null 2>&1; then
    xattr -cr "$stage" "$root/APP" 2>/dev/null || true
fi
sed -i.bak \
    -e "s/^version=.*/version=\"${version}\"/" \
    -e "s/^beta=.*/beta=\"${beta}\"/" \
    -e "s/^os_min_ver=.*/os_min_ver=\"${os_min_ver}\"/" \
    -e "s/^os_max_ver=.*/os_max_ver=\"${os_max_ver}\"/" \
    "$stage/INFO"
rm -f "$stage/INFO.bak"

# fakeroot ist auf manchen macOS-Hosts ohne SYSV-IPC unbrauchbar; DSM setzt
# die Eigentümer beim Installieren über privilege ohnehin.
run_tar() {
    if command -v fakeroot >/dev/null 2>&1 && fakeroot true >/dev/null 2>&1; then
        fakeroot tar "$@"
    else
        tar "$@"
    fi
}
# shellcheck disable=SC2086
run_tar $tar_opts --exclude='.DS_Store' --exclude='._*' \
    -C "$root/APP" -czf "$stage/package.tgz" .
(
    cd "$stage"
    # shellcheck disable=SC2086
    run_tar $tar_opts --exclude='.DS_Store' --exclude='._*' \
        -cf "$out" INFO PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG package.tgz conf scripts
)
echo "wrote $out (DSM ${dsm}, ${os_min_ver} .. ${os_max_ver}, beta=${beta})"
