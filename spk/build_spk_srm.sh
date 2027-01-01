#!/bin/sh
# Packt AutoBan_SRM_<version>.spk (SRM 1.x)
# ./build_spk_srm.sh 1.2.2
# ./build_spk_srm.sh -v=1.2.2
# ./build_spk_srm.sh 1.2.2 --beta   sets beta="yes" in the packed INFO, otherwise it is always "no"
# DSM 6/7 pakete: build_spk.sh

set -eu
root=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$root/.." && pwd)
version=""
beta=no
for arg in "$@"; do
    case "$arg" in
        --beta) beta=yes ;;
        -v=*) version=${arg#-v=} ;;
        -*)
            echo "unknown argument: $arg" >&2
            exit 1
            ;;
        *)
            if [ -n "$version" ]; then
                echo "more than one version given: $arg" >&2
                exit 1
            fi
            version=$arg
            ;;
    esac
done
[ -n "$version" ] || version=1.0.0

# Das SRM-Paket nutzt PKG_SRM (mit WIZARD_UIFILES). update_blocklist.sh ist für DSM und SRM dasselbe Skript.
pkg_dir=PKG_SRM
out="$repo/AutoBan_SRM_${version}.spk"

# Ohne Wizard-Ordner wuerde ein SRM-Paket ohne Install-/Deinstallationsseiten entstehen.
for f in INFO PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG conf scripts WIZARD_UIFILES; do
    if [ ! -e "$root/$pkg_dir/$f" ]; then
        echo "$pkg_dir/$f fehlt" >&2
        exit 1
    fi
done

"$root/generate_icons.sh"
if [ "${SKIP_BINARIES:-}" != 1 ]; then
    "$root/build_binaries_srm.sh"
fi

mkdir -p "$root/APP/bin" "$root/APP/share"
# Paketskript liegt unter spk/ – nicht das Standalone-Skript im Repo-Root.
cp "$root/update_blocklist.sh" "$root/APP/bin/update_blocklist.sh"
cp "$root/internal/appdb/schema.sql" "$root/APP/share/schema.sql"
cp "$root/telemetry.json" "$root/APP/share/telemetry.json"
chmod 755 "$root/APP/bin/update_blocklist.sh" "$root/APP/bin/autoban-scheduler.sh" "$root/APP/ui/index.cgi"
chmod -R 755 "$root/APP/ui/texts"
chmod 755 "$root/$pkg_dir/scripts/"*
[ ! -d "$root/$pkg_dir/scripts/backup" ] || chmod 755 "$root/$pkg_dir/scripts/backup/"*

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

# Version in INFO setzen, ohne die Vorlage dauerhaft zu verbiegen.
stage=$(mktemp -d "${TMPDIR:-/tmp}/autoban-spk.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
cp -R "$root/$pkg_dir/." "$stage/"
find "$stage" "$root/APP" -name '._*' -delete
find "$stage" "$root/APP" -name '.DS_Store' -delete
if command -v xattr >/dev/null 2>&1; then
    xattr -cr "$stage" "$root/APP" 2>/dev/null || true
fi
sed -i.bak \
    -e "s/^version=.*/version=\"${version}\"/" \
    -e "s/^beta=.*/beta=\"${beta}\"/" \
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
# SRM hat kein /bin/bash. Das Paket bringt statische bash-Binaries mit (PKG_SRM/bash), und
# srm_bash_link (scripts/srm-bash) verlinkt bin/bash beim Installieren/Starten auf die passende.
# Die Skripte bekommen dafuer den SRM-Shebang. Das passiert nur in einer Kopie von APP,
# damit die DSM-Pakete (build_spk.sh) unveraendert #!/bin/bash behalten.
app="$stage/app"
mkdir -p "$app"
cp -R "$root/APP/." "$app/"
# SRM runs on ARM only. Drop the x86 builds of ab-api that build_binaries.sh leaves behind.
rm -f "$app/bin/ui-bin/ab-api-i686" "$app/bin/ui-bin/ab-api-x86_64"
# SRM has no nginx, so nothing to guard there.
rm -f "$app/bin/autoban-guard.sh"
chmod 755 "$app/bin/autoban-counter.sh"
# The DSM packages also mention the website protection in the description, which does
# not exist here. So take the description from INFO of this package.
for f in "$app"/ui/lang/lang_*.json; do
    l=${f##*/lang_}; l=${l%.json}
    desc=$(sed -n "s/^description_$l=\"\(.*\)\"\$/\1/p" "$root/$pkg_dir/INFO")
    sed -i.bak "s|\(\"lang_app_lead\": \"\)[^\"]*|\1$desc|" "$f"
    sed -i.bak "s|^app_desc=.*|app_desc=\"$desc\"|" "$app/ui/texts/$l/strings"
    rm -f "$f.bak" "$app/ui/texts/$l/strings.bak"
    { [ -n "$desc" ] && grep -qF "$desc" "$f" && grep -qF "$desc" "$app/ui/texts/$l/strings"; } \
        || { echo "no description for $l" >&2; exit 1; }
done
for b in bash-armv7-hf-static bash-aarch64-static; do
    if [ ! -f "$root/$pkg_dir/bash/$b" ]; then
        echo "$pkg_dir/bash/$b fehlt" >&2
        exit 1
    fi
    cp "$root/$pkg_dir/bash/$b" "$app/bin/$b"
    chmod 755 "$app/bin/$b"
done
mkdir -p "$app/share/bash"
for f in COPYING COPYRIGHT-musl bash.txt build-bash.sh; do
    [ ! -f "$root/$pkg_dir/bash/$f" ] || cp "$root/$pkg_dir/bash/$f" "$app/share/bash/$f"
done
for f in update_blocklist.sh autoban-scheduler.sh autoban-counter.sh; do
    sed -i.bak '1s|^#!.*|#!/var/packages/AutoBan/target/bin/bash|' "$app/bin/$f"
    rm -f "$app/bin/$f.bak"
    head -1 "$app/bin/$f" | grep -q '^#!/var/packages/AutoBan/target/bin/bash$' || { echo "shebang in $f nicht gesetzt" >&2; exit 1; }
done
# shellcheck disable=SC2086
run_tar $tar_opts --exclude='.DS_Store' --exclude='._*' \
    -C "$app" -czf "$stage/package.tgz" .
(
    cd "$stage"
    # shellcheck disable=SC2086
    run_tar $tar_opts --exclude='.DS_Store' --exclude='._*' \
        -cf "$out" INFO PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG package.tgz conf scripts WIZARD_UIFILES
)
echo "wrote SRM $out (beta=${beta})"
