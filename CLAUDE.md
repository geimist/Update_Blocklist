# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this project is

Imports IP block lists (blocklist.de and custom lists) into the block list of Synology DSM or SRM (`/etc/synoautoblock.db`). It ships in two forms:

- `update_blocklist.sh` in the repo root: standalone script for the DSM Task Scheduler, runs as root, configured through variables at the top of the script.
- `spk/`: the **AutoBan** package (DSM 6, DSM 7, SRM 1.x) with a web UI, its own scheduler and a setuid helper.

Write new code comments in English. Many existing comments are in German.

## Commands

Go may only be available as `.tools/go/bin/go` (gitignored). The Go module `autoban` is rooted in `spk/`.

```sh
# Go tests (run in spk/)
cd spk && ../.tools/go/bin/go test ./...
cd spk && ../.tools/go/bin/go test ./internal/backup -run TestRotateCascade

# Self-tests of the C helper (run in spk/helper/, exit 0 = ok)
cc -Wall addr_selftest.c -o /tmp/addr_selftest && /tmp/addr_selftest
cc -Wall legacy_selftest.c legacy_task.c -o /tmp/legacy_selftest && /tmp/legacy_selftest
cc -Wall net_rules_selftest.c net_rules.c -o /tmp/net_rules_selftest && /tmp/net_rules_selftest
cc -Wall hit_selftest.c hit_core.c net_rules.c -o /tmp/hit_selftest && /tmp/hit_selftest
# nginx_guard_test.sh: emergency tests of the nginx verbs, only on a DSM test device (kills nginx)
# nginx_short_test.sh: short check and shortened list, only on a DSM test device with a big list

# Guard of the nginx protection, with a fake helper (runs locally, about 5 s)
spk/guard_test.sh
# guard_device_test.sh: the same with the installed package, only on a DSM test device

# Counter for attempts of blocked addresses, with a fake helper (runs locally, about 5 s)
spk/counter_test.sh
# hit_device_test.sh: with the installed package, only on a DSM test device; needs helper/hit_send.c

# Lint the shell scripts
shellcheck -S warning update_blocklist.sh spk/update_blocklist.sh

# Build the packages, output goes to the repo root
spk/build_spk.sh <version> --dsm7                   # default without a switch
SKIP_BINARIES=1 spk/build_spk.sh <version> --dsm6   # reuse binaries from the previous run
spk/build_spk_srm.sh <version>
# --beta (both build scripts) sets beta="yes" in the packed INFO
```

The build needs Go, `zig` (cross-compiles the helper) and `rsvg-convert` or ImageMagick; `fakeroot` is optional.

`build_binaries_srm.sh` builds `ab-api` for ARM only. Pack a DSM package with `SKIP_BINARIES=1` only after a run of `build_binaries.sh`.

`tools/test_xt_geoip.py` tests the GeoIP Python code embedded in both scripts, but expects sample files (`AI.iv4`, `AI.iv6`) in a hard-coded download folder (`SAMPLES`).

### Running the UI locally

`ab-api -http` starts a web server without DSM authentication. `AUTOBAN_ROOT` replaces `/var/packages/AutoBan`:

```sh
mkdir -p /tmp/ab/var /tmp/ab/target
cd spk && AUTOBAN_ROOT=/tmp/ab AUTOBAN_UI=$PWD/APP/ui ../.tools/go/bin/go run ./cmd/ab-api -http 127.0.0.1:8099
```

Other test variables: `AUTOBAN_SYSDB`, `AUTOBAN_HELPER`, `AUTOBAN_SCRIPT`, `AUTOBAN_SKIP_AUTH=1` (CGI mode without DSM login). `AUTOBAN_SOURCE_URL` overrides the main list in `spk/update_blocklist.sh`.

### Website

`docs/` is the VitePress website for the package (https://geimist.github.io/AutoBan/), published by `.github/workflows/docs.yml` on every push to `master` that touches `docs/`.

```sh
cd docs && npm ci && npm run dev     # local preview
cd docs && npm run build             # also fails on dead links
```

- English lives in `docs/`, German in `docs/de/`. The home page texts of both languages are in `docs/.vitepress/theme/HomePage.vue`. Always change both.
- Heading anchors used across pages are set explicitly (`{#router}`) and are the same in both languages.
- `docs/.vitepress/site.ts` holds the repo name and base path. GitHub Pages derives the path from the repo name and does not redirect after a rename.
- Restart `npm run preview` after a build, otherwise it serves 404 for the new assets.

## Package architecture

```
autoban-scheduler.sh ──┐
                       ├─> update_blocklist.sh ──> ab-helper (setuid root) ──> /etc/synoautoblock.db
UI ─> index.cgi ─> ab-api ─────────────────────────────┘
                       └─> var/app.db (settings, state, statistics)
```

- **`ab-helper`** (`spk/helper/`, C, static musl) is the only component in the package that writes the system DB. It knows only fixed verbs, accepts no free-form SQL and calls the system's `sqlite3`. As root it ignores `--db`, `--backup-dir` and `--tmp-dir`; they exist only for testing without setuid. It also manages the backup slots (`pristine`, `latest`, `hour`, `day`, `week`, `month`).
- **`ab-api`** (`spk/cmd/ab-api`, Go without cgo) runs as CGI, so one process per request. Actions are selected with `?action=…`. Authentication is checked through DSM's `login.cgi`. Writes to the system DB go through the helper.
- **`spk/internal/sysdb`** is not imported by `ab-api`, despite its package comment. Changes to write behaviour belong in the C helper.
- **`autoban-scheduler.sh`** is an endless loop started by `start-stop-status`. It reads the interval and on/off switch from `app.db`; the DSM Task Scheduler is not involved.
- **`autoban-guard.sh`** (DSM only, not in the SRM package) runs `ab-helper nginx-check` every minute while the nginx protection is on. The scheduler starts it and restarts it if it dies. Its state is in the table `state` of `app.db` (`nginx_*`). When in doubt it removes the rules: nobody may lose access to the device.
- **`autoban-counter.sh`** runs `ab-helper count-hits` while `hits_state` in the table `state` is `on`. The helper listens passively for new TCP connections from blocked addresses, drops root after reading the list and ends when the list changes. Sums of the current hour are only in `/run/autoban.hits`, older ones in the table `hits`. Never store IP addresses. On SRM `ab-api` is not root, so only the scheduler starts and ends it there, and the UI shows one sum for all ports.
- **`spk/update_blocklist.sh`** detects package mode from its path or from `AUTOBAN_ROOT`. Flow: backup, download, comparison with the current entries, optional GeoIP filter, then delete/renew/insert in one transaction (`apply-batch`). If the download fails, the existing entries stay unchanged.
- **UI** (`spk/APP/ui`): `autoban.js` is only the DSM window with an iframe; the actual UI is `index.html` and `app.js`, with no build step. Four tabs: overview, settings, website protection (on SRM only the counter) and system.

## What has to change together

- **Import logic:** keep `update_blocklist.sh` and `spk/update_blocklist.sh` in step, including the embedded GeoIP Python code. Each has its own version history in its header.
- **New setting:** `spk/internal/appdb/schema.sql`, its copy in `init_app_db()` and the loading in `load_package_config()` in `spk/update_blocklist.sh`, `settingKeys` and `checkSetting` in `spk/cmd/ab-api/settings.go`, plus the UI and language files. Also document it in `docs/guide/settings.md` and `docs/de/guide/settings.md`.
- **blocklist.de types:** the list of known types is repeated in `spk/update_blocklist.sh` (`normalize_types`, `resolve_source`), `spk/cmd/ab-api/settings.go` and `spk/APP/ui/app.js`. The standalone script only names them in a comment and does not check them. `blocklist_typ` holds a comma-separated selection; `all` can only be combined with `strongips`.
- **UI texts:** `spk/APP/ui/lang/lang_*.json` (UI) and `spk/APP/ui/texts/*/strings` (DSM app name and notifications) in all 20 languages. Write "DSM" in `lang_*.json`; on SRM, `ab-api` replaces the word at runtime. The SRM uninstall wizard has its own texts in `spk/PKG_SRM/WIZARD_UIFILES`.
- **News dialog:** `newsVersion` in `spk/cmd/ab-api/news.go` and the value of `news_seen` in `spk/PKG/scripts/postinst` must be equal (a Go test checks it). Raise both only when a release has features worth introducing, and adapt the texts `lang_news_*`.
- **Pictures of the UI:** `docs/public/img/*-de.png` and `*-en.png` show tabs, tiles and buttons. Renew them when the layout changes. `docs/guide/` and `docs/help/` name the tab where each function is found.
- **Package scripts:** `spk/PKG/` covers DSM 6 and 7, `spk/PKG_SRM/` is a separate variant for SRM. Apply shared changes to both.
- **Icon:** `generate_icons.sh` renders `images/AutoBan.svg` for the UI and `spk/PKG` only. The icons in `spk/PKG_SRM` are tracked and must be copied by hand.
- **Release:** version in both `INFO` files, `spk/CHANGELOG` (current version only) and `spk/CHANGELOG_HISTORY`. The build sets the version and `beta` only in the packed `INFO`; a manual `beta="yes"` in the source is overwritten. Beta builds need their own version number, because the UI asks once per version whether AutoBan works, and only in betas.

`spk/APP/bin/update_blocklist.sh`, `spk/APP/share/*`, the binaries and the icons in `spk/APP/ui/images` and `spk/PKG` are build copies. Always change the source.

## Target system constraints

- **DSM 6** has SQLite 3.10: no UPSERT (`ON CONFLICT DO UPDATE`), use `INSERT OR REPLACE` instead. Data lives in `etc`; `var` is a link created by the helper.
- **SRM 1.x** has no `/bin/bash` and an old BusyBox (missing `comm`, `mktemp` and `readlink -f`, among others). The SRM package bundles a static bash and adjusts the shebangs when packing. The BusyBox `tr` does not know character classes: `tr -d '[:space:]'` deletes the letters of the class name. Use bash expansion (`${x//[[:space:]]/}`, `${x,,}`) in `spk/update_blocklist.sh`. Install scripts run as root there but `ab-api` does not, so the permissions on `app.db` are looser there.
- **Go 1.26.3 or later:** earlier 1.26 releases crash on ARM with kernel 3.2 (e.g. DS214+). The build checks this.
- **ARMv7 without NEON:** do not simplify the `-mcpu` value in `spk/helper/build.sh`, or Armada XP fails with "Illegal instruction".
- **SPK archives** must be ustar without macOS metadata, otherwise DSM reports an invalid file format.
- **Telemetry** is on for new installations only. An upgrade must not turn it on (which is why `telemetry_enabled` is deliberately absent from `schema.sql`).
