![Badge](https://hitscounter.dev/api/hit?url=https%3A%2F%2Fgithub.com%2Fgeimist%2FUpdate_Blocklist&label=Visitors&icon=github&color=%23ffc107&message=&style=flat&tz=Europe%2FBerlin)

# AutoBan

AutoBan automatically imports IP block lists into the block list of your Synology NAS (DSM 6 and DSM 7) or Synology router (SRM). By default it uses the list from [blocklist.de](https://www.blocklist.de/en/index.html), which contains addresses that have recently attacked other servers.

**Website and documentation:** [English](https://geimist.github.io/AutoBan/) | [Deutsch](https://geimist.github.io/AutoBan/de/)

<img width="825" alt="AutoBan overview" src="docs/public/img/overview-en.png" />

## Features

- Web interface with its own schedule, run history and log
- Selectable blocklist.de types and [additional block lists](https://geimist.github.io/AutoBan/guide/lists)
- Imported addresses expire after a set number of days, or stay blocked permanently
- Optional GeoIP filter and IPv6 import
- Backups of the system block list that you can restore in the interface
- DSM notification after repeated failures

## Installation

1. Download the file for your system from the [latest release](https://github.com/geimist/AutoBan/releases/latest):

   | System | File |
   |---|---|
   | DSM 7 | `AutoBan_DSM7_<version>.spk` |
   | DSM 6 | `AutoBan_DSM6_<version>.spk` |
   | SRM 1.2 or later | `AutoBan_SRM_<version>.spk` |

2. Install it in Package Center using **Manual Install**.

The [installation guide](https://geimist.github.io/AutoBan/guide/installation) covers each step, updates and uninstalling. You can also [add a package source](https://geimist.github.io/AutoBan/download#package-source) to get updates in Package Center. For a router, please read the [notes for SRM](https://geimist.github.io/AutoBan/guide/settings#router) first.

## Standalone script

[`update_blocklist.sh`](update_blocklist.sh) works on a NAS without the package. It imports the lists from blocklist.de only and has no interface.

1. Copy the script to your NAS and adjust the variables at the top.
2. Run it regularly as `root` in the DSM Task Scheduler.

If you switch to the package, disable or delete this task.

The script is based on work by Ruedi61 and AndiHeitzer in the German Synology forum: [original thread](https://www.synology-forum.de/threads/freigabe-blockierliste-automatisch-updaten.103687), [step-by-step guide](https://www.synology-forum.de/threads/staendige-anmeldeversuche-am-dsm.122250/post-1015901) (both in German).

## Building the packages

You need Go 1.26.3 or later, [Zig](https://ziglang.org/) and either `rsvg-convert` or ImageMagick.

```sh
spk/build_spk.sh <version> --dsm7
SKIP_BINARIES=1 spk/build_spk.sh <version> --dsm6   # reuses the binaries from the first build
spk/build_spk_srm.sh <version>
```

The SPK files are written to the root of the repository. The package source is in [`spk/`](spk/), the website in [`docs/`](docs/).

## Help

See the [FAQ](https://geimist.github.io/AutoBan/help/faq), or [open an issue](https://github.com/geimist/AutoBan/issues).
