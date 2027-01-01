# Installation and updates

## Requirements

- a Synology NAS with DSM 6 or DSM 7, or a Synology router with SRM 1.2 or later
- an administrator account
- for a router: a USB drive that stays connected ([why?](/guide/settings#router))

## Install

1. [Download](/download) the file for your system.
2. Open Package Center and click **Manual Install**.
3. Select the SPK file and follow the wizard. DSM points out that the package does not come from Synology. Confirm the notice.
4. Open AutoBan from the main menu.

If DSM 6 or SRM refuses the package because of its publisher, allow packages from **any publisher** under **Settings → General** in Package Center.

## The first run

The schedule is already on after installation. If you don't want to wait, click **Run once** on the **Overview** tab. The first run takes longer than later ones, because the whole list is new.

The **Overview** tab shows the result, with details under **System → Runs**. You can see the imported addresses in DSM as well: **Control Panel → Security → Protection → Allow/Block List** (in DSM 6 under **Security → Account**).

::: tip Keep auto block on
Leave **Enable auto block** turned on in the same place in DSM. AutoBan covers known attackers, and DSM's own block covers those who are not on any list yet.
:::

## Allow your own address {#allow-your-address}

Before you rely on block lists, add your home network to the allow list in DSM. AutoBan does not change allowed addresses.

## Switching from the script

If you used `update_blocklist.sh` in Task Scheduler until now, disable or delete that task after installing the package. AutoBan shows a notice if it finds an active task.

## Update

Install the new SPK file over the existing version, or update in Package Center using the [package source](/download#package-source). Your settings and history are kept.

## From DSM 6 to DSM 7 {#dsm-7}

After the DSM upgrade the package for DSM 6 stays stopped. [Download](/download) the file for DSM 7 and install it over the old package. Do not uninstall the old one first, because that deletes your settings, history and backups.

## Uninstall

Remove AutoBan in Package Center. On a NAS, this also deletes the settings, history and backups. On a router, you choose whether to keep them.

Addresses already imported stay in DSM's block list until they expire. To remove them at once, click **Clear block list** on AutoBan's **System** tab before uninstalling. This deletes all blocked addresses, including those you or DSM added.
