# Settings

The default settings suit most NAS devices. This page shows where to find things and what you can adjust.

## Layout {#overview}

![The overview in AutoBan](/img/overview-en.png)

| Tab | Content |
|---|---|
| **Overview** | The current state at a glance and the history as a chart. This is where you start a single run and turn the schedule on or off. |
| **Settings** | Lists, interval, filters and notifications. |
| **Website protection** | Protection for Web Station and the reverse proxy, and the counter for connection attempts. On routers with SRM this tab is called **Connection attempts** and only contains the counter. |
| **System** | Runs, backups, help and log. |

## Basics

You find these on the **Settings** tab. The **i** next to each setting shows a short explanation. Changes only take effect when you click **Save**.

![AutoBan settings with the Advanced section open](/img/advanced-en.png)

| Setting | Default | Meaning |
|---|---|---|
| **Schedule enabled** | on | Imports the lists automatically. When off, AutoBan only runs when you click **Run once**. You can also turn it on and off on the **Overview** tab. |
| **Interval** | 30 minutes | Time between two imports, from 5 minutes to 24 hours. blocklist.de updates its list every 30 minutes, so shorter intervals rarely help. |
| **Remove IP after days** | 7 | Imported addresses expire after this time. If an address is still on the list then, it is renewed. `0` blocks permanently. |
| **blocklist.de type** | all | The full list, or just certain kinds of attack, such as `ssh` and `mail`. You can select several types. `all` already contains the other lists, only `strongips` adds more addresses. |
| **List URL** | blocklist.de | Address of the main list. AutoBan fills it in to match the type. Your own address replaces the selected types. |
| **Import IPv6** | off | Also imports IPv6 addresses. Turn it on if your device can be reached from the internet over IPv6. |

::: warning Permanent blocks
IP addresses change hands. An address used for an attack today may belong to someone else next week. That is why we recommend an expiry time.

Addresses imported with `0` never expire, not even if you change the value later. AutoBan cannot tell them from blocks that you or DSM added, so it leaves them alone. To get rid of them, first change the value and save. Then click **Clear block list** on the **System** tab and **Run once** on the **Overview** tab. This also deletes blocks that you or DSM added.
:::

## Advanced

| Setting | Default | Meaning |
|---|---|---|
| **Additional sources** | none | More lists, one URL per line. See [Choosing block lists](/guide/lists). |
| **GeoIP** and **Countries** | off | Imports only addresses from certain countries, or leaves certain countries out. [Find country codes](#geoip) |
| **Download attempts** | 5 | How often the main list is requested before a run counts as failed. |
| **Failures until notification** | 3 | You receive a DSM notification after this many failures in a row. |
| **Successes until all-clear** | 6 | The all-clear follows after this many successful runs. |
| **Notification language** | Auto | Uses the notification language of your system. |
| **List** | Block list | Leave this on **Block list**. **Allow list** would mark all imported addresses as allowed. |
| **Send anonymous usage statistics** | on for new installations | Shows which devices and versions AutoBan is used on. [More](/security#statistics) |

### GeoIP {#geoip}

- `off` imports all addresses.
- `blockonly` keeps only addresses from the countries you enter.
- `blockother` leaves out addresses from the countries you enter and keeps all others.

Enter countries as two-letter codes separated by commas, for example `DE,AT,CH`. You can find all codes in the [ISO country list](https://en.wikipedia.org/wiki/ISO_3166-1_alpha-2#Officially_assigned_code_elements). Some differ from what you might expect: the United Kingdom, for example, is `GB`, not `UK`. `blockonly` makes sense together with the firewall. [Keeping large lists small](/guide/lists#keep-it-small) shows how.

## Runs {#runs}

The chart on the **Overview** tab shows the total number of blocked addresses, the size of the list and the additions for each day. The individual runs of today and yesterday are on the **System** tab. AutoBan combines older ones into daily values.

![The System tab with runs, backups, help and log](/img/system-en.png)

## Protecting websites {#web-protection}

Only on NAS devices with DSM 6 and 7: On the **Website protection** tab, you can also apply the block list to your websites and to containers behind the reverse proxy. **Connection attempts from blocked addresses** can count how often blocked addresses try to reach you. Both are off by default. [How it works](/guide/web-protection)

## Backups {#backups}

Before each import, AutoBan backs up the block list. Backups from different points in time are available, from the original state before the first import to the last hour. Select one on the **System** tab and click **Restore**. This replaces the current block list.

**Clear block list** deletes all blocked addresses, including those you or DSM added. Allowed addresses are kept.

## AutoBan on a router (SRM) {#router}

A router's internal storage should not be written to more often than necessary. We therefore recommend the following on SRM:

- **Interval:** Keep the default of 30 minutes, or choose a longer interval.
- **USB drive:** Connect a USB drive before installing, and leave it connected. Since version 1.2.4, AutoBan stores its database, backups and logs there. If no drive is connected, AutoBan uses the internal storage and switches the next time it starts with a drive.
- **Firewall and GeoIP:** In the firewall, block all access from the internet and allow only the countries you really need. Then set **GeoIP** in AutoBan to `blockonly` and enter the [codes](#geoip) of the same countries. The firewall takes care of all the others, the block list stays small, and less is written. Without these firewall rules, leave GeoIP on `off`, the default.
- **Block lists:** With this combination and a USB drive, larger lists such as AbuseIPDB work well too. Only addresses from the countries you allow end up in the block list.

[Keeping large lists small](/guide/lists#keep-it-small) lists the steps for NAS and router.
