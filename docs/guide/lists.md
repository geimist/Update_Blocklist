# Choosing block lists

AutoBan starts with the list from [blocklist.de](https://www.blocklist.de/en/index.html). That is a good basis for most people. If you want more, add other lists.

## Tried and tested lists

| List | Contents | Size | Updated |
|---|---|---|---|
| **blocklist.de** (default) | Attacks on SSH, mail, web and other services, reported by participating servers | about 25,000 | every 30 minutes |
| **GreenSnow** | Attacks of various kinds, except spam | about 2,300 | every 30 minutes |
| **AbuseIPDB, 1 day** | Addresses with a very high abuse score, reported in the last day | about 99,000 | daily |
| **AbuseIPDB, 30 days** | The same, reported in the last 30 days | about 198,000 | daily |

Sizes as of December 27, 2026. They change constantly.

The last three are provided by the [FireHOL project](https://iplists.firehol.org/), which collects many public block lists:

GreenSnow:

```text
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/greensnow.ipset
```

AbuseIPDB, 1 day:

```text
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/abuseipdb_1d.ipset
```

AbuseIPDB, 30 days:

```text
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/abuseipdb_30d.ipset
```

## Add a list {#add-a-list}

1. In AutoBan, open **Settings → Advanced**.
2. Enter the URL under **Additional sources**, one per line.
3. Click **Save**, then **Run once** on the **Overview** tab.

blocklist.de stays active as the main list. Duplicate addresses are imported only once. If an additional source cannot be reached, AutoBan skips it and imports the others.

::: warning Individual addresses only
AutoBan imports individual IP addresses. It skips ranges such as `192.0.2.0/24`. On FireHOL, choose lists ending in `.ipset`. Lists ending in `.netset` consist largely of ranges and are therefore usually unsuitable.
:::

More lists don't automatically mean more security. Every list can contain addresses blocked by mistake, and long lists take more time to process.

## Keeping large lists small {#keep-it-small}

A list with almost 200,000 addresses becomes much shorter if you combine it with your Synology's firewall. The firewall keeps entire countries out, so the block list only has to cover the countries you allow.

<FilterRoute />

### 1. Set up the firewall

**On a NAS (DSM):** Open **Control Panel → Security → Firewall**, turn on the firewall and click **Edit Rules**. Create the rules in this order:

1. **Allow your local network:** under **Source IP**, choose **Specific IP** and enter your home network, for example `192.168.1.0` with subnet mask `255.255.255.0`. Without this rule you may lock yourself out.
2. **Allow countries:** under **Source IP**, choose **Location** and select the countries you need. Often your own is enough.
3. **Deny everything else:** add a rule at the end that denies all ports for all source addresses.

DSM checks the rules from top to bottom, and the first match counts.

**On a router (SRM):** Open **Network Center → Security → Firewall** and use **Create** to add two rules in this order:

1. **Allow countries:** as the source, choose **Region** under **IP Address** and select the countries you need.
2. **Deny everything else from the internet:** as the source, choose **Internet** under **Network Interface**. This does not affect your home network.

Please also see the other [recommendations for routers](/guide/settings#router).

### 2. Set the filter in AutoBan

1. Under **Settings → Advanced**, set **GeoIP** to `blockonly`.
2. Under **Countries**, enter the same countries as in the firewall, for example `DE` for Germany. You can find the codes in the [ISO country list](https://en.wikipedia.org/wiki/ISO_3166-1_alpha-2#Officially_assigned_code_elements).
3. Click **Save**, then **Run once** on the **Overview** tab.

AutoBan now imports only listed addresses from these countries.

::: danger Only together with the firewall
With `blockonly`, listed addresses from all other countries are not blocked. The firewall must therefore keep those countries out. If you allow another country there, add it in AutoBan as well.
:::

### 3. Check the result

Open the log on AutoBan's **System** tab. After the run, it should contain a line such as `GeoIP kept 1200, skipped 180000`. If it says `GeoIP unavailable, filter off`, the filter could not be used and AutoBan imported the entire list.

Addresses imported earlier disappear when they expire. If you want a small list right away, click **Clear block list** on the **System** tab and then **Run once** on the **Overview** tab. This also deletes blocks that you or DSM added.

### Good to know

- **Traveling:** Allow your destination in the firewall before you leave, or connect through a VPN to your home network.
- **Let's Encrypt:** Certificates are checked from various countries over port 80. If renewal fails, allow port 80 for all countries while it runs.
- **Protection for websites:** A short list also keeps your web server fast. With very long lists, the [protection for websites](/guide/web-protection#limit) uses only some of the addresses on slow devices.
- **No complete protection:** Attackers can use addresses in your own country. That is exactly where the block list helps.
