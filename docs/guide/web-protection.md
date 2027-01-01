# Protecting websites

DSM does not apply its block list to Web Station and the reverse proxy. Blocked addresses can still reach websites and containers there. AutoBan can close this gap if you want: blocked addresses then get nothing but an error page (403).

This applies to all Web Station pages, whether they are served by nginx or Apache. Allowing an address in an `.htaccess` file does not lift the block.

The protection is off by default. It is available for NAS devices with DSM 6 and 7, not for routers with SRM.

![The protection is active](/img/protect-en.png)

## Turning it on {#turn-on}

1. If you have a fixed address of your own, [add it to the allow list](/guide/installation#allow-your-address) in DSM.
2. In AutoBan, open the **Website protection** tab and click **Turn on** under **Protection for Web Station and the reverse proxy**. AutoBan first tests the rules separately from the running web server.
3. Check that everything works as usual:
   - **At home:** Open your websites and containers through their domain.
   - **From outside:** Open them on your phone as well, with Wi-Fi turned off. Only this shows whether they can be reached from the internet, because your home network is always allowed.
   - **Through a service in front:** If you use Cloudflare, for example, open those addresses too.
4. Click **Everything works** within 5 minutes. Without your confirmation, AutoBan turns the protection off again. If you see an error page, click **Turn off**.

![AutoBan waits for your confirmation and lists what to check](/img/confirm-en.png)

You don't have to check whether blocked addresses are really rejected. AutoBan tests that itself.

You only confirm when turning it on, not after a restart or when lists change.

## How the protection behaves {#behavior}

**Direct access to DSM stays open.** The rules do not apply to the DSM port. DSM itself checks the block list there, as before. If you open DSM through your own reverse proxy entry, the block list applies on that path too.

**Local networks and allowed addresses always get through.** Private networks, your own IPv6 network and DSM's allow list take precedence over every block.

**When in doubt, no protection.** Every minute, AutoBan checks that DSM and the websites answer correctly. If something is wrong, it removes the rules rather than locking you out.

| What happens | When the protection reacts |
|---|---|
| You unblock or allow an address in DSM | after about one minute |
| New blocks are added | after about 15 minutes at the latest |
| The NAS restarts | The rules only return once DSM has been reachable for 5 minutes. |
| You turn off auto block in DSM | The protection pauses after about one minute and returns by itself when you turn auto block back on. |
| DSM does not answer | AutoBan removes the rules. They return by themselves as soon as DSM answers again. |
| The self-test fails | AutoBan turns the protection off and notifies you through DSM. |

If the protection is missing or limited, AutoBan says so at the very top. If this lasts longer than two hours, you also receive a DSM notification.

## Large lists {#limit}

The web server goes through all rules for every request. How many it can take depends on the device. AutoBan measures this and allows at most 1 millisecond of extra time per request and at most 500,000 rules. The bar on the **Website protection** tab shows how much of that is in use.

1. First, AutoBan combines neighboring addresses into networks. No block is lost in the process, and no additional address is blocked.
2. If that is not enough, it uses only some of the addresses for the web server. Addresses that DSM has blocked itself come first, followed by large networks.
3. After about an hour, AutoBan tries all addresses again. Often the NAS was just busy.

**DSM's block list always stays complete.** Only the rules for the web server are shortened. If the protection stays limited, [keep the list smaller](/guide/lists#keep-it-small).

## What stays unprotected {#gaps}

| Access | Why | What you can do |
|---|---|---|
| Containers on their own port | The request bypasses the reverse proxy. | Create a reverse proxy entry, and don't forward the container's port on your router. |
| Third-party packages on their own port | Many of them don't check DSM's block list. | Connect through a VPN, or use the reverse proxy if the package supports it. |
| Entries with an access control profile | The profile replaces AutoBan's rules. | In the profile, allow only addresses you know, and deny all others at the end: `0.0.0.0/0`, and `::/0` for IPv6. Without these last rules, the profile blocks no one. |
| QuickConnect relay | Your NAS does not see the real address. | Turn off DSM access through QuickConnect if you don't need it. |
| A proxy or CDN on another device | Your NAS often sees only the proxy's address. | Block attackers on the proxy. |

::: warning Firewall and Docker
Docker creates its own firewall rules. According to [Docker](https://docs.docker.com/engine/network/packet-filtering-firewalls/), published ports can therefore stay reachable although another firewall rule blocks them. For containers, don't rely on DSM's firewall alone.
:::

## You can no longer open your websites {#locked-out}

1. Open DSM through the DSM port, for example `https://192.168.1.10:5001`. When you are away from home, a VPN helps.
2. Turn the protection off in AutoBan, or unblock your address in DSM.
3. If that is not possible, restart the NAS. After that, the rules do not apply for at least 5 minutes, which gives you time to turn the protection off.

## Counting connection attempts {#attempts}

AutoBan can count how often blocked addresses try to connect to your NAS. This works without the protection too, and shows you whether it is worth it for you. Turn on counting on the **Website protection** tab under **Connection attempts from blocked addresses**. You then find the chart on the **Overview** tab when you switch it to **Connection attempts**.

![Chart of the connection attempts](/img/hits-en.png)

- **Websites, rejected:** The protection prevented the access.
- **Websites, unprotected:** No rule applied to the address at that moment. Either the protection was off, the NAS had been restarted only a few minutes before, the address is new on the list (up to 15 minutes), or it was among those left out. With the protection on, this number should stay small.
- **Other ports:** everything else, even if no service is running there. The services of DSM, such as sign-in, SSH or SMB, reject blocked addresses themselves. Containers and most third-party packages are not protected if they open their own port. The counter does not tell these apart. [Where the block list applies](/security#coverage) If you open DSM through its own domain on port 80 or 443, that access counts as websites, because they share the port.

AutoBan counts every new connection, not every page. It only stores totals per hour and no IP addresses. Access through the QuickConnect relay or an upstream proxy is missing.

**On routers with SRM**, the counter is on the **Connection attempts** tab. There is only one sum for all ports. It contains every attempt that reaches the router, also on forwarded ports and on ports without a service. After you turn it on or off, it takes up to half a minute until the router reacts.

## For the curious {#technical-details}

::: details Technical details
- AutoBan places the files `http.autoban.conf` and `dsm.autoban.conf` in `/usr/local/etc/nginx/conf.d`. The second one exempts the DSM interface.
- The rules themselves are in `/run/autoban/list.conf`, which is in memory. The web server therefore always starts without them after a restart, even if AutoBan no longer starts.
- Every new list first runs in a separate, short-lived nginx. There AutoBan checks the syntax, the effect and the extra time.
- The only source is DSM's block list. AutoBan only reads it for this.
- When you stop or uninstall the package, AutoBan removes all rules.
- Rejected requests are logged in `/var/log/nginx/error.log`. Entries with the address `192.0.2.1` come from AutoBan's own self-test. It runs after changes and otherwise once an hour.
:::
