# What AutoBan protects

AutoBan blocks IP addresses that have already been noticed attacking elsewhere. This page explains what that achieves and where it ends.

## What it does for you

**Fewer attempts to guess passwords.** Listed addresses are blocked before they reach the sign-in. This also helps against botnets that make only a few attempts per address and therefore stay below DSM's own limit.

**Less attack surface for known attackers.** Those who search the internet for vulnerable devices often show up on block lists quickly. If their address is blocked, they can no longer try out a newly discovered vulnerability on the protected services from there.

**Quieter logs.** With fewer automated attempts, unusual events stand out more.

DSM applies its block list to services that support auto block. These include DSM sign-in, SSH, FTP, SMB, WebDAV, rsync, VPN and Synology's mobile apps. For other applications, such as those running in containers, check separately whether they are covered.

## What it doesn't do

- **It doesn't fix vulnerabilities.** Only updates do that.
- **It doesn't recognize new attackers.** An address has to attract attention somewhere before it appears on a list.
- **It can be wrong.** An address may be on a list although its current user has done nothing. You can allow trusted addresses in DSM.
- **It doesn't work over the QuickConnect relay.** On that path, your device does not see the visitor's real address. The same goes for DSM's firewall. If you don't need DSM through QuickConnect, turn off DSM access in the advanced QuickConnect settings. Mobile apps, Drive and file sharing remain available.
- **Behind a reverse proxy,** DSM may see only the proxy's address. Block attackers on the proxy in that case.

## What else you should do

1. **Install updates promptly,** for DSM as well as for packages.
2. **Turn on two-factor authentication,** at least for all administrator accounts.
3. **Use strong, unique passwords** and disable the default `admin` account.
4. **Expose as little as possible.** A service that cannot be reached from the internet cannot be attacked from there. A VPN is usually the better choice for remote access.
5. **Don't forward standard ports to the outside** if the application allows it. Ports such as 22 for SSH, or 5000 and 5001 for DSM, are scanned automatically all the time. A different external port keeps many of these attempts away, but does not replace any of the other measures.
6. **Use subdomains or aliases instead of individual port forwards.** Set them up under **Control Panel → Login Portal** (**Application Portal** in DSM 6). Several applications can then be reached through a single HTTPS port, so you don't have to open one for each of them. If possible, use a wildcard certificate for this, because the names in individual certificates are publicly visible.
7. **Set up the firewall** and [allow only the countries you need](/guide/lists#keep-it-small).
8. **Leave auto block turned on in DSM.**
9. **Back up your data,** with at least one copy an attacker cannot reach.

## Statistics that help development {#statistics}

Once a month, AutoBan reports which model it runs on, and with which DSM and AutoBan version. This directs the work to the devices and versions that are really in use. Blocked addresses, logs, credentials and files stay on your device. A random identifier makes sure that each installation is counted only once.

::: details What is sent
- device model
- DSM version and build
- AutoBan version
- processor architecture
- random identifier of the installation
- your answer to the question whether AutoBan works, if you gave one
:::
