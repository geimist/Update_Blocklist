# FAQ and troubleshooting

## General

### DSM already has auto block. Why do I need AutoBan?

DSM blocks an address only after several failed attempts on your device. AutoBan adds addresses that have already attacked others. The two complement each other, so leave both on.

### Do I need AutoBan if my NAS cannot be reached from the internet?

Hardly. If you have not opened any ports and only connect through a VPN, external attackers don't get to your device in the first place.

### Does AutoBan slow down my NAS?

A run usually takes a few seconds with the default list. The first run and very large lists take longer. You can see the duration of each run under **System → Runs**.

### What does AutoBan cost?

Nothing.

### Can I use it on a router?

Yes, on Synology routers with SRM 1.2 or later. Please read the [recommendations for SRM](/guide/settings#router).

## Blocked by mistake

### I have locked myself out

Try to connect from another address, for example using your phone's mobile data or from your home network. Then open **Control Panel → Security → Protection → Allow/Block List** in DSM, remove your address from the block list and add it to the allow list.

If you can reach DSM but no longer your websites, see [this section](/guide/web-protection#locked-out).

### Someone else can no longer get in

Look for their address in DSM's block list and add it to the allow list. AutoBan does not change allowed addresses. Those affected can also request removal from the operator of the list, for example at [blocklist.de](https://www.blocklist.de/en/delist.html).

### How do I undo everything?

Restore the **Original state** under **System → System database backups** in AutoBan. It dates from before the first import. Click **Stop schedule** on the **Overview** tab first, or the next run will import the list again.

## Problems

### No addresses are imported

1. Check whether AutoBan shows **Schedule running** at the top right.
2. Click **Run once** on the **Overview** tab, then open the log on the **System** tab.
3. `source not loaded` means the list could not be downloaded. Open the list URL in your browser and check your NAS's internet connection.
4. If you use GeoIP, set it to `off` as a test.

### An additional list is not imported

Check in the log whether the source was loaded. If it was, look at the list itself: AutoBan imports individual addresses only and [skips ranges](/guide/lists#add-a-list).

### The GeoIP filter has no effect

If the log says `GeoIP unavailable, filter off`, the system's country data or Python is missing. AutoBan then imports the entire list. Addresses imported before you turned on the filter also remain until they expire.

### A blocked address can still open my website

DSM does not apply the block list to Web Station and the reverse proxy. Turn on the [protection for websites](/guide/web-protection) in AutoBan. It does not cover containers that you open on their own port.

### The protection for websites is limited or off

AutoBan shows the reason at the very top. **Limited** means that the list is too long for your device, or that the NAS was very busy. AutoBan tries all addresses again by itself. If AutoBan has **turned off** the protection completely, fix the cause and turn it on again. In both cases, DSM's block list keeps working as before.

### AutoBan does not open after an update

Reload DSM in your browser. If that does not help, restart the NAS once.

### DSM reports an invalid file format

You probably downloaded the file for another system. DSM 6, DSM 7 and SRM each need [their own file](/download).

### Still stuck?

Under **System → Help** in AutoBan, click **Download support data**. Then describe the problem in an [issue on GitHub](https://github.com/geimist/AutoBan/issues). The ZIP file contains your block list and logs. Look through it before you post anything from it publicly.
