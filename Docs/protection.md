# Protection: decide who may connect

Open **Firewall > Protection**. There are four features, and each has its own switch. All are off until you turn them on.

| | What it does |
| --- | --- |
| **Ask before connecting** | A program that is new on this PC cannot use the internet until you allow it. |
| **Websites** | Blocks websites, ads and trackers in all programs. |
| **Blocked countries** | Blocks all connections to and from the countries you choose. |
| **VPN guard** | Uses the internet only through your VPN. When the VPN drops, the internet is blocked. |

## Get back online

If something does not connect any more, try these in order:

1. Turn the feature off again with its switch.
2. Choose **Clear all rules** on the **Firewall** page, or **Panic: Remove all Nettle rules** in the menu of the tray icon. This turns off everything here and keeps their settings. It also removes your blocks and speed limits.
3. If Nettle does not open, run this in PowerShell as administrator:

   ```powershell
   & "C:\Program Files\Nettle\nettle-service.exe" panic
   ```

4. Or stop the service. All blocks of Protection end with it, but they come back when it starts again:

   ```powershell
   Stop-Service Nettle
   ```

Uninstalling Nettle also removes them.

## Ask before connecting

When you turn this on, all programs that Nettle has already seen on this PC stay allowed. Only programs that come later are asked about. When a new program tries to connect, that try is blocked and a small window asks you.

- **Allow** lets the program connect from now on. If it does not connect by itself, try again in the program.
- **Block** keeps it blocked.
- **Until restart** makes your answer end when the PC restarts. Then Nettle asks again.
- Closing the window decides nothing. The program stays blocked and waits on the **Protection** page. A question never turns into an allow by itself.

Look at the path and the publisher before you allow something. The name is chosen by whoever made the program, so it proves nothing. A publisher is shown only if the signature of the file is valid. "Publisher unknown" is common for small and free programs. It does not mean that a program is bad, only that nobody vouches for it.

Under **Programs with an answer** you can change an answer, or let Nettle ask again. If you turned desktop notifications off in Settings, new questions show only on the page.

**Good to know**

- It covers outgoing connections only. Incoming ones are the business of Windows Firewall. Your local network is not blocked.
- Some parts of Windows are never asked about, because Windows does not work without them: the system itself, `svchost.exe` (updates, names, time), sign-in, Windows Update and Microsoft Defender. Tools that run commands for others, such as PowerShell and curl, are asked about like any other program.
- An answer belongs to the path of a program. If an update puts it in a new folder with another version number, a block stays, and an allow stays only if the new file has the same verified publisher or lies where only administrators can write. Otherwise Nettle asks again. The first try after such an update can fail once. If another file takes the place of an allowed program, Nettle may not notice.
- An allowed program can be used by another one to connect, for example a browser. This is not a replacement for an antivirus.
- Programs that connect while this is off count as known when you turn it on again.
- At most 100 programs wait at the same time. Others stay blocked, and Nettle asks when there is room.

## Websites

Type a name or paste a link, and choose **Block**. You can paste many at once, with spaces, commas or lines between them. Nettle takes the name of the website from each link and tells you what it could not use.

- **A website includes everything in front of its name.** `youtube.com` also blocks `www.youtube.com` and `m.youtube.com`. It is not possible to block a single page.
- **Allow** is for exceptions. It wins over the block lists. Between your own entries, the longer name wins: you can block `example.com` and allow `news.example.com`.
- **Check** tells whether a website is blocked, and by what.
- **On a schedule:** make a rule under **Limits & schedules** and choose **Websites**, for example to block a video website from 22:00 to 07:00. Such a rule works even if the switch of **Websites** is off, and it also blocks a website with the same name that you allowed.

You can have up to 500 blocked and 500 allowed websites. Names in other alphabets are shown in the form that computers use, which starts with `xn--`.

If a page still opens after you blocked it, restart the browser. Connections that are already open go on.

### Block lists

| List | Made by | Downloaded from |
| --- | --- | --- |
| Ads and trackers | [HaGeZi](https://github.com/hagezi/dns-blocklists), GPL-3.0 | `cdn.jsdelivr.net` |
| Ads and trackers, strict (may break some pages) | [HaGeZi](https://github.com/hagezi/dns-blocklists), GPL-3.0 | `cdn.jsdelivr.net` |
| Malware and scams | [HaGeZi](https://github.com/hagezi/dns-blocklists), GPL-3.0 | `cdn.jsdelivr.net` |
| Ads and trackers, by AdGuard | [AdGuard](https://github.com/AdguardTeam/AdGuardSDNSFilter), GPL-3.0 | `adguardteam.github.io` |

Nettle does not contain these lists. When you turn one on, your PC downloads it, and then asks once a day for a new version. The server sees the internet address of your PC, as with any website, but not which websites you open. If a download fails, Nettle goes on with the last copy.

To begin, **Ads and trackers** and **Malware and scams** are a good choice. The strict list blocks more, and more often something you need.

**If a page or an app stopped working,** try it again and look at **Blocked just now**. It shows the last names that were blocked, and why. Choose **Allow** next to the one that belongs to it, then load the page again. This list is kept only in memory.

### What it cannot do

- **Some ads stay.** Nettle sees the name of a server, not the page. Ads that come from the same address as the content cannot be blocked this way, such as those on YouTube, on Facebook and in search results. An empty space can stay where an ad was. A browser extension such as uBlock Origin sees the page and removes more. Both work well together.
- **Browsers with their own encrypted DNS** do not ask Windows for names. Nettle then recognises a website only when the browser connects to it, and some websites hide their name there. Turn on **Block encrypted DNS in browsers** to stop the best-known services for this. Others still work.
- **If Windows itself uses encrypted DNS** for its network adapters, **Block encrypted DNS in browsers** has no effect, because without encrypted DNS no website would open. The page tells you so.
- **A VPN or proxy** can hide the names of websites from Nettle.
- **Malware lists** know only what someone reported. They do not replace an antivirus.
- Nettle's own downloads and remote control are never blocked. The names of the servers for these downloads can still be looked up by all programs.

## Blocked countries

Choose the countries to block, or **Allow only these countries** to block all others. **Not blocked for** lists programs that may still connect to every country. "Blocked today" shows what was stopped.

> [!WARNING]
> Blocking many countries breaks many websites and apps. A website in your own country often uses servers abroad, and many services run in the United States. Nettle tells you this before it turns on.

**Good to know**

- Nettle needs its country data for this. If it is missing, turn on **Automatic monthly GeoIP database updates** in **Settings > Privacy & GeoIP**. Nothing is downloaded without that setting.
- The country of an address comes from the free DB-IP data. It can be wrong or old. An address without a known country is not blocked.
- A country is where a server is said to be, not who runs it. A company or an attacker can use a server in any country. With a proxy, Nettle sees only the address of the proxy.
- The DNS servers your PC uses, your local network and Nettle itself are never blocked.
- When you block a country, Nettle closes open IPv4 connections of the type TCP. Others can take longer to end.

## VPN guard

1. Connect your VPN once.
2. Choose its **network adapter**. Likely ones come first in the list.
3. Choose the **VPN program**, if Nettle has not filled it in. It is the program that makes the connection, which is often a service. It may use any network, so choose only the VPN itself.
4. Turn on the switch. If the VPN is not connected, the internet is blocked at once, and Nettle tells you so before.

The page says **Protected** only when the VPN is connected and the guard works. When it says "VPN is off, internet is blocked", connect the VPN or turn off the guard.

**Good to know**

- **Names of websites while the VPN is down:** the VPN has to find its server, so your PC may still ask its DNS servers then. Those can see which names are looked up. While the VPN is connected, names are looked up only through it. If your VPN leaves that to your router, websites do not open.
- **Your local network** stays reachable, so printers and shared folders work. Turn off **Allow the local network** in places you do not trust.
- **When Windows starts,** the guard works only from the moment the Nettle service runs, which is a little after the start. The same goes for the time in which Nettle is updated. If nothing at all may leave outside the VPN, also use the kill switch of the VPN, if it has one.
- **The VPN in Windows itself** has no program to choose. Nettle lets through what it needs to connect.
- If you also block countries, do not block the country of your VPN server.

## For all features

- **Any block wins.** An exception counts only for its own feature: a website that you allow does not open a program or a country that is blocked. An app that you blocked on the **Apps** page stays blocked, whatever you choose here, and Nettle never opens what Windows Firewall or another product blocks.
- **Never blocked:** connections inside the PC, getting an address from the router, and Nettle itself.
- **Not covered:** traffic that Windows passes on for others, such as virtual machines, WSL 2 and the mobile hotspot.
- **Only while the service runs.** You can close the window. The portable version protects only while it is open or in the tray.
- **With the [lock](lock.md) on,** everything keeps working and can be looked at. Changes and answers need permission.
- **On other computers,** you find the same page in the [Remote](remote.md) tab.
- **If a settings file is damaged,** Nettle says so, leaves that feature off and does not touch the file until you save again.

How this is built is in [How Nettle for Windows works](how-it-works.md). For Linux, see the [Linux guide](https://github.com/hasi98/nettle/blob/master/linux/README.md).
