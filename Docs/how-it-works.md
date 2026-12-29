# How Nettle for Windows works

What Nettle sends, what it changes on your PC, how updates and uninstalling work, and what protects it. For Linux, see the [Linux guide](https://github.com/hasi98/nettle/blob/master/linux/README.md).

## What Nettle sends

| What | Where to | Turn it off |
| --- | --- | --- |
| Reverse DNS lookups, for addresses without a known name | The DNS resolver your PC uses, which then sees those addresses | **Settings → Privacy & GeoIP** |
| Monthly download of the country and network lists | DB-IP | **Settings → Privacy & GeoIP** |
| Block lists, checked once a day | jsDelivr (HaGeZi) and GitHub Pages (AdGuard) | Off until you turn a list on in [Protection](protection.md#block-lists) |
| Check for a new version, and the download if you accept it | GitHub | **Settings → Updates** |
| Device scans | Your local network | Only when you start a scan or turn on auto-scan |
| Remote control | Your SSH servers and paired PCs | Off until you add a computer or allow remote control |

## How Nettle finds host names

- Nettle reads the answers that the Windows DNS Client gives to apps (ETW provider `Microsoft-Windows-DNS-Client`). It also reads the DNS cache of Windows for lookups made before Nettle started. Neither sends a DNS question.
- Apps with their own DNS, such as Chrome with Secure DNS, bypass the Windows DNS Client. For these, Nettle falls back to reverse DNS (`PTR`) through the resolver of your system. That resolver then sees the addresses. You can turn this off with **Look up DNS names for hosts** in **Settings → Privacy & GeoIP**.
- Traffic inside your PC (`127.0.0.0/8` and `::1`) is not recorded. In the code this is `CaptureConfig::exclude_loopback`.

## What Nettle changes on your PC

- **Program files:** `C:\Program Files\Nettle\` with `Nettle.exe`, `nettle-service.exe`, `LICENSE`, `THIRD-PARTY-NOTICES.txt` and the `windivert` folder.
- **Windows service:** `Nettle`, which runs as `LocalSystem`, starts automatically (delayed) and restarts after a failure.
- **Driver:** speed limits and blocked websites use the signed WinDivert driver from the `windivert` folder. Windows can keep a driver service entry after use.
- **Data:** `%ProgramData%\Nettle\` with `nettle.db` (history and rules), `speed-limits.json`, `computer-limit.json`, `auto-rules.json`, `countries.json`, `ask.json`, `vpn-guard.json`, `sites.json`, `api.token`, `logs\`, `geo\` and `lists\` (copies of block lists).
- **Settings for each user:** `%APPDATA%\Nettle\` with `ui-settings.json` and `window.json`. The Remote tab adds `remote.json` (saved computers and pairings), `known_hosts` (servers you trusted) and `remote-icons\`. App icons are cached in `%LOCALAPPDATA%\Nettle\icon-cache`.
- **Windows Firewall:** rules in the group `Nettle`, with names that start with `Nettle:`, or with `Nettle automatic:` for the blocks of automatic rules. The latter come and go with their rule. While remote control is in use, there is one more rule, `Nettle remote control`. It lets only Nettle receive UDP, only from your local subnet, and only on private and domain networks. Nettle never changes or deletes other rules.
- **Websites:** while websites are blocked, the service reads DNS questions and the start of encrypted connections (TLS and QUIC), which contain the name of the website. It never decrypts what is in a connection. Other traffic does not leave the kernel of Windows. If this fails, all websites open, and the page says so.
- **Windows Filtering Platform:** while one of the other features of [Protection](protection.md) is on, the service adds its own filters there. They are not rules of Windows Firewall, and they exist only while the service runs: Windows removes them when it stops, also after a crash. They cannot open what Windows Firewall or another product blocks.
- **Registry:** `HKLM\SOFTWARE\Nettle`, which only administrators can change, with the lock. `nettle-service panic` leaves the value `ClearAll` there until the service has removed all blocks and limits and turned Protection off.
- **Autostart (optional):** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Nettle` with `--hidden`, only if you turn it on in the installer or in Settings.

## The local API and its limits

- The app talks to `nettle-service` at `127.0.0.1:47821`. The service creates a random 256-bit token in `%ProgramData%\Nettle\api.token`. Interactive users (`*S-1-5-4`) can read it, so that the app runs without administrator rights.
- Requests with an `Origin` header or an unexpected `Host` header are rejected.
- Any program that runs as the logged-in user can read the token, and with it your traffic data.
- For firewall changes (`POST/PATCH/DELETE /v1/firewall/...`), speed limits, automatic rules and Protection, the service also finds the calling process with `GetExtendedTcpTable`. It accepts only the Nettle app in its own install folder, and at most 20 changes per minute. Firewall changes, and automatic rules that change, start or end, are recorded in `fw_log`. Debug builds also accept the path in `NETTLE_DEV_ALLOW_UI_PATH`; release builds ignore it.
- This check is a **speed bump, not a security boundary** against malware that runs as the same user.

## Update

Nettle can check GitHub for a new release. If there is one, it can download the installer, verify its SHA-256 checksum and start it with your Windows permission.

You can also run a newer installer over the old version. It stops the service, replaces the program files and starts the service again. The database is updated on the first start. Your history, settings and firewall rules stay. If a step after copying fails, the installer puts the previous programs back and restarts the previous service.

## Uninstall

Use **Apps & Features** in Windows, or run `C:\Program Files\Nettle\uninstall.exe`. This removes the service, the program files, the Start Menu shortcut and the autostart entry. It asks two questions:

- **"Remove Nettle's firewall rules?"** The default is **Yes**, also for a silent uninstall (`/S`). If you choose No, you can remove them later in `wf.msc` or with `Remove-NetFirewallRule -Group "Nettle"`. The blocks of automatic rules are always removed, because nothing would end them later.
- **"Delete your traffic history and settings?"** The default is **No**, also for a silent uninstall. Yes deletes `%ProgramData%\Nettle`. Your own files in `%APPDATA%\Nettle`, such as saved computers, stay until you delete them.

## Firewall presets and check

**Presets** are ready-made rules that block outgoing connections of some programs that come with Windows. The programs were picked from the public [LOLBAS](https://lolbas-project.github.io) list. Nettle tells you what may stop working before you turn a preset on, and it leaves your own rules alone.

**The Windows Firewall check** compares your settings with the public DISA STIG "Microsoft Windows Defender Firewall with Advanced Security", Version 2 Release 2. It only reads settings and changes nothing. It covers firewall settings only, and it is not a certification.
