# Changelog

All notable changes to Nettle are documented in this file.

## [1.6.3] - 2027-01-02

### Windows dashboard
- The app filter now closes when you click outside it, press Escape, or switch to another window. Your selected app stays filtered.
- Traffic remembers your graph time range when you switch tabs or restart Nettle.
- Added an optional **Support Nettle** link in the Settings footer. It opens [Ko-fi](https://ko-fi.com/nettleapp) in your browser.

## [1.6.2] - 2026-12-31

### Windows fixes
- Opening Nettle again from the Start menu brings back the existing window. Each Windows user session now has one Nettle interface and one tray icon.
- Fixed a freeze when opening a notification and then clicking the tray icon. Nettle queues overlapping requests and waits for the dashboard to be ready before opening the alert.
- Starting with 1.6.2, **Download & Install Update** upgrades Nettle in place. After you approve the Windows prompt, setup shows progress and reopens Nettle when the update succeeds.

### Upgrading from 1.6.1
Quit any duplicate copies using **Quit UI** on each tray icon. If setup asks whether to uninstall first, choose **Do not uninstall** to update in place.

The Windows x64 installer is unsigned. **SHA256SUMS.txt** contains the installer and source archive checksums.

## [1.6.1] - 2026-12-30

### Gaming Mode
- Nettle now tracks a running game directly when Windows permits it, avoiding repeated scans of every process during play.
- Selected games stay at High priority while Gaming is active, even if older settings or global priorities put them in Low. Separate speed limits and firewall rules still apply.
- Local diagnostics record firewall check durations, slow mode checks and traffic summaries during Gaming. The optional [latency script](https://github.com/hasi98/nettle/blob/v1.6.1/scripts/gaming-latency.ps1) checks your gateway and saves a local CSV. Add `-Internet` to also ping 1.1.1.1.

### Recovery after sleep
- The Windows app reconnects live traffic and alerts after wake and retries stalled live updates.
- If the visible dashboard misses two responsiveness checks after wake, Nettle reloads it. Minimized and closed windows stay out of the way.

Download the **Windows x64 setup.exe** below. The installer is unsigned. **SHA256SUMS.txt** includes checksums for the installer and source archive.

## [1.6.0] - 2026-12-29

### What's new since 1.2.0
- **Gaming, Work and Hotspot modes** are available from the top bar and system tray. Choose apps and sites to block, quiet notifications, or schedule Work hours. Hotspot pauses block list downloads and update checks.
- **Gaming setup** finds supported games and lets you choose which ones start Gaming automatically. You can also give Discord and TeamSpeak High priority without making them start Gaming.
- **Speed priorities** let background downloads give way to games and calls. Enter your download and upload speeds under **Protection → Speed priorities** first. Gaming priorities use a packet driver. Compatibility with individual anti-cheat systems is unverified.
- **Protection** can ask before new apps connect, block countries, restrict traffic to a VPN, and filter websites, ads and trackers.
- **Limits and schedules** let you cap the whole computer's internet speed, set app schedules and enforce data allowances.

### Fixes and installation
- The window adapts to the display and follows the Windows theme by default. Settings scroll on smaller screens.
- The Windows installer avoids replacing identical WinDivert files during reinstalls.
- Linux website filtering resumes on recently discovered DNS servers when you turn filtering back on.

Download the **Windows x64 setup.exe** below. The installer is unsigned. **SHA256SUMS.txt** includes checksums for the installer and source archive.

## [1.5.0] - Included in 1.6.0

### Added
- **Websites**, a new part of **Protection**. It is off until you turn it on. See [the guide](Docs/protection.md#websites).
  - **Your own list:** block websites in all programs on this PC. Paste names or whole links, one or many at once.
  - **Block lists** against ads and trackers, and against malware and scams, by HaGeZi and AdGuard. A list is downloaded only after you turn it on. This blocks most ads and trackers, but not those on YouTube, on Facebook or in search results.
  - **Blocked just now** shows what was blocked and why, with a button to allow it. **Check** tells whether a website is blocked, and by what.
  - **Block encrypted DNS in browsers**, so that browsers cannot look up websites past Nettle.
- **Limits & schedules:** a rule can block websites on the days and hours you choose.
- Both also for other computers in **Remote**, when they run Nettle 1.5 or Nettle for Linux 0.5.

### Changed
- **Clear all rules** and `nettle-service.exe panic` also turn off blocked websites. Your lists are kept.

## [1.4.0] - Included in 1.6.0

### Added
- **Protection**, a new tab on the Firewall page, with three features. All are off until you turn them on. See [the guide](Docs/protection.md).
  - **Ask before connecting:** a program that is new on this PC cannot use the internet until you allow it. Nettle asks in a small window.
  - **Blocked countries:** block all connections to and from the countries you choose, or allow only some countries. Programs can be excepted.
  - **VPN guard:** the internet is only used through your VPN. When the VPN drops, the internet is blocked.
- The same page for other computers in **Remote**, when they run Nettle 1.4 or Nettle for Linux 0.4.
- The Apps list shows when an app waits for your answer or is blocked in Protection.

### Changed
- **Clear all rules** and `nettle-service.exe panic` also turn off everything in Protection. The settings are kept.

## [1.3.0] - Included in 1.6.0

### Added
- **Limits & schedules**, a new tab on the Firewall page:
  - **Whole computer limit:** one download and one upload speed for all internet traffic. Your local network is not slowed.
  - **Schedules:** block or slow apps, or slow the whole computer, on the days and hours you choose.
  - **Data allowance:** block or slow apps after they used an amount of data in a day, week or month.
- The same page for other computers in **Remote**, when they run Nettle 1.3 or Nettle for Linux 0.3.
- The Apps list shows when an automatic rule blocks or slows an app.

### Changed
- **Clear all rules** also turns off the whole computer limit and the automatic rules. The automatic rules are kept, switched off.
- `nettle-service.exe panic` now clears everything for good. Before, the service could put blocks back a few minutes later.

## [1.2.0] - 2026-12-26

### Added
- **Remote tab:** see and control other computers from one window. Linux servers connect through SSH with your own key. Desktop PCs on the same network pair with an 8-digit code: Windows PCs, and Linux PCs with the desktop app of Nettle for Linux 0.2. Remote control of your PC is off by default, and you choose whether the other side can only look or also make changes. See [the guide](Docs/remote.md).
- **Lock:** stop other people who use a PC from changing blocks, speed limits and settings. Manage it from your own paired PC, or open it with a passcode or an administrator. Paired Linux desktops with Nettle for Linux 0.2 can be locked too. See [the guide](Docs/lock.md).
- **Firewall presets:** block Windows tools that malware often misuses, and check your Windows Firewall settings against the public DISA STIG. This is a check, not a certification.
- **Connections in plain words:** the list shows who owns an address when no name is known ("Amazon server"), what a local address is ("Local device discovery"), and what a port is normally used for ("Web (encrypted)" for 443). The numbers stay visible, and a name that was only looked up from the address is marked "likely".
- Export usage and connections to CSV files.
- **Copy problem report** in Settings, without app names, addresses or history.
- The window can be resized and maximised, and remembers its size.
- The standalone copy can take over from the installed Nettle, which starts again when you close the copy.

### Fixed
- Host names found by reverse DNS were never saved, so many addresses showed no name. Existing addresses get their names after the update.
- More connections show a host name. Nettle now also uses the names Windows still has in its DNS cache, adds a name it learns later to earlier connections, keeps names for as long as the connection history, and tries slow or failed reverse DNS lookups again after a minute instead of an hour.
- When several apps use the same address, each app shows the name it asked for itself.
- The two switches in **Settings > Privacy & GeoIP** are now saved by the Nettle service, so they also work when the app itself may not write to the settings file.
- The Firewall page shows blocks and speed limits made from another PC at once.
- Hour and day totals no longer shrink after a week, when the minutes they were added up from are deleted. Totals that already shrank cannot be repaired.

## [1.1.1] - 2026-12-21

### Fixed
- The Settings window no longer shows a black screen while reopening.
- The Settings window now opens with a background that matches the light or system theme.
- The reverse DNS and GeoIP download switches now show what the monitoring service is actually using. If a change can't be saved, Settings shows an error instead of ignoring it.

### Changed
- Nettle keeps the Settings window in memory until the main window is closed, so it reopens quickly. This uses slightly more memory in the background.

**After updating:** check your choices in **Settings → Privacy & GeoIP**. If an earlier "off" never reached the service, the switch now shows "on" and needs to be turned off again.

## [1.1.0] - 2026-12-18

### Added
- **Devices tab:** find devices on your local network, with manufacturer lookup, custom names and per-network history. Optional auto-scan is off by default.
- Alerts for newly seen devices.
- Retry buttons when connections or groups can't be loaded.

### Changed
- Clicking the tray icon now opens the main window instead of a mini widget.
- The Connections tab shows results as they load and refreshes every 15 seconds.
- The main window shows its layout while it loads.

## [1.0.0] - 2026-12-17

### Added
- **Per-app speed limits:** separate upload and download caps, which related programs can share.
- Portable build that runs without the installer.
- Settings now opens in its own window.
- Choice of decimal (MB) or binary (MiB) units.

### Fixed
- Downloads now record the remote address correctly in connection history.
- Traffic history is retried if a database write fails.

### Security
- The updater only installs the current Nettle release, and requires a matching SHA-256 checksum.

## [0.1.0] - 2026-12-07

### Added
- **Capture & Storage (Layers 0–1)**: Kernel network ETW capture, DNS Client ETW capture, per-app exe/SHA-256 identification, SQLite WAL storage with local-midnight daily rollups and retention pruning.
- **Windows Service & Local API (Layer 2)**: `nettle-service` Windows SCM service (`Automatic (Delayed)`, `LocalSystem`) with `127.0.0.1:47821` HTTP/WebSocket API, bearer token auth, and Host/Origin checks.
- **Desktop UI & Tray (Layer 3)**: Tauri 2 + React + ECharts frosted-glass UI, system tray live monitor, and light/dark/system themes.
- **Enrichment (Layer 4)**: DNS ETW domain mapping, bounded reverse DNS, offline DB-IP Lite GeoIP/ASN lookups, and static IANA port/service labels.
- **Alerts (Layer 5)**: Learning mode, new-app/new-host/bandwidth-spike detectors, native Windows toast delivery with rate limiting, "While you were away" summary, and autostart support.
- **Basic Firewall (Layer 6)**: Per-app allow/block rules via Windows Firewall COM API (`Nettle` group), protected-process/UWP safeguards, reconciliation, rule expiry, client-process write guard, and `nettle-service panic`.
- **Packaging & Release (Layer 7)**: Per-machine NSIS Windows installer with service install/upgrade/rollback/uninstall hooks, `THIRD-PARTY-NOTICES.txt`, GitHub Actions CI & release workflows, and smoke test script.
