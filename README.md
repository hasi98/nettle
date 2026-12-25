<div align="center">
  <img src="ui/src-tauri/icons/128x128.png" alt="Nettle logo" width="88" height="88" />
  <h1>Nettle</h1>
  <p><strong>See which apps use your network, and block or slow down the ones you choose.</strong></p>
  <p>A free, open-source network monitor and app firewall for Windows. No account, no cloud, no telemetry.</p>
  <p>
    <a href="https://github.com/hasi98/nettle/releases/latest"><strong>Download for Windows</strong></a>
    &nbsp;·&nbsp; <a href="#new-in-12">New in 1.2</a>
    &nbsp;·&nbsp; <a href="Docs/remote.md">Remote</a>
    &nbsp;·&nbsp; <a href="Docs/speed-limits.md">Speed limits</a>
    &nbsp;·&nbsp; <a href="#nettle-for-linux">Linux</a>
    &nbsp;·&nbsp; <a href="Docs/troubleshooting.md">Troubleshooting</a>
    &nbsp;·&nbsp; <a href="SECURITY.md">Security</a>
  </p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-3f8a5e?style=flat-square" alt="GPL-3.0-or-later" /></a>
    <img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-2c6fb3?style=flat-square" alt="Windows 10/11 x64" />
    <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20%2B%20React-5551b8?style=flat-square" alt="Rust, Tauri and React" />
  </p>
</div>

![Nettle traffic page with a live graph of the download speed of each app](Docs/screenshots/traffic.png)

<details>
<summary><strong>More screenshots:</strong> connections, remote, firewall presets, settings</summary>

**Connections**

![Nettle connections page with names, countries, owners and the usual purpose of each port](Docs/screenshots/connections.png)

**Remote**

![Nettle showing the live speeds and apps of a Linux server](Docs/screenshots/remote.png)

**Firewall presets**

![Nettle firewall presets and the Windows Firewall check](Docs/screenshots/firewall.png)

**Settings**

![Nettle settings with the general preferences](Docs/screenshots/settings.png)

</details>

<sub>The screenshots show the real interface in a browser preview with **sample data**. The Windows service is not connected there.</sub>

## Get Nettle

1. Download `Nettle_<version>_x64-setup.exe` and `SHA256SUMS.txt` from the [latest release](https://github.com/hasi98/nettle/releases/latest).
2. [Check the installer](#install) against the checksum file. The installer is not signed yet, so Windows shows an unknown-publisher warning.
3. Run it as administrator. Nettle needs this to measure traffic and manage firewall rules.

Nettle runs on Windows 10 and 11 (64-bit, x64).

## New in 1.2

- **Remote tab.** See your other computers in one window, and block apps or set speed limits there if you are allowed to. Linux servers connect over SSH with your own key. Desktop PCs on the same network, with Windows or Linux, pair with an 8-digit code. Remote control of your PC is off until you turn it on. [How it works](Docs/remote.md)
- **Lock.** Stop the person using a PC from changing its blocks, speed limits and settings. [More below](#lock)
- **Firewall presets.** Block Windows tools that malware often misuses, with one click. You can also compare your Windows Firewall settings with the public DISA STIG. [More below](#firewall-presets-and-check)
- **Connections in plain words.** Instead of bare numbers, you see "Amazon server" or "Local device discovery", and "Web (encrypted)" for port 443. The address and port stay visible next to them.
- **CSV export.** Save usage and connections as a file for Excel and other spreadsheets.
- **Copy problem report.** Settings can copy technical details for a bug report, without app names, addresses or history.
- **Resizable window.** Resize or maximise the window. Nettle remembers its size.

The [changelog](CHANGELOG.md) has the full list.

## What Nettle does

- **Shows your traffic** in a live graph and by app, host and country, with a world map and usage history.
- **Blocks apps** with incoming and outgoing Windows Firewall rules, for good or for a limited time.
- **Limits speed** with separate upload and download limits for each app. Related programs can share one limit. A limit manages bandwidth and does not guarantee that every packet is slowed down. [Details and limits](Docs/speed-limits.md)
- **Explains connections:** who an app talks to, in which country, and what the port is usually used for. A name marked "likely" was looked up from the address and can differ from the website you opened.
- **Finds devices** on your local network, with the manufacturer, your own names and a history for each network. It uses IPv4 discovery, IPv6 neighbors that Windows already knows, and an offline IEEE manufacturer list. Automatic scans are off by default.
- **Alerts you** about new apps, new destinations, unusual peaks, data plan limits and new devices. The first successful device scan sets the starting point and gives no alerts.
- **Keeps data on your PC** in a local database.

## Lock

With the lock on, the person using the PC can look at everything in Nettle, but cannot change blocks, speed limits or settings. You can manage it from your own paired PC, whose changes are signed. On the locked PC itself, it opens with a passcode you choose or with the approval of an administrator. Linux desktops with Nettle 0.2 can be locked too, from a Windows or Linux PC.

Before you rely on it:

- Turning the lock on needs an administrator of that PC. On Windows it also needs the installed version of Nettle, not the portable one.
- The person must use a normal account: a **standard Windows account**, or a Linux account without `sudo`. An administrator can always remove the lock.
- A block applies to one program file. Another program, or a copy of the same program in another place, is not covered.

[Set up the lock](Docs/lock.md)

## Firewall presets and check

**Presets** are ready-made rules that block outgoing connections of some programs that come with Windows. The programs were picked from the public [LOLBAS](https://lolbas-project.github.io) list. Nettle tells you what may stop working before you turn a preset on, and it leaves your own rules alone.

**The Windows Firewall check** compares your settings with the public DISA STIG "Microsoft Windows Defender Firewall with Advanced Security", Version 2 Release 2. It only reads settings and changes nothing. It covers firewall settings only, and it is not a certification.

## Nettle for Linux

Nettle for Linux has a background service, the `nettle` command for the terminal, and a desktop app. It shows traffic by app, service, container and user, and can block and limit apps too. The service is also what the Remote tab connects to on a Linux server. To pair a Linux PC with the 8-digit code, it needs version 0.2 with the desktop app.

**Version 0.2.0 is in testing and not released yet.** You can follow the work, read the guide and build it yourself in the [`linux-cli` branch](https://github.com/hasi98/nettle/tree/linux-cli/linux).

It needs Linux 5.15 or newer with cgroup v2 and kernel type information (BTF), on 64-bit Intel/AMD or ARM. RHEL 9, Rocky Linux 9 and AlmaLinux 9 do not work, because their 5.14 kernel is too old. The desktop app also needs WebKitGTK 4.1, as in Ubuntu 22.04 or Debian 12 and newer.

## Install, update and uninstall

### Install

1. Download `Nettle_<version>_x64-setup.exe` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/hasi98/nettle/releases/latest).
2. Get the SHA-256 checksum of the installer in PowerShell. Replace `<version>` with the version you downloaded:
   ```powershell
   Get-FileHash ".\Nettle_<version>_x64-setup.exe" -Algorithm SHA256
   ```
   Compare it with the matching line in `SHA256SUMS.txt`. Do not run the file if they differ.
3. Run the installer as administrator. It installs Nettle for all users in `C:\Program Files\Nettle`.

> **The installer is not signed yet.** Windows SmartScreen shows *"Windows protected your PC"* with **Unknown publisher**. After you have checked the SHA-256 checksum, choose **More info → Run anyway**. Code signing is planned through the **SignPath Foundation**, which signs open-source projects for free. It requires an OSI-approved license without commercial dual-licensing or proprietary parts, a public repository, active maintenance with existing releases, and builds made by CI from the public code.

### Update

Nettle can check GitHub for a new release. If there is one, it can download the installer, verify its SHA-256 checksum and start it with your Windows permission.

You can also run a newer installer over the old version. It stops the service, replaces the program files and starts the service again. The database is updated on the first start. Your history, settings and firewall rules stay. If a step after copying fails, the installer puts the previous programs back and restarts the previous service.

### Uninstall

Use **Apps & Features** in Windows, or run `C:\Program Files\Nettle\uninstall.exe`. This removes the service, the program files, the Start Menu shortcut and the autostart entry. It asks two questions:

- **"Remove Nettle's firewall rules?"** The default is **Yes**, also for a silent uninstall (`/S`). If you choose No, you can remove them later in `wf.msc` or with `Remove-NetFirewallRule -Group "Nettle"`.
- **"Delete your traffic history and settings?"** The default is **No**, also for a silent uninstall. Yes deletes `%ProgramData%\Nettle`. Your own files in `%APPDATA%\Nettle`, such as saved computers, stay until you delete them.

## If a block goes wrong

- **In Nettle:** choose **Clear all rules** in the **Firewall** tab, or **Panic: Remove all Nettle rules** in the tray menu.
- **If Nettle does not respond:** run this in PowerShell as administrator. It needs neither the database nor the service:
  ```powershell
  & "C:\Program Files\Nettle\nettle-service.exe" panic
  ```
- **With Windows only:** delete the rules of the group **Nettle** in `wf.msc`, or run this in PowerShell as administrator:
  ```powershell
  Remove-NetFirewallRule -Group "Nettle"
  ```

[Troubleshooting](Docs/troubleshooting.md) has more recovery steps.

## Privacy and security

Nettle sends no telemetry and needs no account. There is no Nettle server between your computers. Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

### What Nettle sends

| What | Where to | Turn it off |
| --- | --- | --- |
| Reverse DNS lookups, for addresses without a known name | The DNS resolver your PC uses, which then sees those addresses | **Settings → Privacy & GeoIP** |
| Monthly download of the country and network lists | DB-IP | **Settings → Privacy & GeoIP** |
| Check for a new version, and the download if you accept it | GitHub | **Settings → Updates** |
| Device scans | Your local network | Only when you start a scan or turn on auto-scan |
| Remote control | Your SSH servers and paired PCs | Off until you add a computer or allow remote control |

<details>
<summary><strong>How Nettle finds host names</strong></summary>

- Nettle reads the answers that the Windows DNS Client gives to apps (ETW provider `Microsoft-Windows-DNS-Client`). It also reads the DNS cache of Windows for lookups made before Nettle started. Neither sends a DNS question.
- Apps with their own DNS, such as Chrome with Secure DNS, bypass the Windows DNS Client. For these, Nettle falls back to reverse DNS (`PTR`) through the resolver of your system. That resolver then sees the addresses. You can turn this off with **Look up DNS names for hosts** in **Settings → Privacy & GeoIP**.
- Traffic inside your PC (`127.0.0.0/8` and `::1`) is not recorded. In the code this is `CaptureConfig::exclude_loopback`.

</details>

<details>
<summary><strong>What Nettle changes on your PC</strong></summary>

- **Program files:** `C:\Program Files\Nettle\` with `Nettle.exe`, `nettle-service.exe`, `LICENSE`, `THIRD-PARTY-NOTICES.txt` and the `windivert` folder.
- **Windows service:** `Nettle`, which runs as `LocalSystem`, starts automatically (delayed) and restarts after a failure.
- **Driver:** speed limits use the signed WinDivert driver from the `windivert` folder. Windows can keep a driver service entry after use.
- **Data:** `%ProgramData%\Nettle\` with `nettle.db` (history and rules), `api.token`, `logs\` and `geo\`.
- **Settings for each user:** `%APPDATA%\Nettle\` with `ui-settings.json` and `window.json`. The Remote tab adds `remote.json` (saved computers and pairings), `known_hosts` (servers you trusted) and `remote-icons\`. App icons are cached in `%LOCALAPPDATA%\Nettle\icon-cache`.
- **Windows Firewall:** rules in the group `Nettle`, with names that start with `Nettle:`. While remote control is in use, there is one more rule, `Nettle remote control`. It lets only Nettle receive UDP, only from your local subnet, and only on private and domain networks. Nettle never changes or deletes other rules.
- **Autostart (optional):** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Nettle` with `--hidden`, only if you turn it on in the installer or in Settings.

</details>

<details>
<summary><strong>The local API and its limits</strong></summary>

- The app talks to `nettle-service` at `127.0.0.1:47821`. The service creates a random 256-bit token in `%ProgramData%\Nettle\api.token`. Interactive users (`*S-1-5-4`) can read it, so that the app runs without administrator rights.
- Requests with an `Origin` header or an unexpected `Host` header are rejected.
- Any program that runs as the logged-in user can read the token, and with it your traffic data.
- For firewall changes (`POST/PATCH/DELETE /v1/firewall/...`) and speed limits, the service also finds the calling process with `GetExtendedTcpTable`. It accepts only the Nettle app in its own install folder, and at most 20 changes per minute. Firewall changes are recorded in `fw_log`. Debug builds also accept the path in `NETTLE_DEV_ALLOW_UI_PATH`; release builds ignore it.
- This check is a **speed bump, not a security boundary** against malware that runs as the same user.
- A WFP lockdown mode is planned for a later release.

</details>

## Development

You need Windows 10 or 11 x64, Rust with Cargo, Node.js and npm.

```powershell
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
./scripts/stage-sidecar.ps1
cd ui
npm ci
npm test
npm run build
npm run tauri build -- --bundles nsis
```

For a desktop build without an installer, use `npm run tauri build -- --no-bundle`. For a portable version, run `scripts/build-portable.ps1`; it needs the WebView2 Runtime and asks for administrator approval when it starts monitoring. The [release workflow](.github/workflows/release.yml) shows the packaging and checks.

| Component | Role |
| --- | --- |
| [Core](crates/nettle-core) | Capture types, SQLite, alerts, enrichment and firewall helpers |
| [Windows service](crates/nettle-service) | Privileged network capture, firewall, speed limits, LAN discovery and local HTTP/WebSocket API |
| [Desktop UI](ui) | Tauri, React, TypeScript and ECharts, and the connections to other computers |
| [Spike helper](crates/nettle-spike) | Diagnostic tooling |

The Remote tab and Nettle on the other computer speak the [remote protocol](Docs/remote-protocol.md).

## Attribution and license

- Nettle is licensed under [GPL-3.0-or-later](LICENSE). [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) lists the notices of the dependencies.
- Country and network data comes from the free **IP to City Lite** and **IP to ASN Lite** databases by [DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). They are stored in `%ProgramData%\Nettle\geo\` (`dbip-city-lite.mmdb`, `dbip-asn-lite.mmdb`) and can be updated offline.
- Country flags are from [flag-icons](https://github.com/lipis/flag-icons) (MIT).
- Speed limits use [WinDivert](https://github.com/basil00/WinDivert) (LGPL-3.0 or GPL-2.0).
