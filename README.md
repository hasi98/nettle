<div align="center">
  <img src="ui/src-tauri/icons/128x128.png" alt="Nettle logo" width="88" height="88" />
  <h1>Nettle</h1>
  <p><strong>See and control your Windows network traffic.</strong></p>
  <p>An open-source desktop network monitor with per-app firewall rules, shared speed limits, local device discovery and activity alerts.</p>
  <p>
    <a href="https://github.com/hasi98/nettle/releases/latest"><strong>Download for Windows</strong></a>
    &nbsp;·&nbsp; <a href="Docs/speed-limits.md">Speed limits</a>
    &nbsp;·&nbsp; <a href="Docs/troubleshooting.md">Troubleshooting</a>
    &nbsp;·&nbsp; <a href="SECURITY.md">Security</a>
  </p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-3f8a5e?style=flat-square" alt="GPL-3.0-or-later" /></a>
    <img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-2c6fb3?style=flat-square" alt="Windows 10/11 x64" />
    <img src="https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20%2B%20React-5551b8?style=flat-square" alt="Rust, Tauri and React" />
  </p>
</div>

## Dashboard

![Nettle traffic dashboard with a stacked per-application bandwidth graph](Docs/screenshots/traffic.png)

The dashboard shows download and upload speeds, active applications and historical traffic. Switch time ranges, inspect individual apps, or explore breakdowns and usage history.

Screenshots show the actual frontend rendered in a browser with **sample data**. The Windows service is disconnected in this preview.

<details>
<summary>Remote, firewall and settings screenshots</summary>

### Remote

![Nettle showing the live speeds and apps of a Linux server](Docs/screenshots/remote.png)

### Firewall presets

![Nettle firewall presets and the Windows Firewall check](Docs/screenshots/firewall.png)

### Settings

![Nettle settings showing general preferences in the browser preview](Docs/screenshots/settings.png)

</details>

## What Nettle does

- **Monitor traffic** with a live stacked graph, application and host breakdowns, a country map and historical usage.
- **Control applications** with inbound and outbound Windows Firewall rules, including temporary blocks.
- **Limit bandwidth** with separate upload and download caps shared across an application's connections. Related executables can be selected for a shared limit. See [speed limits and limitations](Docs/speed-limits.md).
- **Investigate activity** through connection history, DNS and optional GeoIP enrichment, and export it to CSV.
- **See and control other computers** running Nettle: Linux servers over SSH, and Windows PCs on the same network. Off by default. See [the guide](Docs/remote.md).
- **Use firewall presets** to block Windows tools that malware often misuses, and check Windows Firewall against the public DISA STIG.
- **Discover local devices** on a directly connected LAN with IPv4 discovery, cached IPv6 neighbors, offline IEEE manufacturer lookup, device labels and per-network history. Optional auto-scan is off by default.
- **Receive alerts** for new applications, new destinations, bandwidth spikes and newly seen devices. The first successful device scan establishes a silent baseline.
- **Stay local** with a Windows service and SQLite storage. No account is required.

## Get started

1. Download the Windows NSIS installer and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/hasi98/nettle/releases/latest).
2. Verify the installer hash against the checksum file.
3. Run the installer with administrator permission. The service needs elevated privileges for network capture and firewall control.
4. Open Nettle and use **Traffic**, **Firewall**, **Connections**, **Devices**, **Remote** and **Alerts** to explore activity.

The installer is currently unsigned. Windows may display an unknown-publisher warning. See the installation and security notes below before running it.

The in-app update checker looks for the latest GitHub Release. When a newer release is available, Nettle can download the installer, verify its SHA-256 checksum and launch it with Windows permission.

## Development

Requirements are Windows 10/11 x64, Rust with Cargo, Node.js and npm.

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

For a desktop build without an installer, use `npm run tauri build -- --no-bundle`. See the [release workflow](.github/workflows/release.yml) for packaging and checks.

## Architecture

| Component | Role |
| --- | --- |
| [Core](crates/nettle-core) | Capture types, SQLite, alerts, enrichment and firewall helpers |
| [Windows service](crates/nettle-service) | Privileged network capture, firewall, speed limits, LAN discovery and local HTTP/WebSocket API |
| [Desktop UI](ui) | Tauri, React, TypeScript and ECharts |
| [Spike helper](crates/nettle-spike) | Diagnostic tooling |

---

## Installation, Upgrade, and Uninstall

### Install
1. Download `Nettle_<version>_x64-setup.exe` and `SHA256SUMS.txt` from GitHub Releases.
2. Verify the SHA-256 checksum in PowerShell before running:
   ```powershell
   Get-FileHash .\Nettle_1.0.0_x64-setup.exe -Algorithm SHA256
   ```
   Compare the hash with the matching line in `SHA256SUMS.txt`.
3. Run the installer as Administrator (per-machine install to `C:\Program Files\Nettle`).

> **Unsigned Binary / SmartScreen Notice:** Release installers are currently **unsigned**. Windows Defender SmartScreen will show *"Windows protected your PC"* with **Unknown publisher** — click **More info → Run anyway** after verifying the SHA-256 checksum. Code signing is planned via the **SignPath Foundation** (free open-source signing, which requires an OSI-approved license with no commercial dual-licensing or proprietary components, a public repository, active maintenance with existing releases, and deterministic CI/CD builds from the public repo).

### Upgrade
Run the new `Nettle_<version>_x64-setup.exe` over an existing installation. The installer stops the `Nettle` service, replaces the binaries, runs any SQLite schema migrations on first start, and starts the service again while keeping all traffic history, settings, and firewall rules intact. If a post-install step fails, it rolls back to the previous binaries and restarts the previous service.

### Uninstall
Run **Uninstall** from Windows **Apps & Features** (or `C:\Program Files\Nettle\uninstall.exe`):
- Stops and removes the `Nettle` Windows service, program files, Start Menu shortcut, and any autostart entry.
- Prompts **"Remove Nettle's firewall rules?"** (default **Yes**, silent `/S` = **Yes**). If you choose No, you can remove them later via `wf.msc` or `Remove-NetFirewallRule -Group "Nettle"`.
- Prompts **"Delete your traffic history and settings?"** (default **No**, silent `/S` = **No**).

---

## System Footprint, Privacy & Security

### What Nettle Changes on Your System
- **Program files:** `C:\Program Files\Nettle\` (`Nettle.exe`, `nettle-service.exe`, `LICENSE`, `THIRD-PARTY-NOTICES.txt`).
- **Windows service:** Registers `Nettle` (`LocalSystem`, `Automatic (Delayed)`, restart-on-failure).
- **Data directory:** `%ProgramData%\Nettle\` (`nettle.db` SQLite history/rules, `api.token`, `logs\`, `geo\`).
- **Windows Firewall:** Creates rules strictly inside the `"Nettle"` rule group (`Nettle: ...`). While remote control is in use, also one rule named `Nettle remote control`, which lets only Nettle receive UDP from your local subnet on private and domain networks. Never modifies or deletes other rules.
- **Remote control (optional):** Saved computers and pairings in `%APPDATA%\Nettle\remote.json`, trusted servers in `%APPDATA%\Nettle\known_hosts`.
- **Outbound network requests:** Optional DB-IP database updates, DNS lookups and GitHub release checks can contact external services. These features can be controlled in Settings. Nettle does not send telemetry.
- **Autostart (optional):** Only if enabled in the installer or Settings, adds `HKCU\Software\Microsoft\CurrentVersion\Run\Nettle` (`--hidden`).

### Capture & Privacy Notes
- Loopback traffic (`127.0.0.0/8` and `::1`) is excluded from capture by default and can be toggled via `CaptureConfig::exclude_loopback`.
- **DNS & Reverse DNS Privacy:** Nettle captures local Windows DNS Client ETW answers (`Microsoft-Windows-DNS-Client`) and reads the DNS cache of Windows for lookups made before it started, without sending any DNS question. Apps using their own DNS/DoH (such as Chrome with Secure DNS) bypass the Windows DNS Client and fall back to reverse DNS (`PTR`) lookups via the user's system resolver, which reveals queried remote IPs to that resolver. This can be disabled in **Settings → Privacy & GeoIP** (*"Look up DNS names for hosts"*).

### Local API Boundary & Security Tradeoffs
- `nettle-service` generates a random 256-bit bearer token in `%ProgramData%\Nettle\api.token` and grants read access to Interactive Users (`*S-1-5-4`) so the unprivileged Tauri UI can authenticate to `127.0.0.1:47821`.
- Requests with an `Origin` header or unexpected `Host` header are rejected.
- Any local process running as the logged-in user can read `api.token`. For firewall write endpoints (`POST/PATCH/DELETE /v1/firewall/...`), `nettle-service` additionally resolves the TCP client PID via `GetExtendedTcpTable` and accepts only the installed Nettle UI binary in the service's install directory (debug builds also support `NETTLE_DEV_ALLOW_UI_PATH`, ignored in release builds), rate-limited to 20 changes/minute and audited in `fw_log`. This is a **speed bump, not a security boundary** against malware running as the same user.
- WFP Lockdown mode is deferred to a later release.

---

## Firewall Panic & Manual Recovery

If a firewall rule ever blocks something unexpected:
- **UI:** Click **Clear all rules** in the **Firewall** tab (or **Panic: Remove all Nettle rules** in the system tray menu).
- **CLI (no DB/API required, elevated Administrator):**
  ```powershell
  nettle-service panic
  ```
- **Manual Windows fallback:** Open `wf.msc` and delete rules in the **Nettle** group, or run in an elevated PowerShell:
  ```powershell
  Remove-NetFirewallRule -Group "Nettle"
  ```

See [Docs/troubleshooting.md](Docs/troubleshooting.md) for more recovery steps and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

---

## Attribution & License

- GeoIP and ASN lookups use the free **IP to City Lite** and **IP to ASN Lite** databases by [DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Databases are stored in `%ProgramData%\Nettle\geo\` (`dbip-city-lite.mmdb`, `dbip-asn-lite.mmdb`) and can be updated offline.
- Country flag icons by [flag-icons](https://github.com/lipis/flag-icons) (MIT).
- Licensed under [GPL-3.0-or-later](LICENSE). See [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) for dependency notices.
