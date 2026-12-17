<div align="center">
  <img src="ui/src-tauri/icons/128x128.png" alt="Nettle Logo" width="96" height="96" />
  <h1>Nettle</h1>
  <p>
    <strong>An open-source Windows network monitor, alert engine, and per-app firewall.</strong>
  </p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--or--later-3f8a5e?style=flat-square" alt="License: GPL-3.0-or-later" /></a>
    <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-2c6fb3?style=flat-square" alt="Platform: Windows 10/11 x64" />
    <img src="https://img.shields.io/badge/Built%20with-Rust%20%C2%B7%20Tauri%20v2%20%C2%B7%20React-5551b8?style=flat-square" alt="Built with Rust, Tauri v2, and React" />
  </p>
</div>

---

Nettle pairs a privileged **Rust Windows service** (`nettle-service`, ETW kernel network capture + SQLite + Windows Firewall) with a lightweight **Tauri v2 + React** desktop UI — giving you GlassWire-style visibility and control without telemetry, accounts, or paywalls.

## Features

- **Traffic Monitor**
  - **Live Throughput Graph:** Stacked per-application download/upload curves (`5 min`, `1 hour`, `24 hours`, `7 days`) with timeline zoom slider and clustered alert badges.
  - **4-Column Breakdown:** Side-by-side **Apps**, **Hosts**, **Traffic Type (Port/Service)**, and **Countries** views.
  - **Offline Global Traffic Map:** Interactive world map shaded by GeoIP country traffic volume in your chosen theme color.
  - **Usage History:** `7d / 30d / 90d` daily rollups with Top Countries, Top Networks (ASN), and Top Apps.
- **Per-App Firewall**
  - Set independent upload and download speed limits shared across an application's connections. See [speed limits and limitations](Docs/speed-limits.md).
  - Click **Inbound** or **Outbound** status pills (`Allowed` / `Blocked`) to block apps **permanently**, for **1 hour**, or **until tomorrow**.
  - Row ordering freezes automatically while hovering over the table so active apps never jump under your cursor.
  - Built-in Windows Firewall drift detection, rule enable/disable toggles, audit log, and **one-click panic recovery** (`Clear all rules`).
- **Smart Alert Engine & Desktop Popups**
  - Alerts on **first network activity of a new app**, **new destination hosts** (after a 7-day learning baseline), and **bandwidth spikes**.
  - Custom frosted **bottom-right desktop popup window** (independent of Windows Notification Center) with configurable display duration (`3s–30s`), master toggle, and per-category controls.
- **Connection Inspector**
  - Real-time and historical connections enriched with local Windows DNS Client ETW answers, optional reverse DNS, country flags, and ASN/ISP lookup.
- **Appearance & Themes**
  - **Dark**, **Light**, and **System** modes with frosted glass surfaces, **Reduce transparency**, optional native **Mica / Acrylic** vibrancy, and **6 accent color themes** (`Emerald`, `Ocean`, `Indigo`, `Teal`, `Amber`, `Rose`).

---

## Architecture

| Component | Path | Role |
| --- | --- | --- |
| Core library | [`crates/nettle-core`](crates/nettle-core) | ETW capture types, SQLite migrations & queries, alert detectors, GeoIP/ASN, firewall helpers |
| Windows service | [`crates/nettle-service`](crates/nettle-service) | Privileged `LocalSystem` service, ETW collector, local HTTP/WebSocket API (`127.0.0.1:47821`) |
| Desktop UI | [`ui/`](ui) | Tauri v2 (`ui/src-tauri`) + React 19 + TypeScript + Tailwind CSS v4 + ECharts 6 |
| Spike / CLI helper | [`crates/nettle-spike`](crates/nettle-spike) | Helper binary for diagnostics and spike testing |

---

## Building from Source

### Prerequisites
- **Windows 10/11 (x64)**
- **Rust** toolchain (`rustup` / `cargo`)
- **Node.js** (LTS) and `npm`

### Run Tests & Lints
```powershell
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

### Build Standalone Desktop Executable
```powershell
./scripts/stage-sidecar.ps1
cd ui
npm ci
npm run tauri build -- --no-bundle
```
The compiled executable is written to `ui/src-tauri/target/release/ui.exe`.

### Build NSIS Installer
```powershell
./scripts/stage-sidecar.ps1
cd ui
npm ci
npm run tauri build -- --bundles nsis
```

---

## Installation, Upgrade, and Uninstall

### Install
1. Download `Nettle_<version>_x64-setup.exe` and `SHA256SUMS.txt` from GitHub Releases.
2. Verify the SHA-256 checksum in PowerShell before running:
   ```powershell
   Get-FileHash .\Nettle_0.1.0_x64-setup.exe -Algorithm SHA256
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
- **Windows Firewall:** Creates rules strictly inside the `"Nettle"` rule group (`Nettle: ...`). Never modifies or deletes rules outside that group.
- **Outbound network requests:** Only one optional monthly request to `download.db-ip.com` for DB-IP Lite GeoIP/ASN updates (can be disabled in Settings). No telemetry or cloud APIs.
- **Autostart (optional):** Only if enabled in the installer or Settings, adds `HKCU\Software\Microsoft\CurrentVersion\Run\Nettle` (`--hidden`).

### Capture & Privacy Notes
- Loopback traffic (`127.0.0.0/8` and `::1`) is excluded from capture by default and can be toggled via `CaptureConfig::exclude_loopback`.
- **DNS & Reverse DNS Privacy:** Nettle captures local Windows DNS Client ETW answers (`Microsoft-Windows-DNS-Client`). Apps using their own DNS/DoH (such as Chrome with Secure DNS) bypass the Windows DNS Client and fall back to reverse DNS (`PTR`) lookups via the user's system resolver, which reveals queried remote IPs to that resolver. This can be disabled in **Settings → Privacy & GeoIP** (*"Look up DNS names for hosts"*).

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
