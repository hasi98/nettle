# Nettle

An open-source (GPL-3.0-or-later) network monitor, alert engine, and per-app firewall for Windows.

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
- Stops and removes the `Nettle` Windows service, removes program files, Start Menu shortcut, and any autostart entry.
- Prompts **"Remove Nettle's firewall rules?"** (default **Yes**, silent `/S` = **Yes**). If you choose No, you can remove them later via `wf.msc` or `Remove-NetFirewallRule -Group "Nettle"`.
- Prompts **"Delete your traffic history and settings?"** (default **No**, silent `/S` = **No**).

## What Nettle Changes on Your System

- **Program files**: `C:\Program Files\Nettle\` (`Nettle.exe`, `nettle-service.exe`, `LICENSE`, `THIRD-PARTY-NOTICES.txt`).
- **Windows service**: Registers `Nettle` (`LocalSystem`, `Automatic (Delayed)`, restart-on-failure).
- **Data directory**: `%ProgramData%\Nettle\` (`nettle.db` SQLite history/rules, `api.token`, `logs\`, `geo\`).
- **Windows Firewall**: Creates rules strictly inside the `"Nettle"` rule group (`Nettle: ...`). Never modifies or deletes rules outside that group.
- **Outbound network requests**: Only one optional monthly request to `download.db-ip.com` for DB-IP Lite GeoIP/ASN updates (can be disabled in Settings). No telemetry or cloud APIs.
- **Autostart (optional)**: Only if enabled in the installer finish page or UI Settings, adds `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Nettle` (`--hidden`).

## Capture & Privacy Notes

- Loopback traffic (`127.0.0.0/8` and `::1`) is excluded from capture by default and can be toggled via `CaptureConfig::exclude_loopback`.
- **DNS & Reverse DNS Privacy:** Nettle captures local Windows DNS Client ETW answers (`Microsoft-Windows-DNS-Client`). Apps using their own DNS/DoH (such as Chrome with Secure DNS) bypass the Windows DNS Client and fall back to reverse DNS (`PTR`) lookups via the user's system resolver, which reveals queried remote IPs to that resolver. This can be disabled in Settings ("Look up hostnames (reverse DNS)").

## GeoIP Attribution

- GeoIP and ASN lookups use the free **IP to City Lite** and **IP to ASN Lite** databases by [DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- Databases are stored in `%ProgramData%\Nettle\geo\` (`dbip-city-lite.mmdb`, `dbip-asn-lite.mmdb`). Auto-download can be disabled in Settings, or databases can be placed in that folder manually for fully offline use.

## Local API Boundary & Security Tradeoffs

- `nettle-service` generates a random 256-bit bearer token in `%ProgramData%\Nettle\api.token` and grants read access to Interactive Users (`*S-1-5-4`) so the unprivileged Tauri UI can authenticate to `127.0.0.1:47821`.
- Requests with an `Origin` header or unexpected `Host` header are rejected.
- Any local process running as the logged-in user can read `api.token`. For firewall write endpoints (`POST/PATCH/DELETE /v1/firewall/...`), `nettle-service` additionally resolves the TCP client PID via `GetExtendedTcpTable` and accepts only the installed Nettle UI binary in the service's install directory (debug builds also support `NETTLE_DEV_ALLOW_UI_PATH`, which is ignored in release builds), rate-limited to 20 changes/minute and audited in `fw_log`. This is a **speed bump, not a security boundary** against malware running as the same user.
- WFP Lockdown mode is deferred to a later release.

## Firewall Panic & Manual Recovery

If a firewall rule ever blocks something unexpected:
- **UI**: Click the red **Remove all Nettle rules** button in the **Firewall** tab (or **Panic: Remove all Nettle rules** in the system tray menu).
- **CLI (no DB/API required, elevated Administrator)**:
  ```powershell
  nettle-service panic
  ```
- **Manual Windows fallback**: Open `wf.msc` and delete rules in the **Nettle** group, or run in an elevated PowerShell:
  ```powershell
  Remove-NetFirewallRule -Group "Nettle"
  ```

See [Docs/troubleshooting.md](Docs/troubleshooting.md) for more recovery steps and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Building Locally

```powershell
# Run workspace tests and clippy
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings

# Build NSIS installer
./scripts/stage-sidecar.ps1
cd ui
npm ci
npm run tauri build -- --bundles nsis
```

UI design mockups live in `Docs/ui/`.
