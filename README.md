# Nettle

An open-source (GPL-3.0-or-later) network monitor and firewall for Windows, with Linux support planned later.

Status: early development.

## Capture Notes

- Loopback traffic (`127.0.0.0/8` and `::1`) is excluded from capture by default and can be toggled via `CaptureConfig::exclude_loopback`.
- **DNS & Reverse DNS Privacy:** Nettle captures local Windows DNS Client ETW answers (`Microsoft-Windows-DNS-Client`). Apps using their own DNS/DoH (such as Chrome with Secure DNS) bypass the Windows DNS Client and fall back to reverse DNS (`PTR`) lookups via the user's system resolver, which reveals queried remote IPs to that resolver. This can be disabled in Settings ("Look up hostnames (reverse DNS)").

## GeoIP Attribution

- GeoIP and ASN lookups use the free **IP to City Lite** and **IP to ASN Lite** databases by [DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- Databases are stored in `%ProgramData%\Nettle\geo\` (`dbip-city-lite.mmdb`, `dbip-asn-lite.mmdb`). Auto-download can be disabled in Settings, or databases can be placed in that folder manually for fully offline use.

## Local API Auth Tradeoff

- `nettle-service` generates a random 256-bit bearer token in `%ProgramData%\Nettle\api.token`.
- `nettle-service install` grants read access on `api.token` to the Interactive Users group (`*S-1-5-4`) so the unprivileged Tauri desktop UI can authenticate to `127.0.0.1:47821`.
- **Tradeoff:** any local process running under that interactive user's session can also read `api.token` and query the read-only local API.

## Design

UI design mockups live in `Docs/ui/`.

## Local API Boundary & Token Tradeoff

The local HTTP/WS API (`127.0.0.1:47821`) authenticates callers with `%ProgramData%\Nettle\api.token` (readable by Interactive Users so the unprivileged Tauri UI can connect) and rejects requests with an `Origin` header or unexpected `Host` header. Because any local process running as the logged-in user can read `api.token`, firewall write endpoints (`POST/PATCH/DELETE /v1/firewall/...`) additionally look up the TCP client PID via `GetExtendedTcpTable` and accept only the Nettle UI executable (`nettle-ui.exe` / `ui.exe`), rate-limited to 20 changes/minute and audited in `fw_log`. This client-process check is a **speed bump, not a security boundary** against malware running as the same user (which can spoof or inject into the UI process).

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
