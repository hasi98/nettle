# Nettle

An open-source (GPL-3.0-or-later) network monitor and firewall for Windows, with Linux support planned later.

Status: early development.

## Capture Notes

- Loopback traffic (`127.0.0.0/8` and `::1`) is excluded from capture by default and can be toggled via `CaptureConfig::exclude_loopback`.

## Local API Auth Tradeoff

- `nettle-service` generates a random 256-bit bearer token in `%ProgramData%\Nettle\api.token`.
- `nettle-service install` grants read access on `api.token` to the Interactive Users group (`*S-1-5-4`) so the unprivileged Tauri desktop UI can authenticate to `127.0.0.1:47821`.
- **Tradeoff:** any local process running under that interactive user's session can also read `api.token` and query the read-only local API.

## Design

UI design mockups live in `Docs/ui/`.
