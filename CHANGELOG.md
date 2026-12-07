# Changelog

All notable changes to Nettle are documented in this file.

## [0.1.0] - 2026-12-07

### Added
- **Capture & Storage (Layers 0–1)**: Kernel network ETW capture, DNS Client ETW capture, per-app exe/SHA-256 identification, SQLite WAL storage with local-midnight daily rollups and retention pruning.
- **Windows Service & Local API (Layer 2)**: `nettle-service` Windows SCM service (`Automatic (Delayed)`, `LocalSystem`) with `127.0.0.1:47821` HTTP/WebSocket API, bearer token auth, and Host/Origin checks.
- **Desktop UI & Tray (Layer 3)**: Tauri 2 + React + ECharts frosted-glass UI, system tray live monitor, and light/dark/system themes.
- **Enrichment (Layer 4)**: DNS ETW domain mapping, bounded reverse DNS, offline DB-IP Lite GeoIP/ASN lookups, and static IANA port/service labels.
- **Alerts (Layer 5)**: Learning mode, new-app/new-host/bandwidth-spike detectors, native Windows toast delivery with rate limiting, "While you were away" summary, and autostart support.
- **Basic Firewall (Layer 6)**: Per-app allow/block rules via Windows Firewall COM API (`Nettle` group), protected-process/UWP safeguards, reconciliation, rule expiry, client-process write guard, and `nettle-service panic`.
- **Packaging & Release (Layer 7)**: Per-machine NSIS Windows installer with service install/upgrade/rollback/uninstall hooks, `THIRD-PARTY-NOTICES.txt`, GitHub Actions CI & release workflows, and smoke test script.
