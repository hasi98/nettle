# Nettle for Linux

A command-line version of Nettle for Linux desktops. **In development: it does not monitor, block or limit anything yet.**

This folder is a separate Cargo workspace. It holds its own copy of the shared code, so changes here never affect the Windows app, and changes there do not arrive here automatically.

| Folder | What it is |
| --- | --- |
| `crates/nettle-core` | Storage, alerts, data plan, DNS and GeoIP, app identity, firewall rules |
| `crates/nettled` | Background service (`nettled`), run by systemd |
| `crates/nettle-cli` | The `nettle` command |
| `packaging` | systemd unit and, later, `.deb` files |
| `docs` | [Plan](docs/PLAN.md) |

## Build and test (on Linux)

```bash
cd linux
cargo test --workspace
cargo build --release
sudo ./target/release/nettled check
```

`nettled check` only reports whether the system has what Nettle needs. It changes nothing.
