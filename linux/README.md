# Nettle for Linux

A command-line version of Nettle for Linux desktops. **In development: it monitors traffic, but does not block or limit anything yet.**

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

Building needs `clang`, `libbpf-dev`, `libelf-dev` and `zlib1g-dev`.

## Install a build by hand

```bash
sudo install -m755 target/release/nettled target/release/nettle /usr/bin/
sudo install -m644 packaging/nettled.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now nettled
```

| Command | Shows |
| --- | --- |
| `nettle status` | Whether it is running, and today's total |
| `nettle top` | Live speeds per app; `q` quits |
| `nettle apps` | Today's traffic per app |
| `nettle usage [app] --days 7` | Traffic per day and per app |
| `nettle connections [app]` | Today's hosts, ports and traffic |

Add `--json` for scripts. New traffic appears in everything except `top` after about 5 seconds.

Only root can see traffic data. To allow a user without `sudo`, run `sudo groupadd -f nettle && sudo usermod -aG nettle USER && sudo systemctl restart nettled`, then log in again. Members can see every user's traffic.

Optional settings go in `/etc/nettle/config.json`; restart the service after a change:

```json
{ "reverse_dns": true, "include_loopback": false }
```

`reverse_dns` asks your DNS server for the names of addresses Nettle could not name from DNS answers it saw. Data is kept in `/var/lib/nettle`.
