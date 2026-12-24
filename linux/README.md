# Nettle for Linux

A command-line version of Nettle for Linux desktops. **In development: monitoring, blocking and speed limits work. Devices, alerts and the data plan are not available yet.**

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

## Install a download

Needs Ubuntu 22.04, Debian 12, Fedora 35, Oracle Linux 9 or newer.

```bash
tar xzf nettle-linux-*.tar.gz
cd nettle-linux-*/
sudo ./install.sh             # sudo ./install.sh uninstall removes it
```

## Install your own build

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
| `nettle block APP --for 30m` | Blocks an app; `--direction in` or `out` for one way only |
| `nettle unblock APP` | Removes the block |
| `nettle rules` | What is blocked |
| `nettle limit APP --down 2M --up 512K` | Limits speed in bytes per second; `--off` removes it |
| `nettle limits` | Speed limits |
| `nettle panic` | Removes every block and limit |

Blocks and limits return after a restart. They stop while the service is stopped, so `sudo systemctl stop nettled` always frees the network. Traffic inside the computer is never blocked or limited, and SSH and network services are refused. A rule applies to a program file: blocking `python3` blocks every Python script.

Add `--json` for scripts. New traffic appears in everything except `top` after about 5 seconds.

Only root and members of the `nettle` group can use Nettle. `install.sh` creates the group; add a user with `sudo usermod -aG nettle USER`, then log in again. Members can see every user's traffic and block any app. If you installed your own build, run `sudo groupadd -f nettle && sudo systemctl restart nettled` first.

## Use it from the Windows app

Nettle 1.2 for Windows can show and control this computer: open **Remote**, then **Add computer**. It logs in with your SSH key and runs `nettle bridge`, so the server needs no extra open port. The SSH user must be root or in the `nettle` group.

To give someone a key that can only look, put this in front of it in `~/.ssh/authorized_keys`:

```
command="nettle bridge --read-only",restrict ssh-ed25519 AAAA...
```

## Settings

Optional settings go in `/etc/nettle/config.json`; restart the service after a change:

```json
{ "reverse_dns": true, "include_loopback": false }
```

`reverse_dns` asks your DNS server for the names of addresses Nettle could not name from DNS answers it saw. Data is kept in `/var/lib/nettle`.
