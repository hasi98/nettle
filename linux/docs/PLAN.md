# Linux CLI plan

Goal: the features of the Windows app, from the terminal, for people who run Linux on servers and on their own PC. Three things stay in the Windows app only: the map, the firewall presets with the DISA STIG check, and app icons.

## How it fits together

```
nettle (CLI) --Unix socket--> nettled (root, systemd) --> eBPF programs in the kernel
                                   |
                                   +--> SQLite in /var/lib/nettle
```

The service does all the work. The CLI only asks it questions and sends commands. The Windows app (over SSH, through `nettle bridge`) and the desktop app in `gui` use the same requests, described in [SOCKET.md](SOCKET.md).

## Decisions

- **Separate copy of the code.** Bug fixes in shared files must be copied by hand between `crates/nettle-core` and `linux/crates/nettle-core`. Before the first public Linux release, the nearly identical files (storage, alerts, data plan, GeoIP) move to one folder that both apps use.
- **Unix socket instead of a local web port.** The kernel tells the service which user is calling, so no token file is needed. Reading is allowed for permitted users; blocking and limiting need root or membership of a `nettle` group.
- **The lock is checked in the service.** Root may always change things; members of the group need the lock to be open. The desktop app asks for an administrator with `pkexec nettle lock ...`, so there is one way in for people and for the app. `scripts/e2e.sh lock` checks it.
- **eBPF for monitoring, blocking and limiting.** The standard Linux firewall cannot match a program's path.
- **No pretend firewall.** If rules cannot be enforced, commands fail with an error. The in-memory backend exists only in tests.

## Stages

| Stage | Work | Test on | Status |
| --- | --- | --- | --- |
| 1 | Folder structure, shared code building and tested on Linux | GitHub | Done |
| 2 | Prototypes: count traffic, block one app, limit one app | VM | Works on GitHub (kernel test); VM still to do |
| 3 | Service and socket, `status`, `top`, `apps`, `usage`, `connections` | VM, then PC | Works on GitHub (`scripts/e2e.sh`); VM and PC still to do |
| 4 | `block`, `unblock`, `rules`, `limit`, `limits`, `panic` | PC first | Works on GitHub, Intel/AMD and ARM; VM and PC still to do |
| 5 | Services, users and containers behind traffic, `ports`, `--follow`, `usage --by`, `devices`, `alerts`, desktop notifications, GeoIP, `plan`, `log`, `report`, `metrics`, CSV | GitHub, then VM | Written; done when GitHub passes (`e2e.sh insight` and `alerts`) |
| 6 | `.deb` and `.tar.gz`, install guide, changelog | GitHub, then VM | Written; done when GitHub passes (`e2e.sh package`). Nothing is released automatically |

## Prototype results (`crates/nettle-spike`)

Measured over loopback on a GitHub Ubuntu 22.04 machine.

| Test | Result |
| --- | --- |
| Count one app | Within 4% of the data moved (packet headers are included) |
| Block one app | New connections refused, open connection stopped, identical app at another path unaffected |
| Limit one app to 2 MB/s | Never exceeded, but only 60% (down) and 62% (up) of the limit was reached |
| Incoming connections | Credited to the listening app |
| Nettle killed | All rules disappear |

Solved in `nettled` since then: a half-second allowance makes limits reach 94-103% of the set speed over a simulated 20 ms link, and connections that were open before Nettle started are tagged at startup.

Still to solve:

- **Ports opened by systemd for a service**: what arrives before the service accepts its first connection is credited to systemd. Later connections are right from the first byte.
- **Btrfs and overlay filesystems** can report a different device number to programs than the kernel uses, so apps there may not match.
- **`nettle-core/firewall.rs`**: the rule manager copied from Windows is unused; `nettled/rules.rs` and `enforce.rs` replace it. Remove the copy when sharing code.
- **Containers**: an app inside a container is listed by its path inside that container, so it is merged with a program at the same path on the host. `--by service` tells them apart.
- **Rootless Podman containers** are shown by the start of their id. Their names are in files that users control.
- **Encrypted DNS inside a browser** hides host names. Nettle then falls back to reverse DNS.

## Where each file came from

| Linux file | Windows file | State |
| --- | --- | --- |
| `nettle-core`: `aggregator`, `alerts`, `device_storage`, `mac_vendors`, `ports`, `rdns`, `ring_buffer` | same names | Unchanged copy |
| `nettle-core`: `storage`, `geoip`, `config`, `dns`, `batcher` | same names | Linux paths, time zone and case-sensitive app paths |
| `nettle-core/app_id` | same name | Reads `/proc` |
| `nettle-core/firewall` | same name | Unused, except for the check of protected programs |
| `nettle-core/capture` | same name | Types only |
| `nettled/speed_limits`, `speed_primitives` | same names | Validation and saving kept |
| `nettle-lock` | same name | The messages are unchanged; `name.rs` is new |
| `nettle-rules` | same name | Identical copy |
| `nettled/lock` | same name | Logic kept, with a file instead of the registry and times that ignore the clock |
| `nettled/speed_engine` | `speed_engine`, `divert`, `speed_snapshot` | Written for Linux; the kernel program does the work |
| `nettled/devices`, `device_mdns` | same names | Logic kept |
| `nettled/lan` | `lan_windows` | Written for Linux, with the same range checks |
| Not copied | `api`, `runner`, `service_scm`, `main` | Written for Linux in stage 3 |

## Safety when testing over SSH

- `sshd`, network managers and Nettle itself can never be blocked (`PROTECTED_NAMES` in `firewall.rs`).
- Set `NETTLE_RULE_TTL_SECS=60` so every test rule removes itself.
- Rules disappear when the service stops or crashes. `e2e.sh control` checks this.

## Open questions

- Scripts appear as `python` or `node`, so blocking one blocks all of them. Is that acceptable, or should rules match the script too?
- Paths inside Docker, Flatpak and Snap apps differ from the paths outside.
- Minimum kernel. `nettled check` assumes 5.15 for now.
- Download limits work by dropping or delaying packets that have already arrived, so they are less exact than upload limits.
