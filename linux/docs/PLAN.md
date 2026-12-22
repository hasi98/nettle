# Linux CLI plan

Goal: the features of the Windows app, from the terminal, for people running Linux on their own PC. Server features and a GUI come later.

## How it fits together

```
nettle (CLI) --Unix socket--> nettled (root, systemd) --> eBPF programs in the kernel
                                   |
                                   +--> SQLite in /var/lib/nettle
```

The service does all the work. The CLI only asks it questions and sends commands. A future GUI can use the same socket.

## Decisions

- **Separate copy of the code.** Bug fixes in shared files must be copied by hand between `crates/nettle-core` and `linux/crates/nettle-core`. Before the first public Linux release, the nearly identical files (storage, alerts, data plan, GeoIP) move to one folder that both apps use.
- **Unix socket instead of a local web port.** The kernel tells the service which user is calling, so no token file is needed. Reading is allowed for permitted users; blocking and limiting need root or membership of a `nettle` group.
- **eBPF for monitoring, blocking and limiting.** The standard Linux firewall cannot match a program's path.
- **No pretend firewall.** If rules cannot be enforced, commands fail with an error. The in-memory backend exists only in tests.

## Stages

| Stage | Work | Test on | Status |
| --- | --- | --- | --- |
| 1 | Folder structure, shared code building and tested on Linux | GitHub | Done |
| 2 | Prototypes: count traffic, block one app, limit one app | VM | Works on GitHub (kernel test); VM still to do |
| 3 | Service and socket, `status`, `top`, `apps`, `usage`, `connections` | VM, then PC | Works on GitHub (`scripts/e2e.sh`); VM and PC still to do |
| 4 | `block`, `unblock`, `rules`, `limit`, `limits`, `panic` | PC first | Works on GitHub, Intel/AMD and ARM; VM and PC still to do |
| 5 | `devices`, `alerts`, desktop notifications, GeoIP, `plan` | PC | |
| 6 | `.deb` and `.tar.gz`, install guide, changelog, release workflow | Both | |

Stage 2 decides whether per-app blocking and limiting are good enough before anything is built on them.

## Prototype results (`crates/nettle-spike`)

Measured over loopback on a GitHub Ubuntu 22.04 machine.

| Test | Result |
| --- | --- |
| Count one app | Within 4% of the data moved (packet headers are included) |
| Block one app | New connections refused, open connection stopped, identical app at another path unaffected |
| Limit one app to 2 MB/s | Never exceeded, but only 60% (down) and 62% (up) of the limit was reached |
| Incoming connections | Credited to the listening app |
| Nettle killed | All rules disappear |

Still to solve:

- **Limits were too strict**: solved in `nettled` with a half-second allowance. Over a simulated 20 ms link they reach 94-103% of the set speed.
- **Connections opened before Nettle starts**: solved in `nettled`, which tags them at startup. Tested.
- **Btrfs and overlay filesystems** can report a different device number to programs than the kernel uses, so apps there may not match.
- **`nettle-core/firewall.rs`**: the rule manager copied from Windows is unused; `nettled/rules.rs` and `enforce.rs` replace it. Remove the copy when sharing code.
- **Containers**: an app inside a container is listed by its path inside that container, so it is merged with a program at the same path on the host.
- **Encrypted DNS inside a browser** hides host names. Nettle then falls back to reverse DNS.

## Where each file came from

| Linux file | Windows file | State |
| --- | --- | --- |
| `nettle-core`: `aggregator`, `alerts`, `device_storage`, `mac_vendors`, `ports`, `rdns`, `ring_buffer` | same names | Unchanged copy |
| `nettle-core`: `storage`, `geoip`, `config`, `dns`, `batcher` | same names | Linux paths, time zone and case-sensitive app paths |
| `nettle-core/app_id` | same name | Reads `/proc` |
| `nettle-core/firewall` | same name | Rules, expiry and reconciliation kept; kernel backend missing |
| `nettle-core/capture` | same name | Types only; eBPF source missing |
| `nettled/speed_limits`, `speed_primitives` | same names | Validation and saving kept |
| `nettled/speed_engine` | `speed_engine`, `divert`, `speed_snapshot` | Placeholder |
| `nettled/devices`, `device_mdns` | same names | Logic kept |
| `nettled/lan` | `lan_windows` | Range checks kept; scanning missing |
| Not copied | `api`, `runner`, `service_scm`, `main` | Written for Linux in stage 3 |

## Safety when testing over SSH

- `sshd`, network managers and Nettle itself can never be blocked (`PROTECTED_NAMES` in `firewall.rs`).
- Set `NETTLE_RULE_TTL_SECS=60` so every test rule removes itself.
- Rules must disappear if the service stops or crashes. Stage 2 must prove this before any remote test.

## Open questions

- Scripts appear as `python` or `node`, so blocking one blocks all of them. Is that acceptable, or should rules match the script too?
- Paths inside Docker, Flatpak and Snap apps differ from the paths outside.
- Minimum kernel. `nettled check` assumes 5.15 for now.
- Download limits work by dropping or delaying packets that have already arrived, so they are less exact than upload limits.
