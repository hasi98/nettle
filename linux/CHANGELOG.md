<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Changelog of Nettle for Linux

## [0.5.0] - unreleased

### Added
- `nettle sites`: block websites for all programs on this computer, and ads and trackers with block lists. A website includes everything below it.
- Block lists by HaGeZi and AdGuard. They are downloaded once a day, and only while they are on.
- `nettle sites check` says whether a website is blocked and why, and `nettle sites` shows what was blocked since the service started.
- `nettle sites encrypted-dns on` keeps browsers from switching to encrypted DNS by themselves.
- `nettle auto add block --site`: block websites at certain times.
- `nettle status` and `nettle report` show whether websites are blocked. The report never contains their names.
- Another PC that manages the lock can set all of this too.

### Changed
- `nettle panic` also turns off blocking of websites. It keeps the lists.
- Requests on the socket can be up to 512 KiB.

## [0.4.0] - unreleased

### Added
- `nettle countries`: block all connections to and from chosen countries, except for the apps you name.
- `nettle ask`: a program that is new on this computer cannot use the internet until you allow it. What you used before goes on working.
- `nettle vpn-guard`: internet only through the VPN. When it drops, programs on this computer are blocked and do not go around it.
- `nettle status` and `nettle report` show what of this is on. `nettle alerts --follow` also shows new questions, and with `--notify` on the desktop.
- Another PC that manages the lock can set all of this too.

### Changed
- `nettle panic` also turns off blocked countries, asking and the VPN guard. It keeps their settings.

### Fixed
- Blocks given by path should now also match programs on Btrfs before their first connection.
- A command that ended before Nettle could look at it is recognized more often, instead of being listed as exited.

## [0.3.0] - unreleased

### Added
- `nettle limit --computer`: one speed limit for the whole computer. The local network, DNS, DHCP and the SSH server are not slowed.
- `nettle auto`: rules that block or limit apps, or limit the whole computer, by time or when an amount of data is used up.
- A `data-plan` alert when the data of a rule is used up.
- `nettle status` and `nettle report` show the limit of the computer and the active rules, and `nettle metrics` has `nettle_active_auto_rules`.
- Another PC that manages the lock can set all of this too.
- Desktop app: **Firewall > Limits & schedules**, for the limit of the whole computer and automatic rules. **Remote** has it too, for PCs that allow changes.

### Changed
- `nettle panic` also removes the limit of the whole computer, and turns automatic rules off. It does not delete them.
- `nettle unblock` says when an automatic rule still blocks the app.

### Fixed
- A new time zone is used at once. Before, the service kept the one it started with until a restart.

## [0.2.0] - 2026-12-26

### Added
- `nettle top --by service, user, process, host, country, port or connection`. In the live view, one key switches between them.
- The systemd service, container and user behind traffic, live and in the history. Containers of Docker, Podman, Kubernetes and LXC are shown by name.
- Incoming and outgoing connections are told apart, with the port of the side that was contacted.
- `nettle connections --follow` prints each new connection as it appears, also very short ones.
- `nettle ports` lists programs that wait for connections, including those inside containers.
- `nettle usage --by app, hour, day, host, country, network, port, service or user`.
- `nettle alerts`: new apps, new hosts, unusual traffic, the data plan and new devices. `--follow --notify` shows them on the desktop.
- `nettle plan`, `nettle devices`, `nettle log` and `nettle report`.
- `nettle metrics`, and an optional HTTP listener for Prometheus.
- Country and network of each host, from the free lists of DB-IP. The service downloads them once a month; `geoip_auto_download` turns this off.
- `--csv` for every command that prints a table.
- A `.deb` package, `nettle-monitor`, for Intel/AMD and ARM.
- Multipath TCP connections are counted, blocked and limited on kernels that allow it.
- `nettle lock`: members of the `nettle` group can look at everything, but change blocks, limits and settings only with a passcode or sudo. Another PC with Nettle can manage the lock.
- The service answers `recent`, the speeds of the last 5 minutes, and `history`, traffic per app by minute, hour or day. Graphs use them. View-only connections may ask both.
- Desktop app: the same pages, layout and wording as Nettle for Windows.
- Desktop app: **Remote**, for Linux servers over SSH, and for Windows PCs and other Linux computers on the same network.
- Desktop app: the icons of your apps.

### Changed
- `install.sh` puts the systemd unit in `/usr/lib/systemd/system` and removes the old one from `/etc/systemd/system`.
- `nettle connections` shows the direction, and the country next to the host.
- The helpers that apt downloads with are called `apt` instead of `http`, `https` or `store`. Their paths, and rules for them, stay the same.
- `nettle unblock` and `nettle limit` print the path of the program, as `nettle block` does.

### Fixed
- Totals per hour and per day no longer shrink after 7 days, when the traffic per minute is deleted. Totals that already shrank cannot be repaired.

### Good to know when updating
- Your history, blocks, limits and settings stay. Traffic by service and by user starts with this version, and older connections are shown as outgoing.

## [0.1.0]

First version: live speeds, history and connections per app, blocking, speed limits, and `nettle bridge` for the Windows app.
