# Nettle for Linux

Nettle shows which program, service, container or user is using the network, with whom it talks, and how much data it moved, live and for the past year. It can also block an app, limit its speed or that of the whole computer, do so by time or by amount of data, block countries, ask before a new program connects, keep the internet inside a VPN, block websites, ads and trackers, and warn about things that are new or unusual.

It has two parts: `nettled`, a systemd service that counts traffic inside the kernel with eBPF, and `nettle`, the command that shows the results. Everything stays on the computer. There is no account and no cloud.

**Version 0.2 is new. Try it on a machine you can reach in another way before you rely on it.**

## Install

Needs Linux 5.15 or newer with cgroup v2 and kernel type information (BTF), on Intel/AMD or ARM (64 bit). Ubuntu 22.04, Debian 12, Fedora 35 and Oracle Linux 9 with its UEK kernel have this. The 5.14 kernel of RHEL 9, Rocky 9 and AlmaLinux 9 is too old.

Download the file for your computer from the [release page](https://github.com/hasi98/nettle/releases/tag/linux-v0.2.0). `uname -m` tells which one: `x86_64` is Intel/AMD, `aarch64` is ARM.

| | Intel/AMD | ARM |
| --- | --- | --- |
| Debian, Ubuntu | `nettle-monitor_0.2.0_amd64.deb` | `nettle-monitor_0.2.0_arm64.deb` |
| Other distributions | `nettle-linux-x86_64.tar.gz` | `nettle-linux-arm64.tar.gz` |

To check the download, get `SHA256SUMS.txt` too and run this in the same folder. It must say `OK`:

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

The [desktop app](#desktop-app) is a separate download. A server does not need it.

**Debian and Ubuntu**

```bash
sudo apt install ./nettle-monitor_0.2.0_*.deb
```

The package is called `nettle-monitor`, because `nettle` is a cryptography library. To update, install the newer file the same way. It also replaces an installation from the `.tar.gz`, and keeps the history.

**Other distributions**

```bash
tar xzf nettle-linux-*.tar.gz
cd nettle-linux-*/
sudo ./install.sh
```

**Use it without sudo.** Only root and members of the `nettle` group can use Nettle:

```bash
sudo usermod -aG nettle USER    # then log in again
```

Members can see the traffic of every user, and can block any app. Do not add people who should not. With the [lock](#lock), members can only look.

## What is using my network right now?

```bash
nettle top                      # live, per app
nettle top --by connection      # who talks to whom
nettle top --by host --once     # print once and stop
```

```
Nettle   down  12.40 MB/s   up   1.10 MB/s   press q to quit
[a app]  s service   u user   p process   h host   c connection

      DOWN           UP  APP     PATH
11.80 MB/s  210.0 KB/s  curl    /usr/bin/curl
600.0 KB/s  890.0 KB/s  nginx   /usr/sbin/nginx
```

`--by` can be `app`, `service`, `user`, `process`, `host`, `country`, `port` or `connection`.

## Which service or container?

```bash
nettle top --by service
nettle usage --by service --days 7
```

```
SERVICE            DOWN         UP
nginx.service    1.20 GB   48.31 GB
container web  820.40 MB    2.15 GB
user session   310.75 MB   22.10 MB
```

A service is a systemd unit, `container NAME`, `user session` (what logged-in people run), or `system`. Names come from Docker, Podman, Kubernetes (`NAMESPACE/POD`) and LXC. Containers that an ordinary user runs with rootless Podman appear with the first 12 characters of their id, because their names are kept in files that the user can change.

## What is listening?

```bash
nettle ports
nettle ports --public           # leave out ports that only this computer can reach
```

```
PORT      USE         OPEN TO       APP       PID  USER      SERVICE
22/tcp    ssh         all networks  sshd      812  root      ssh.service
443/tcp   https       all networks  nginx    1034  root      nginx.service
5432/tcp  postgresql  this host     postgres  977  postgres  postgresql@14-main.service
```

Ports inside containers are listed too. `all networks` describes the program, not your firewall, which may still keep others out.

## Who connects to my server?

```bash
nettle connections                      # today
nettle connections nginx --limit 20
nettle connections --follow             # each new one as it appears, until Ctrl+C
```

```
LAST SEEN  APP                HOST                         COUNTRY       DOWN        UP
14:02:11   sshd:22 (ssh)  <-  203.0.113.5                  DE         18.2 KB   41.7 KB
14:01:58   curl           ->  deb.debian.org:443 (https)   US        12.60 MB  210.4 KB
```

The arrow shows who contacted whom, and the port stands next to the side that was contacted. With `--follow`, a connection is printed again after it was quiet for 5 minutes.

## Where did the traffic go?

```bash
nettle status                           # today's total
nettle apps                             # today, per app
nettle usage --days 30                  # per day and per app
nettle usage --by hour
nettle usage firefox --by host --days 7
```

`--by` can be `app`, `hour`, `day`, `host`, `country`, `network`, `port`, `service` or `user`. `host`, `country`, `network` and `port` show the 200 biggest. New traffic appears in the history after about 5 seconds.

| Kept for | What |
| --- | --- |
| 7 days | Traffic per minute |
| 30 days | Hosts, countries, networks and ports |
| 90 days | Alerts |
| 180 days | Changes to blocks, limits, automatic rules, who may connect, and the lock |
| 1 year | Traffic per hour, and per service and user |
| Always | Daily totals per app |

## Block and limit

```bash
nettle block firefox --for 30m          # or --direction in, --direction out
nettle unblock firefox
nettle limit steam --down 2M --up 512K  # bytes per second; --off removes it
nettle rules
nettle limits
nettle log                              # what was changed
nettle panic                            # remove every block and limit, turn off everything below
```

APP is a path, a name, or part of a name. If it fits several programs, nothing happens and Nettle lists their paths. This is normal for `apt`, which downloads with several small programs, and for a program that is installed twice. Blocks and limits return after a restart. They end when the service stops, so `sudo systemctl stop nettled` always frees the network. Traffic inside the computer is never blocked or limited. SSH, systemd and network managers are refused, so you cannot lock yourself out that way.

A rule applies to a program file. Blocking `python3` blocks every Python script. Use a normal firewall for rules about ports and addresses; Nettle does not replace one.

### The whole computer

```bash
nettle limit --computer --down 2M --up 500K
nettle limit --computer --off
```

All apps share this limit, also those in containers. A limit of one app works inside it.

- The local network, DNS and DHCP are never slowed, and neither is traffic inside the computer.
- The SSH server is not slowed, so that you can always reach the computer. This includes `scp` and `sftp` to it.
- Packets of up to 128 bytes, such as acknowledgements, always pass. They count, but with a low limit and a very fast transfer in the other direction the total can go above the limit.
- Through a VPN, traffic counts once.

## Automatic rules

A rule blocks or limits by time, or when an amount of data is used up.

```bash
nettle auto                             # list them
nettle auto add block steam --days mon-fri --from 22:00 --to 07:00
nettle auto add limit firefox --down 500K --after 5G --per month
nettle auto add limit --computer --down 1M --after 100G --per month --reset-day 15
nettle auto off 2                       # or on, rm
```

- When `--to` is earlier than `--from`, the rule ends on the next day. Without times it lasts all day, without `--days` it applies every day.
- Data is download and upload together, for all apps of the rule, without the local network. When it is used up you get one alert, and the rule stays active until the next period.
- Rules work together with your own blocks and limits, and never change them. The strictest one applies.
- Changes of the clock and the time zone are noticed within a few seconds. Someone who may change them can shift a schedule.
- `nettle panic` turns all rules off and keeps them, so `nettle auto on` brings them back.

## Who may connect

Three switches decide for all programs at once. All are off until you turn them on, and end when the service stops. They never block traffic inside the computer, the local network, DHCP, and the SSH server, so that you can always reach the computer. `nettle panic` turns all three off and keeps their settings.

### Countries

```bash
nettle countries block CN RU
nettle countries except firefox         # this app may; --remove ends that
nettle countries                        # the list, and what was blocked today
nettle countries off                    # keeps the list; on brings it back
```

Both directions are blocked, also for containers. Open connections stop. An address whose country is unknown is never blocked, and neither are your DNS servers. The countries come from the free list of DB-IP, so this needs `geoip_auto_download`. The list is not exact, and a VPN or a content network can hide where a server really is.

### Ask before connecting

```bash
sudo nettle ask on
nettle ask                              # who waits, and your answers
nettle ask allow curl                   # or block; --until-restart
nettle ask forget curl                  # ask again
nettle alerts --follow                  # shows new questions too
```

Turning it on allows every program that Nettle has seen before, and a few parts of the system: name lookup, network managers, the clock, SSH and package managers. A program that comes later is refused at once and listed. If it does not connect by itself after you allow it, try again in the program.

- **On a server, nobody may be there to answer.** A backup, a cron job or a deployment with a new program fails until you allow it. Let Nettle run for some days first, so that it knows your programs, or allow them in advance by path.
- Only outgoing connections are asked about. Who may come in is the business of your firewall.
- Scripts count as the program that runs them: allowing `python3` allows every Python script.
- A program that an update replaced stays allowed. Its first try right after the update can fail. Nettle does not check what is in a file, so another program at an allowed path is allowed too.
- Containers with a network of their own are not asked about. Programs in containers that share the network of the host are.
- A new program may ask your DNS servers for names, so that Nettle can tell where it wants to go.

### VPN guard

```bash
nettle vpn-guard                        # network interfaces, likely VPNs first
nettle vpn-guard on --adapter wg0
nettle vpn-guard on --adapter tun0 --program /usr/sbin/openvpn
nettle vpn-guard off
```

Programs reach the internet only through this interface. While it is down or missing, the internet is blocked. When the VPN makes it again, everything works again. The interface is remembered by its name.

- `--program` is the program of the VPN, such as `openvpn` or `tailscaled`. It may use every interface, because it has to reach its server. Nettle finds it by itself while the VPN runs. WireGuard in the kernel needs none.
- **DNS**: while the VPN is down, all programs may ask your DNS servers, because the VPN has to find its server. While it is up, DNS outside of it is blocked, also through your router. If names stop working, the VPN does not set a DNS server of its own.
- `--no-lan` blocks the local network too.
- It covers programs in the network of the host. Containers with a network of their own, virtual machines and traffic that is only forwarded are not covered. The same is true for the short time while the service restarts.
- SSH from the internet still works past the VPN.

## Websites, ads and trackers

```bash
nettle sites block youtube.com          # with everything below it, such as m.youtube.com
nettle sites allow example.com          # also when a block list has it
nettle sites remove youtube.com         # take it off your lists
nettle sites list on ads                # or ads-strict, malware, adguard
nettle sites check example.com          # is it blocked, and why?
nettle sites                            # lists, and what was blocked just now
nettle sites off                        # keeps everything; on brings it back
nettle auto add block --site youtube.com --days mon-fri --from 09:00 --to 17:00
```

Programs on this computer then get no address for these names. For that, Nettle passes their DNS questions on to the same DNS server as before, and answers those about blocked websites itself. Your own entries win over the block lists, and the more exact one wins. A page that is already open can go on working for a while.

- **Block lists** come from HaGeZi and AdGuard. A list is downloaded when you turn it on, and then once a day. Its host sees the address of this computer, as with any website. `ads-strict` may break some pages.
- **Automatic rules** block their websites also after `nettle sites off`, and when you allowed the same website. A website below it that you allowed works while `nettle sites` is on.
- **Encrypted DNS**: `nettle sites encrypted-dns on` keeps browsers from switching to it by themselves. If you turned it on by hand in a browser, that browser is not covered: turn it off there.
- Containers and virtual machines with a network of their own are not covered.
- Blocked names are kept only in memory, the last 100 of them. They are never in the log.
- When the service stops, crashes or hangs, names are looked up as before. `nettle panic` turns it off and keeps your lists.
- Blocks, asking and the VPN guard apply to DNS questions as before.
- On Fedora, Arch and others where `hosts` in `/etc/nsswitch.conf` has `resolve`, programs ask systemd-resolved without DNS, and Nettle does not see most of that. `nettle sites` tells you.

## Lock

With the lock on, members of the `nettle` group can still look at everything, but blocks, limits, automatic rules, answers about new programs, blocked websites and settings can only be changed with permission. Automatic rules keep working. This is useful for a child's computer, or one that several people share.

```bash
sudo nettle lock on --passcode          # asks for a passcode that opens the lock
sudo nettle lock on                     # only sudo opens it
nettle lock                             # is it on?
nettle lock open                        # allow changes for 10 minutes; close ends it sooner
nettle lock passcode                    # change the passcode
sudo nettle lock off
```

**Give the person an account that cannot use sudo.** An administrator can always change everything and remove the lock. `nettle lock on` names members of the group who can use sudo.

- `sudo nettle ...` always works, also while the lock is closed and when the passcode is forgotten.
- After 5 wrong passcodes there is a wait of 1 minute, which doubles with each further one, up to an hour.
- A restart of the service or the computer closes an open lock.
- `nettle log` tells who opened or changed the lock.
- The desktop app has the same under **Settings > Lock**. Another PC with Nettle can manage the lock from its **Remote** page. Its changes are signed, so the person at this computer cannot forge them.
- If the lock can no longer be read, it counts as on. `sudo nettle lock off` removes it.

What it does not do: a block applies to one program file, so another program, or a copy in another folder, is not blocked. The lock does not stop someone who knows an administrator's password or can start the computer from a USB stick. With a passcode, whoever watches it being typed knows it.

In a script, the passcode is read from standard input, one per line. It is never an option, because other users could see it there. `--grant`, `--owner` and `--owner-name` of `nettle lock on`, and `nettle lock grant`, are only for the desktop app.

## Alerts

```bash
nettle alerts                           # --unread for new ones only
nettle alerts --follow
nettle alerts --read                    # mark all as read
nettle alerts --mute steam              # --unmute
nettle alerts --disable spike           # --enable
```

| Kind | Tells you that |
| --- | --- |
| `new-app` | a program used the network for the first time |
| `new-hosts` | an app contacted hosts it never contacted before |
| `spike` | an app moved much more than it usually does |
| `data-plan` | 75, 90 or 100 percent of the data plan is used, or all data of an automatic rule |
| `new-device` | an unknown device joined the network |

Nettle learns first: apps from the first hour are not reported, and `new-hosts` needs a week of history. It looks for alerts every 30 seconds.

For desktop notifications, each user turns this on for themselves. It needs `notify-send`, from the package `libnotify-bin` or `libnotify`:

```bash
systemctl --user enable --now nettle-notify
```

## Data plan

```bash
nettle plan set 100G --starts 15        # every month from the 15th
nettle plan set --used 34.5G            # correct it to what your provider says
nettle plan
nettle plan off
```

Sizes are decimal, as providers count them. `--every` can be `day`, `week` or `month`. Traffic in the local network does not count, unless you set `--lan include`.

## Devices on the local network

```bash
nettle devices --scan                   # takes about 15 seconds
nettle devices rename 192.168.1.20 "Printer"
nettle devices watch on --every 10m     # scan again and again, for alerts
```

A scan sends one small packet to every address, so do this only in networks where you may. Nothing is scanned until you ask. It works in private IPv4 networks with up to 254 addresses (/24 or smaller).

## Scripts

`--json` works with every command that asks the service, `--csv` with every one that prints a table. Numbers are exact, speeds are bytes per second. In JSON, times are Unix time.

```bash
nettle apps --json | jq -r '.apps[] | [.name, .today_bytes_down] | @tsv'
nettle connections --follow --json | jq -r 'select(.incoming) | .remote_addr'
nettle usage --by day --days 30 --csv > month.csv
```

`--follow --json` prints one object per line at once, and continues when the service restarts. Exit codes: 0 fine, 1 failed, 2 wrong usage. [SOCKET.md](https://github.com/hasi98/nettle/blob/master/linux/docs/SOCKET.md) describes every field.

## Prometheus

`nettle metrics` prints counters per app and per service, uncounted packets, blocks, limits, active automatic rules and unread alerts.

**Let Prometheus fetch them.** Set `"metrics_listen": "127.0.0.1:9477"` in the settings below, restart the service, and add:

```yaml
scrape_configs:
  - job_name: nettle
    static_configs:
      - targets: ["127.0.0.1:9477"]
```

There is no login and no encryption, and the answer names your programs and services. Keep it on `127.0.0.1` or behind a firewall. The port must be 1024 or higher.

**Or use the textfile collector of node_exporter**, for example from `/etc/cron.d/nettle`:

```
* * * * * root cd /var/lib/node_exporter/textfile && nettle metrics > nettle.prom.new && mv nettle.prom.new nettle.prom
```

An example query, the busiest services: `topk(5, rate(nettle_service_transmit_bytes_total[5m]))`. Counters begin at zero when the service restarts, which `rate` handles.

## Settings

Optional, in `/etc/nettle/config.json`. Restart the service after a change: `sudo systemctl restart nettled`. A mistake in the file stops the service with a message in `journalctl -u nettled`, so that a privacy choice is never ignored.

| Setting | Default | Meaning |
| --- | --- | --- |
| `reverse_dns` | `true` | Ask your DNS server for the names of addresses that no DNS answer explained |
| `include_loopback` | `false` | Also count traffic between programs on this computer |
| `geoip_auto_download` | `true` | Get the free country and network lists from download.db-ip.com once a month |
| `metrics_listen` | `null` | Address and port for Prometheus |

```json
{ "reverse_dns": false, "metrics_listen": "127.0.0.1:9477" }
```

The DNS questions, the monthly download, and block lists that you turned on are all that the service sends out by itself.

## Desktop app

The [desktop app](https://github.com/hasi98/nettle/blob/master/linux/gui/README.md) looks and works like Nettle for Windows and shows the icons of your apps.
Its **Remote** page shows and controls Linux servers over SSH, and Windows PCs and Linux computers with the app on the same network.
Other PCs can control this computer only after you turn it on under **Remote > This PC**.

Install the service first, as above. Then get `nettle-monitor-gui_0.2.0_amd64.deb` (ARM: `nettle-monitor-gui_0.2.0_arm64.deb`) from the [release page](https://github.com/hasi98/nettle/releases/tag/linux-v0.2.0):

```bash
sudo apt install ./nettle-monitor-gui_0.2.0_*.deb
```

For other distributions there is an [AppImage](https://github.com/hasi98/nettle/blob/master/linux/gui/README.md#install).

## From another computer

Nettle 1.2 for Windows can show and control this computer: open **Remote**, then **Add computer**. It logs in with your SSH key and runs `nettle bridge`, so no extra port is open. The SSH user must be root or in the `nettle` group.

For a key that can only look, put this in front of it in `~/.ssh/authorized_keys`:

```
command="nettle bridge --read-only",restrict ssh-ed25519 AAAA...
```

## Permissions

`nettled` runs as root, but with only the rights it needs: loading its kernel programs (`CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`), seeing which program owns a connection (`CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`), and sharing its socket (`CAP_CHOWN`). It can write only to `/var/lib/nettle` and `/run/nettle`. The comments in `nettled.service` explain each restriction.

Nettle never reads what is inside connections, except DNS answers, which it needs for host names, and DNS questions while websites are blocked. Command lines and environment variables are never shown or stored.

## Known gaps

- Only TCP and UDP of programs on this computer are counted. Ping, and traffic that is only forwarded, such as that of virtual machines or a router, is not.
- Sizes include packet headers, so they are a few percent above the size of a file.
- Scripts appear as `python3`, `node` or `java`. `--by service` or `--by process` often says more.
- A program inside a container is merged with a program at the same path on the host. `--by service` keeps them apart. Programs on overlay filesystems may not match a block that is given by path.
- When systemd opens a port for a service, what arrives before the service accepts its first connection is counted for systemd. Later connections are counted for the service from the first byte.
- Some kernels cannot tell who accepts a connection, or cannot show Multipath TCP. The service then says so in `journalctl -u nettled`.
- Programs that use encrypted DNS hide host names. Nettle then uses reverse DNS, which is less exact.
- Download limits drop packets that already arrived, so they are less exact than upload limits.
- Limits hold on average. A short burst can be faster, and not every packet is slowed.
- With rootless containers, traffic can count twice towards the limit of the whole computer, because a program of the host passes it on. The encrypted packets of IPsec are not counted.
- What the kernel sends by itself, and traffic that is only forwarded, is not stopped by blocked countries, asking or the VPN guard.
- With a VPN over IPsec, the VPN guard may not see packets that go outside the tunnel, because IPsec often has no interface of its own.
- A program that ends within a moment of being refused can be missing in the list of questions. It stays blocked.
- Blocking websites does not cover DNS over TLS in systemd-resolved, DNS servers that systemd-resolved got for one interface when a program does not ask through `/etc/resolv.conf`, link-local DNS servers (`fe80::`), and sockets that are tied to an interface or an address. The first question to a DNS server that is not in the settings of this computer passes.
- While websites are blocked, a program that asks its DNS socket for the address of the other side sees `127.0.0.1`.
- The Windows app has a map, firewall presets with the DISA STIG check, and app icons. These commands do not.

## Problems

```bash
systemctl status nettled
journalctl -u nettled -n 50
sudo nettled check              # does this system have what Nettle needs?
nettle report                   # versions and counters for a bug report, without names or addresses
```

## Uninstall

```bash
sudo apt remove nettle-monitor  # keeps history and settings
sudo apt purge nettle-monitor   # erases them too
sudo ./install.sh uninstall     # for the .tar.gz; history stays in /var/lib/nettle
```

## Build it yourself

Needs Rust, `clang`, `libbpf-dev`, `libelf-dev` and `zlib1g-dev`.

```bash
cd linux
cargo test --workspace
cargo build --release
bash scripts/build-deb.sh       # or scripts/build-tar.sh; results are in target/package
```

This folder is a Cargo workspace of its own, with its own copy of the shared code, so changes here never affect the Windows app. The [plan](https://github.com/hasi98/nettle/blob/master/linux/docs/PLAN.md) has the background.

| Folder | What it is |
| --- | --- |
| `crates/nettle-core` | Storage, alerts, data plan, DNS and GeoIP, app identity |
| `crates/nettle-lock` | What a locked computer and the PC that manages it agree on |
| `crates/nettle-rules` | When an automatic rule applies, and which limit wins |
| `crates/nettle-sites` | Names of websites, block lists, and what is blocked |
| `crates/nettled` | The service and its kernel programs |
| `crates/nettle-cli` | The `nettle` command |
| `gui` | The desktop app, a separate package |
| `packaging` | systemd units, the polkit question for the lock, and the `.deb` files |
| `scripts` | Packages, installer, and the tests on real traffic |

## License

GPL-3.0-or-later. IP Geolocation by [DB-IP](https://db-ip.com), CC BY 4.0.
