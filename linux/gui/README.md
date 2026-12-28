# Nettle desktop app for Linux

The Nettle window: live speeds, connections, open ports, history, blocking, devices and alerts, for this computer and for others. It runs as your normal user and asks the service `nettled` for everything about this computer, so the service from the package `nettle-monitor` must run here. The **Remote** page works without it.

## Install

Download the files for your computer from the [release page](https://github.com/hasi98/nettle/releases/tag/linux-v0.2.0):

| | Intel/AMD | ARM |
| --- | --- | --- |
| Service | `nettle-monitor_0.2.0_amd64.deb` | `nettle-monitor_0.2.0_arm64.deb` |
| Desktop app | `nettle-monitor-gui_0.2.0_amd64.deb` | `nettle-monitor-gui_0.2.0_arm64.deb` |
| Desktop app as AppImage | `nettle-monitor-gui_0.2.0_amd64.AppImage` | `nettle-monitor-gui_0.2.0_aarch64.AppImage` |

**Debian 12, Ubuntu 22.04 or newer**

```bash
sudo apt install ./nettle-monitor_0.2.0_*.deb ./nettle-monitor-gui_0.2.0_*.deb
sudo usermod -aG nettle $USER    # then log out and log in again
```

**Other distributions.** Install the service from its [`.tar.gz`](https://github.com/hasi98/nettle/blob/master/linux/README.md#install) and run the same `usermod` command. The AppImage then works without installing. It is built on Ubuntu 22.04, so it needs a distribution of about the same age or newer:

```bash
chmod +x nettle-monitor-gui_0.2.0_*.AppImage
./nettle-monitor-gui_0.2.0_*.AppImage
```

Members of the `nettle` group can see every user's traffic and block any app.

## Good to know

- **Tray.** With a tray, closing the window keeps Nettle running, so alerts still arrive. Quit with the tray menu, or turn this off in the settings. Without a tray (GNOME without the AppIndicator extension) closing the window quits.
- **Alerts** become desktop notifications while the app runs. Clicking one opens the alerts, or the question about a new program. If you turned on the user service `nettle-notify`, turn one of the two off, or each alert appears twice.
- **Start with the desktop** writes `~/.config/autostart/nettle-monitor-gui.desktop` and starts hidden. Start Nettle again from the menu to see the window.
- Settings of the app are in `~/.config/io.github.hasi98.Nettle/settings.json`. Settings of the service are in `/etc/nettle/config.json`.
- `NETTLE_SOCKET` sets another socket path, as for the `nettle` command.

## Protection

**Firewall > Protection** has four switches. All are off until you turn them on.

- **Ask before connecting.** A program that is new here cannot use the internet until you allow it. Programs that Nettle has already seen stay allowed.
- **Websites.** Blocks websites you choose, and ads, trackers or malware with block lists. See below.
- **Blocked countries.** No program reaches addresses there, except those you choose. Needs the country data that the service downloads.
- **VPN guard.** Without your VPN, nothing uses the internet. You choose the network interface of the VPN, for example `wg0` or `tun0`.

A question comes as a desktop notification while the app runs. Click it to see the full path and where the program wants to go, then choose **Block** or **Allow** in the window. The notification itself has no such buttons, and nothing is allowed until you answer. Without notifications, questions wait on this page. In a terminal, use `nettle ask`.

The SSH server is never blocked. Nettle does not know the publisher of a program on Linux, so look at the path.

### Websites

Type names or paste links, then choose **Block** or **Allow**. A website includes everything in front of its name, such as `m.youtube.com` for `youtube.com`. **Check** tells whether a website is blocked, and by what. To block websites on some days and hours only, add a rule under **Limits & schedules**.

The block lists are off until you turn them on. The service then downloads them, and looks for a new version once a day. The server they come from sees the address of this computer, as with any website.

If something stopped working, look at **Blocked just now** and choose **Allow** next to its name.

On Linux, Nettle blocks a website when a program looks up its name through the normal DNS of this computer. These are not covered:

- Browsers that use their own encrypted DNS. **Block encrypted DNS in browsers** stops the best-known services. If someone turned it on by hand in a browser, turn it off there.
- Containers.
- Programs that ask `systemd-resolved` directly. The page says so when this can happen here.

A page that is already open can stay open until the browser restarts. Most ads are blocked, but not those from the same address as the content, such as on YouTube.

## Lock

With the lock on, everyone in the `nettle` group can still look at everything, but blocks, speed limits, automatic rules, Protection and settings of the service can only be changed with permission. Useful for a child's PC, or one that several people share.

- **Turn it on:** **Settings > Lock**, or from another PC: **Remote > the paired PC > Lock changes…**. Either way an administrator has to agree once, in the password window of the desktop.
- **Open it for 10 minutes:** choose **Unlock** above the Firewall page, or just make a change. It takes the passcode, or an administrator.
- **Use an account without `sudo`** for the other person. Whoever can use `sudo` can remove the lock, and Nettle warns about that.
- **Turn it off in a terminal**, also without the passcode: `sudo nettle lock off`.

The service checks all of this, not this app. It needs the service from the same version or newer; with an older one, nothing about the lock is shown. The password window comes from `pkexec` and the desktop. Without them, Nettle shows the `sudo` command to run instead. The AppImage needs the installed service for this, as for everything else about this computer.

## Remote

The **Remote** page shows other computers with Nettle and, if you are allowed to, blocks apps, sets speed limits and automatic rules, and changes Protection there. A server often has nobody at its screen: its questions wait on its **Protection** tab here, without a notification. There is no account and no server of ours in between.

| Other computer | How |
| --- | --- |
| Linux server | Through your own `ssh`, with a key that needs no password. The server needs the package `nettle-monitor` and no extra open port |
| Windows PC (Nettle 1.2 or newer), or Linux PC with this app | Same network, paired once with a code |

**Let another PC see or control this one:** open **Remote > This PC**, turn on **Allow remote control of this PC**, and choose **Show code**. Type the code on the other PC, then choose here what it may do. This is off until you turn it on, and works while the app is open or in the tray. Changes from the other PC use your own access to the service, so you must be in the `nettle` group. Another PC can see speeds, apps, history, contacted sites and blocked websites, but not open ports, user names, devices or settings.

### Firewall

Nettle does not change your firewall. While remote control is on, it listens on one UDP port, chosen once between 20000 and 31999. If a firewall is on, **This PC** shows the command with the right port:

```bash
sudo ufw allow PORT/udp                                                     # ufw
sudo firewall-cmd --permanent --add-port=PORT/udp --add-service=mdns        # firewalld
sudo firewall-cmd --reload
```

For your own rules: the port is `port` in `remote.json` (below). Other PCs find this one by multicast DNS, UDP port 5353.

Nettle itself only answers computers on a network that this one is directly part of, so an open port does not let in the internet. Linux does not say whether a network is public: turn remote control off on networks you do not trust. Others there could see the name of this computer, but not connect without the code.

### Files

In `~/.config/io.github.hasi98.Nettle`, which only you can open:

- `remote.json`: saved computers, paired PCs and the private key of this PC. Nettle does not use it when other users can read it. Do not copy it to another computer.
- `known_hosts`: servers that you trusted in the app. `~/.ssh/known_hosts` counts too.
- `remote-icons`: icons of apps on paired PCs.

## Build

```bash
sudo apt install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf
cd linux/gui
npm ci
npm run tauri dev                          # needs a running service
npm run tauri build -- --bundles deb       # src-tauri/target/release/bundle/deb
```

`npx vite` and `http://localhost:1430/?preview` show the pages with sample data in any browser, also on Windows.

| Folder | What it is |
| --- | --- |
| `src` | The pages (React). `src/api.ts` asks the service, `src/types.ts` describes the answers |
| `src-tauri/src` | Window, tray, notifications, settings, and the connection to the service |
| `src-tauri/src/remote` | Remote: SSH, pairing, and what other PCs may ask. Speaks the same protocol as the Windows app |
| `src-tauri/src/lock.rs` | The lock of this PC, and asking for an administrator with `pkexec` |
| `src-tauri/src/icons` | Icons of programs, from the menu entries and icon themes on this computer |
| `src-tauri/packaging` | Desktop file and AppStream metadata |
| `src-tauri/ci` | Smoke test: the installed app against a made-up service |

`src-tauri` is a Cargo workspace of its own, so building the service on a server never needs WebKit.

## Commands for the pages

| Command | Answer |
| --- | --- |
| `request({ request: { cmd, ... } })` | The `ok` value of the service ([SOCKET.md](../docs/SOCKET.md)), or a message for people |
| `get_desktop_settings()` | `{ close_to_tray, notifications, autostart, tray_available }` |
| `set_desktop_settings({ settings })` | The same, after the change. Fields that are left out stay as they are |
| `save_csv({ name, text })` | `true` when saved, `false` when cancelled |
| `app_icons({ paths })` | `{ [path]: data URL or null }`, PNG or SVG, at most 500 paths at once |
| `lock_...` | The lock of this PC: the same commands and events as in the Windows app, listed in `src/remoteTypes.ts` |
| `remote_...` | The same commands and events as in the Windows app, listed in `src/remoteTypes.ts` |
| `problem_report()` | Text without app names, paths or addresses |

The event `nettle:locked` says that a change was refused because of the lock. The event `nettle:open` carries the name of the view to open, and `nettle:ask` the path of the new program whose notification was clicked, or null when it was about several.
