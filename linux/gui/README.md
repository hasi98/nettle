# Nettle desktop app for Linux

The Nettle window: live speeds, connections, open ports, history, blocking, devices and alerts. It runs as your normal user and asks the service `nettled` for everything, so the service from the package `nettle-monitor` must run on the same computer.

## Install

```bash
sudo apt install ./nettle-monitor_*.deb ./nettle-monitor-gui_*.deb
sudo usermod -aG nettle $USER    # then log out and log in again
```

Needs WebKitGTK 4.1: Ubuntu 22.04, Debian 12 or newer. The AppImage works without installing, but also needs the service.

Members of the `nettle` group can see every user's traffic and block any app.

## Good to know

- **Tray.** With a tray, closing the window keeps Nettle running, so alerts still arrive. Quit with the tray menu, or turn this off in the settings. Without a tray (GNOME without the AppIndicator extension) closing the window quits.
- **Alerts** become desktop notifications while the app runs. Clicking one opens the alerts. If you turned on the user service `nettle-notify`, turn one of the two off, or each alert appears twice.
- **Start with the desktop** writes `~/.config/autostart/nettle-monitor-gui.desktop` and starts hidden. Start Nettle again from the menu to see the window.
- Settings of the app are in `~/.config/io.github.hasi98.Nettle/settings.json`. Settings of the service are in `/etc/nettle/config.json`.
- `NETTLE_SOCKET` sets another socket path, as for the `nettle` command.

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
| `problem_report()` | Text without app names, paths or addresses |

The event `nettle:open` carries the name of the view to open.
