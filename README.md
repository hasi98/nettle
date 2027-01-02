<div align="center">
  <img src="ui/src-tauri/icons/128x128.png" alt="Nettle logo" width="96" height="96" />
  <h1>Nettle</h1>
  <h3>See what your apps do on the network. Block or slow down the ones you choose.</h3>
  <p>A free, open-source network monitor and app firewall for <strong>Windows</strong> and <strong>Linux</strong>.<br />No account. No cloud. No telemetry.</p>
  <p>
    <a href="https://github.com/hasi98/nettle/releases/latest"><img src="https://img.shields.io/badge/Download-Windows-2ea44f?style=for-the-badge" alt="Download for Windows" /></a>
    <a href="https://github.com/hasi98/nettle/releases/tag/linux-v0.2.0"><img src="https://img.shields.io/badge/Download-Linux-2ea44f?style=for-the-badge" alt="Download for Linux" /></a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/Windows-10%20%7C%2011-2c6fb3?style=flat-square" alt="Windows 10 and 11" />
    <img src="https://img.shields.io/badge/Linux-5.15%2B-2c6fb3?style=flat-square" alt="Linux 5.15 or newer" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-3f8a5e?style=flat-square" alt="License: GPL-3.0-or-later" /></a>
    <img src="https://img.shields.io/badge/Built%20with-Rust%20%2B%20Tauri-5551b8?style=flat-square" alt="Built with Rust and Tauri" />
  </p>
  <p>
    <a href="#what-you-can-do">Features</a> ·
    <a href="#get-nettle">Install</a> ·
    <a href="#privacy">Privacy</a> ·
    <a href="#questions">Questions</a> ·
    <a href="#guides">Guides</a> ·
    <a href="CHANGELOG.md">What's new</a>
  </p>
</div>

![Live graph of the download speed of each app](Docs/screenshots/traffic.png)

## What you can do

| | |
| --- | --- |
| 📈 **See your traffic** | A live graph for each app, a world map, and the history by app, host and country |
| 🚫 **Block apps** | Incoming, outgoing or both, for good or for a limited time |
| 🐢 **Limit speed** | Separate download and upload limits for each app |
| 🛡️ **Decide who may connect** | Ask about new programs, block countries, or use the internet only through your VPN |
| 🧹 **Block websites, ads and trackers** | In all programs, with your own list, block lists, or on a schedule |
| 🔎 **Understand connections** | "Amazon server" and "Web (encrypted)" next to the bare address and port |
| 🖥️ **Control other computers** | Your servers and PCs in one window, on Windows and Linux |
| 🔒 **Lock it** | Others can look, but not change blocks, limits and settings |
| 📡 **Find devices** | What is on your local network, and who made it |
| 🔔 **Get alerts** | New apps, unusual peaks, new devices, and your data plan |

### Modes and speed priorities in Windows 1.6

Use the menu next to the Nettle logo or the system tray to switch modes. Choose **Normal** to return to your usual settings. You can edit each mode under **Protection → Modes**.

| Mode | What you can do |
| --- | --- |
| **Gaming** | Review detected games the first time you switch to Gaming, or add games yourself. You can start Gaming automatically when a selected game opens. Discord and TeamSpeak can also get High priority without starting Gaming on their own. |
| **Work** | Pick workdays and hours, block distracting apps and websites, and quiet notifications. Nettle still shows questions that need an answer. |
| **Hotspot** | Block data-heavy apps while tethering. Nettle waits until the mode ends to download block lists and check for updates. |

For bandwidth priorities, first enter your plan’s download and upload speeds under **Protection → Speed priorities**. Put games and calls in **High** and background downloads in **Low**. Low-priority apps share the bandwidth left over when other apps are busy. Apps you leave unassigned start at **Normal** priority.

Gaming priorities use a packet driver. Compatibility with individual anti-cheat systems is unverified.

### Your computers in one window

See and control Linux servers over SSH, and pair the desktop PCs on your network with an 8-digit code. Remote control of your own PC is off until you turn it on. [How it works](Docs/remote.md)

![Live speeds and apps of a Linux server in the Remote tab](Docs/screenshots/remote.png)

### A lock for shared and family PCs

The person using the PC sees everything but cannot change it. You make changes from your own PC, or open the lock with a passcode or an administrator. For a child, use a normal account, because an administrator can always remove the lock. [Set it up](Docs/lock.md)

![The Linux app with the lock on: "You can look at everything. Changes need permission."](Docs/screenshots/linux-lock.png)

<details>
<summary><strong>More pictures</strong></summary>

**Connections in plain words**

![Connections with names, countries, owners and what each port is used for](Docs/screenshots/connections.png)

**Firewall presets (Windows)**

![Firewall presets and the check of the Windows Firewall settings](Docs/screenshots/firewall.png)

</details>

<sub>The pictures show the real app with sample data.</sub>

## Get Nettle

### Windows

1. Download `Nettle_<version>_x64-setup.exe` from the [latest release](https://github.com/hasi98/nettle/releases/latest).
2. Check the file. Compare the result with the matching line in `SHA256SUMS.txt` from the same page, and do not run the file if they differ:
   ```powershell
   Get-FileHash .\Nettle_*_x64-setup.exe -Algorithm SHA256
   ```
3. Run it as administrator. Nettle needs this to measure traffic and to block apps.

> [!NOTE]
> The installer is not signed yet, so Windows shows **"Windows protected your PC"**. After you have checked the file, choose **More info → Run anyway**.

### Linux

Nettle for Linux is a background service, the `nettle` command and a desktop app. **Version 0.2 is new. Try it first on a computer you can reach in another way.**

You need Linux 5.15 or newer, on 64-bit Intel/AMD or ARM. RHEL 9, Rocky Linux 9 and AlmaLinux 9 have an older kernel and do not work.

On **Ubuntu 22.04, Debian 12 or newer**:

1. Download `nettle-monitor_0.2.0_amd64.deb` (the service) and `nettle-monitor-gui_0.2.0_amd64.deb` (the desktop app) from the [Linux release](https://github.com/hasi98/nettle/releases/tag/linux-v0.2.0). For ARM, take the two files that end in `arm64.deb`.
2. Install the service, then the app:
   ```bash
   sudo apt install ./nettle-monitor_0.2.0_*.deb
   sudo apt install ./nettle-monitor-gui_0.2.0_*.deb
   ```
3. Allow yourself to use Nettle, then log out and in again:
   ```bash
   sudo usermod -aG nettle $USER
   ```
   Everyone in the group `nettle` can see the traffic of all users and block any app.

**On a server**, install only the service. **On other distributions**, use the `.tar.gz` for the service and the AppImage for the app. The [Linux guide](https://github.com/hasi98/nettle/blob/master/linux/README.md#install) has the steps.

The `nettle` command comes with the service:

```bash
nettle top                       # who is using the network right now
nettle block firefox --for 30m   # block an app for half an hour
nettle limit steam --down 2M     # at most 2 MB per second
nettle ports --public            # what can other computers reach?
```

It also shows traffic by service, container and user.

### Windows and Linux compared

| | Windows | Linux |
| --- | :---: | :---: |
| Desktop app: traffic, map, history, connections | ✅ | ✅ |
| Block apps and limit speed | ✅ | ✅ |
| Ask about new programs, block countries, VPN guard | ✅ | ✅ |
| Block websites, ads and trackers | ✅ | ✅ |
| Alerts, data plan and devices | ✅ | ✅ |
| Remote and lock | ✅ | ✅ |
| Modes and speed priorities | 1.6 | – |
| Firewall presets and Windows Firewall check | ✅ | – |
| Terminal command, also for servers | – | ✅ |
| Traffic by service, container and user | – | ✅ |
| Open ports, and numbers for Prometheus | – | ✅ |

## Privacy

Your history stays in a database on your own computer. There is no Nettle account, and no Nettle server between your computers.

Nettle contacts others only to look up the name of an address, to download the country lists each month, and to check for a new version. You can turn off each of these in **Settings**. Lists that block ads and malware are downloaded only if you turn them on. [Everything Nettle for Windows sends and changes](Docs/how-it-works.md)

## Code signing policy

The downloads are not signed yet. We are applying for free code signing for the Windows installer: *Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).*

- **Committers, reviewers and approvers:** [hasi98](https://github.com/hasi98)
- **Privacy:** [Privacy policy](PRIVACY.md)

## Questions

<details>
<summary><strong>Is it really free?</strong></summary>

Yes. Nettle is open source under the GPL, without ads, accounts or paid features.
</details>

<details>
<summary><strong>I blocked something important. How do I undo it?</strong></summary>

Choose **Clear all rules** on the **Firewall** page. If the app does not open, run this in PowerShell as administrator:

```powershell
& "C:\Program Files\Nettle\nettle-service.exe" panic
```

This removes all blocks and speed limits and turns automatic rules and everything in **Protection** off, also if the service does not work.

On Linux, run `sudo nettle panic`. More help is in [Troubleshooting](Docs/troubleshooting.md).
</details>

<details>
<summary><strong>Can a program get around a block or a limit?</strong></summary>

A block applies to one program file, so another program, or a copy in another place, is not covered. Speed limits manage bandwidth and do not promise that every packet is slowed down. Nettle does not replace an antivirus.
</details>

<details>
<summary><strong>Does it block all ads?</strong></summary>

No. It blocks most ads and trackers in all programs, not only in the browser. Ads that come from the same address as the content stay, such as those on YouTube, on Facebook and in search results. An empty space can stay where an ad was. A browser extension such as uBlock Origin removes more, and both work well together. [More about this](Docs/protection.md#websites)
</details>

<details>
<summary><strong>Why does a host name say "likely"?</strong></summary>

It was looked up from the address and can differ from the website you opened.
</details>

<details>
<summary><strong>Does it run on macOS?</strong></summary>

No. Nettle uses parts of Windows and Linux that macOS does not have.
</details>

## Guides

[Remote](Docs/remote.md) · [Lock](Docs/lock.md) · [Speed limits](Docs/speed-limits.md) · [Protection](Docs/protection.md) · [Troubleshooting](Docs/troubleshooting.md) · [How Nettle for Windows works](Docs/how-it-works.md) · [Remote protocol](Docs/remote-protocol.md) · [Linux](https://github.com/hasi98/nettle/blob/master/linux/README.md)

## Help and contribute

Found a bug or missing something? [Open an issue](https://github.com/hasi98/nettle/issues). **Copy problem report** in Settings adds the technical details, without app names, addresses or history. Please report security problems privately, as described in [SECURITY.md](SECURITY.md).

If Nettle helps you, a ⭐ helps other people find it.

You can also [support Nettle on Ko-fi](https://ko-fi.com/nettleapp) to help fund bug fixes and new features.

<details>
<summary><strong>Build it yourself (Windows)</strong></summary>

You need Windows 10 or 11 x64, Rust with Cargo, Node.js and npm.

```powershell
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
./scripts/stage-sidecar.ps1
cd ui
npm ci
npm test
npm run tauri build -- --bundles nsis
```

For a portable version, run `scripts/build-portable.ps1`.

| Folder | What it is |
| --- | --- |
| [crates/nettle-core](crates/nettle-core) | Capture types, database, alerts and names |
| [crates/nettle-service](crates/nettle-service) | The Windows service: measuring, firewall, speed limits and devices |
| [crates/nettle-lock](crates/nettle-lock) | The signed messages of the lock |
| [ui](ui) | The app, with Tauri, React and TypeScript |

</details>

## License

Nettle is licensed under [GPL-3.0-or-later](LICENSE). [Third-party notices](THIRD-PARTY-NOTICES.txt) lists the libraries.

Country and network data: [DB-IP](https://db-ip.com) IP to City Lite and IP to ASN Lite, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Flags: [flag-icons](https://github.com/lipis/flag-icons) (MIT). Speed limits on Windows: [WinDivert](https://github.com/basil00/WinDivert) (LGPL-3.0 or GPL-2.0).
