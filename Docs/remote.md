# See and control other computers

The **Remote** tab shows other computers running Nettle: live speeds, apps, connections and history. If you are allowed to, you can also block apps, set speed limits and schedules, and use [Protection](protection.md) there.

There is no Nettle account and no Nettle server in between. Linux servers are reached through SSH. Desktop PCs, with Windows or Linux, talk to each other directly on the same network. Controlling a home PC over the internet is planned.

## Linux server

You need Nettle on the server ([install it](https://github.com/hasi98/nettle/blob/master/linux/README.md)) and an SSH key that logs in without asking for a password.

1. On the server, let your user use Nettle, then log out and in again:

   ```bash
   sudo usermod -aG nettle USER
   ```

2. In Nettle on Windows, open **Remote**, choose **Add computer**, then **Linux server**. Enter the address and user. Leave the key file empty to use your normal SSH key.
3. The first time, Nettle shows the server's fingerprint. Compare it with the one the server prints:

   ```bash
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

The server needs no extra open port. Nettle runs `nettle bridge` through Windows' own SSH client and never asks for or stores your server password.

To hand out a key that can only look, see [From another computer](https://github.com/hasi98/nettle/blob/master/linux/README.md#from-another-computer).

## Desktop PC on the same network

Windows and Linux PCs can pair with each other. A Windows PC needs Nettle 1.2 or newer. A Linux PC needs Nettle 0.2 or newer with its [desktop app](https://github.com/hasi98/nettle/blob/master/linux/README.md).

1. On the PC you want to control, open **Remote**, then **This PC**. Turn on **Allow remote control of this PC** and choose **Show code**.
2. On your own PC, choose **Add computer**, then **Desktop PC**. Pick the other PC and type the code.
3. The other PC asks its user: **View only**, **Allow changes** or **Refuse**.

If a firewall is on, on a Linux PC, **Remote > This PC** there shows the command that lets Nettle through. Nettle for Linux does not change the firewall itself.

Remote control works while Nettle is open or in the tray on both PCs. You can change or remove a paired PC at any time under **This PC**; it takes effect at once.

To stop the person at another desktop PC from undoing your changes, [lock it](lock.md). This works for Windows and Linux.

## What the other side can do

| | View only | Allow changes |
| --- | --- | --- |
| Speeds, apps, history | yes | yes |
| Sites and addresses the apps contacted, and blocked websites | yes | yes |
| See speed limits, automatic rules and Protection | yes | yes |
| Block and unblock apps, change speed limits, automatic rules and Protection | no | yes |
| Answer questions about new programs | no | yes |
| Files, screen, keyboard, other settings | no | no |

**Limits & schedules** of another computer needs Nettle 1.3 or newer there, or the Linux version that came with it. Times in its rules are the local time of that computer. **Protection** needs Nettle 1.4 or newer there, or Nettle for Linux 0.4. Blocking websites needs Nettle 1.5 or Nettle for Linux 0.5.

Be careful with **Allow only these countries** and the **VPN guard** on a computer you cannot walk to. They can cut off its internet. Nettle itself is never blocked, and neither is the SSH server on Linux, so you can turn them off again from here.

Only allow people you trust: the lists of contacted and blocked sites are private information.

## If it does not connect

| Problem | What to do |
| --- | --- |
| The other PC is not in the list | Both PCs must be on the same network, with Nettle running. Guest Wi-Fi often separates devices. On a Linux PC, its firewall (ufw, for example) can be in the way: **Remote > This PC** there shows what to run. |
| "Windows treats this network as public" | If it is your own network, set it to **Private** in Windows network settings. Nettle does not open itself on public networks. |
| The server does not accept your key | Try `ssh USER@ADDRESS` in PowerShell first. If that asks for a password, set up an SSH key. |
| Windows lets other users read the key file | SSH ignores such keys. Run the `icacls` command that Nettle shows. |
| The key has a passphrase | Load it into the Windows SSH agent with `ssh-add`. Nettle does not ask for passphrases. |
| The server's identity has changed | The server was reinstalled, or someone is between you and it. Find out which before you remove the old entry from `%APPDATA%\Nettle\known_hosts`. |

## Technical details

- **Encryption:** SSH for Linux servers. Between desktop PCs, [iroh](https://github.com/n0-computer/iroh) (QUIC with TLS 1.3), with a key pair for each PC. Relays and iroh's public servers are switched off.
- **Pairing:** the code is checked with SPAKE2, so someone listening on the network cannot work it out. It works once, for 10 minutes, and stops after 5 wrong tries.
- **Network on Windows:** when remote control of this PC is on, Nettle listens on one UDP port and announces the PC's name with multicast DNS. The Nettle service adds one Windows Firewall rule, `Nettle remote control`: only for Nettle, only from the local subnet, only on private and work networks. It is removed when you turn remote control off or uninstall Nettle.
- **Files on Windows:** `%APPDATA%\Nettle\remote.json` holds saved computers, paired PCs and this PC's key, which Windows encrypts for your user account. `%APPDATA%\Nettle\known_hosts` holds the servers you trusted. `%APPDATA%\Nettle\remote-icons` keeps app icons of paired PCs until you remove the PC. They come from that PC, never from the internet.
- **Messages:** see [the protocol](remote-protocol.md).
