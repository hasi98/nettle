# Nettle 1.2 plan

Goal: fix what bothers people today, and see and control other computers from the Windows app.

## In this version

| Part | What it does |
| --- | --- |
| Remote tab | One screen for other computers: speeds, apps, connections, history, block, limit |
| Linux servers | Connect over SSH with the Windows SSH client. No new open port on the server |
| Windows PCs | Pair on the same network with a code. View only unless the owner allows changes |
| Firewall presets | One-click block lists, and a check of Windows Firewall against the public DISA STIG |
| Host names | Reverse DNS answers were never saved, so many addresses had no name |
| Window | Can be resized and maximised, and remembers its size |
| Export | Usage and connections to a CSV file |
| Problem report | Copies technical details without app names, addresses or history |

## Not in this version

- **Control over the internet between home PCs.** The connection library (iroh) supports it, but it needs a relay server. Added later without changing the protocol.
- **Ask before connecting, website and country blocking.** They need a new firewall engine.
- **Claims of STIG compliance.** The check covers the firewall settings Nettle can read. It is not a certification.

## Decisions

- **The controlled PC answers from the Nettle app, not the Windows service.** The service runs with full system rights and should not listen on the network. Remote control therefore works while Nettle is open or in the tray.
- **Nettle never handles SSH passwords.** It uses the user's keys or agent through `ssh.exe`.
- **No database change.** Version 1.1.1 can still open the history if someone goes back.
- **Off by default.** Nothing listens on the network until the user turns it on or adds a PC.
