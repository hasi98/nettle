# Nettle 1.6 (Windows) and 0.6 (Linux): modes and speed priorities

0. **Protection is easier to find** (feedback from the first hand test).
1. **Speed priorities**: programs that give way when others need the connection.
2. **Modes**: Gaming, Work and Hotspot. One switch for several settings, also by itself.

Everything is off until the user turns it on. All rules of behaviour of 1.4 and 1.5 stay: any block wins, the strictest limit wins, never leave a PC without internet, damaged files are not overwritten, locked Nettle only shows, panic turns it off, the service stopping turns it off.

## Protection is easier to find

- Protection is a page of its own in the top bar, next to Firewall, and no longer a tab of Firewall. Everything that led to the tab (popups, links, remote PCs) leads to the page.
- It opens with four tiles: Websites & ads, Countries, Ask before connecting, VPN guard. Each has a name, one line about what it does, its state in words, and its switch where turning it on needs no choice first. A click opens only that part, with a way back. From 1.6 there are tiles for Modes and Priorities too.
- Websites & ads starts with one switch, **Block ads and trackers**: it turns the list `ads` on, and blocking websites with it. Turning it off turns off `ads`, `ads-strict` and `adguard`, and nothing else. The lists stand under "More lists", closed at first, open if one other than `ads` is on.
- Connections has **Block this website** for a connection whose host name is known. It names the website that will be blocked, and can be undone at once. If websites are off, it says that it turns them on.
- Switches keep their size next to long texts.

## Speed priorities

Each program is **Normal** (default), **High** or **Low**. Low programs share what the others leave.

A priority only helps when packets wait in this PC and not in the router. So Nettle has to know the speed of the connection: the user enters it once, for download and upload. No speed test in this version. Without the two numbers, priorities cannot be turned on, and the page says why.

No new packet engine. A controller in the service sets the shared limit of the Low programs again and again:

- `room` = 90 % of the entered speed, or the whole computer limit if that is lower.
- `others` = what the programs that are not Low use now, for each direction.
- Limit of Low = `room - others`, never below a floor of 5 % of `room` or 64 KiB/s, whichever is higher.
- Down at once, up slowly (at most a fifth of `room` per second), so that it does not swing.
- While a High program uses the internet (now, or in the last 10 seconds), Low also gets at most half of `room`, so that calls and games find short queues.
- Normal and High programs are never slowed by this.
- When nothing competes, Low gets all of `room`.
- If the measurements stop for 3 seconds, the extra limits are taken away.

Pure logic in a shared crate (`nettle-priority`, identical in `crates/` and `linux/crates/`), tested with simulated traffic: no swinging, no starving, fast enough when a call starts.

Limits per app of the user stay in force inside this. Windows: through the per-app limiter as one more group, next to `set_auto`. Today every change of a rate stops the limiter and starts a new one; the rate of a running group has to change in place, without a gap. Its bound of 256 flows is too small for a torrent program; raise and measure it first. Linux: through the buckets of `rules`.

To check before writing code: how often the rates can be read on both systems (aim: 4 times a second), and the effect of the 250 ms queue of the per-app limiter on Low programs.

Honest limits for the docs: downloads are slowed after they arrived at the router, so they work less exactly than uploads. Other devices in the home are not seen.

## Modes

A mode is a layer over the user's settings. It never changes them: leaving the mode brings back exactly what was there. Only one mode is active.

| Mode | Starts by itself (if allowed) | What it does at first |
| --- | --- | --- |
| Gaming | a chosen program runs | the game is High; known launchers, updaters and cloud storage are Low; no popups of Nettle |
| Work | on a schedule | chosen call and office programs are High, chosen ones are Low; chosen websites are blocked |
| Hotspot | the system calls the network metered | chosen programs may not use the internet; block list downloads and update checks of Nettle wait; shows the data used since it started |

- The user can edit what each mode does. Suggestions are never applied without a look at them.
- The first start of a mode shows what will change.
- A mode that started by itself ends when its reason ends. One that was started by hand ends by hand, or after a chosen time.
- Hotspot blocks go through the same path as the blocks of automatic rules. System programs cannot be chosen.
- Questions about new programs still appear in Gaming mode if `ask` blocks until an answer, because hiding them would break a program silently.
- Metered network: `NetworkInformation` cost on Windows, the `Metered` property of NetworkManager on Linux. Without NetworkManager only by hand.

Gaming mode uses the packet driver as soon as a priority is active. How anti-cheat programs react to it is unknown and has to be found out by hand and written into the docs. Until then, the page warns about it, and a game with a known problem gets the mode without priorities.

## Answers and requests

```json
priorities: {"enabled":true,"download_bps":12500000,"upload_bps":2500000,
             "apps":[{"path":"C:\\game.exe","level":"high"},{"path":"C:\\sync.exe","level":"low"}],
             "available":true,"error":null,"active":true,"high_active":false,
             "low_download_bps":4000000,"low_upload_bps":800000}
modes: {"active":{"id":"gaming","since":1766600000,"until":null,"by":"program","app":"C:\\game.exe","used_bytes":0},
        "metered":false,"note":null,"error":null,
        "modes":[{"id":"gaming","auto":false,"programs":[],"schedule":null,"high":[],"low":[],"blocked":[],
                  "websites":[],"quiet":true}]}
```

- The speeds are bytes per second, the entered speed of the connection, and null until entered. `low_…_bps` is what Low programs get now, null while nothing is limited. At most 64 programs.
- `active` of the modes is null without a mode. `by`: `hand`, `program`, `schedule`, `network`. `metered` is null if the system does not tell. `used_bytes` counts from the start of the mode, without local traffic.
- A mode: `auto` lets it start by itself. `programs` start Gaming, `schedule` (`{"days":[1],"from":"09:00","to":"17:00"}`, as in automatic rules) starts Work, the network starts Hotspot; the others ignore the field and keep it empty. `quiet`: no popups of Nettle except questions about new programs. The three modes always exist.
- `high` and `low` of the active mode win over the saved levels of the same programs; the other saved ones apply only if `enabled`. They need the two speeds; without them the rest of the mode works, and `note` says what is missing.
- A mode that started by itself and was stopped by hand stays off until its reason has ended once. A mode started by hand wins over one that would start by itself. If several could start: Hotspot, then Gaming, then Work.
- After a restart of the service, a mode started by hand goes on if its time is not over.

| Windows service | Socket, remote and `signed` command | Answer |
| --- | --- | --- |
| `GET /v1/priorities` | `{"cmd":"priorities"}` | priorities |
| `PUT /v1/priorities` `{enabled, download_bps, upload_bps, apps}` | `{"cmd":"priorities_set",…}` | priorities |
| `GET /v1/modes` | `{"cmd":"modes"}` | modes |
| `PUT /v1/modes` (one mode, all fields) | `{"cmd":"mode_save","mode":{…}}` | modes |
| `POST /v1/modes/start` `{id, minutes}` (`minutes` null: until stopped) | `{"cmd":"mode_start",…}` | modes |
| `POST /v1/modes/stop` | `{"cmd":"mode_stop"}` | modes |

Changing requests always carry all fields. Tauri commands: `get_priorities`, `set_priorities`, `get_modes`, `save_mode`, `start_mode`, `stop_mode`. Files: `priorities.json`, `modes.json`. Nettle itself and system programs cannot be Low or blocked.

## Order of work

1. Shared crate for the controller, with simulated traffic.
2. Windows service, then a live test with one PC.
3. Linux service and command line (`nettle priority`, `nettle mode`), with an end to end test.
4. Pages on both systems, remote requests and signed commands.

## After this

- **Remote control over the internet** (1.7 / 0.7): iroh already supports it, the protocol stays. Needs a small relay that only passes on encrypted data. Where it runs, what it costs and who may use it is a decision of its own.
- **`nettle remote`**: manage other PCs from the Linux command line, with the same pairing.
