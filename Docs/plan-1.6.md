# Nettle 1.6 (Windows) and 0.6 (Linux): modes and speed priorities

Status: a plan. Building starts after 1.3 to 1.5 are tested by hand, as everything here stands on their speed limiter.

1. **Speed priorities**: programs that give way when others need the connection.
2. **Modes**: Gaming, Work and Hotspot. One switch for several settings, also by itself.

Everything is off until the user turns it on. All rules of behaviour of 1.4 and 1.5 stay: any block wins, the strictest limit wins, never leave a PC without internet, damaged files are not overwritten, locked Nettle only shows, panic turns it off, the service stopping turns it off.

## Speed priorities

Each program is **Normal** (default), **High** or **Low**. Low programs share what the others leave.

A priority only helps when packets wait in this PC and not in the router. So Nettle has to know the speed of the connection: the user enters it once, for download and upload. No speed test in this version. Without the two numbers, priorities cannot be turned on, and the page says why.

No new packet engine. A controller in the service sets the shared limit of the Low programs again and again:

- `room` = 90 % of the entered speed, or the whole computer limit if that is lower.
- `others` = what the programs that are not Low use now, for each direction.
- Limit of Low = `room - others`, never below a floor of 5 % of `room` or 64 KiB/s, whichever is higher.
- Down at once, up slowly (at most a fifth of `room` per second), so that it does not swing.
- While High programs are active, Normal programs get at most 80 % of `room` together. Without High programs, Normal is never slowed.
- When nothing competes, Low gets all of `room`.
- If the measurements stop for 3 seconds, the extra limits are taken away.

Pure logic in a shared crate (`nettle-priority`, identical in `crates/` and `linux/crates/`), tested with simulated traffic: no swinging, no starving, fast enough when a call starts.

Limits per app of the user stay in force inside this. Windows: through the per-app limiter as one more group, next to `set_auto`. Its bound of 256 flows is too small for a torrent program; raise and measure it first. Linux: through the buckets of `rules`.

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

## Order of work

1. Shared crate for the controller, with simulated traffic.
2. Windows service, then a live test with one PC.
3. Linux service and command line (`nettle priority`, `nettle mode`), with an end to end test.
4. Pages on both systems, remote requests and signed commands.

## After this

- **Remote control over the internet** (1.7 / 0.7): iroh already supports it, the protocol stays. Needs a small relay that only passes on encrypted data. Where it runs, what it costs and who may use it is a decision of its own.
- **`nettle remote`**: manage other PCs from the Linux command line, with the same pairing.
