# Nettle 1.4 (Windows) and 0.4 (Linux): decide who may connect

Three features, the same on both systems, on the PC itself, in the Linux command line and from Remote:

1. **Countries**: block all connections to and from chosen countries, with apps that are excepted.
2. **Ask before connecting**: a program that is new on this PC cannot use the internet until the user allows it.
3. **VPN guard**: internet only through the VPN. When the VPN drops, nothing leaks.

Everything is off until the user turns it on. App blocks stay as they are (Windows Firewall rules on Windows, the `rules` map on Linux).

## Engine

**Windows**: a new module over the Windows Filtering Platform (user mode, `Fwpm*`), no driver. One engine session with `FWPM_SESSION_FLAG_DYNAMIC`, own provider and sublayer, filters on `ALE_AUTH_CONNECT_V4/V6` and `ALE_AUTH_RECV_ACCEPT_V4/V6`. All filters go when the service ends, however it ends: Nettle must never leave a PC without internet. Changes are made in one transaction. Nettle never changes other providers' filters, and a permit of ours must not override a block of Windows Firewall or another product (no hard permits). All WFP calls sit behind a small trait, so that the decisions are tested with a fake.

**Linux**: eBPF, as today. Countries in an LPM trie, new programs through the existing app events and the connect hooks, VPN guard by interface.

**Never blocked by any of the three**: loopback, local network (as `is_local` of 1.3), DHCP, neighbour discovery, Nettle itself. On Linux also `sshd`, so that a server stays reachable.

**Order**: any block wins. An exception only cancels the feature it belongs to.

**Way out**: turning a feature off, "Clear all rules" / panic (turns all three off, keeps their settings), stopping the service, uninstalling.

**Damaged settings file**: say so, feature off, do not overwrite until the user saves.

**Locked Nettle**: looking is allowed. Changing anything and answering a question need the unlock. Active features keep working.

## 1. Countries

- Two-letter codes, at most 250. Both directions, all apps except `except_apps` (full paths, at most 64).
- Uses the country database Nettle already has. An address whose country is unknown is never blocked. Without a database: `available` false and `error` says that the country data must be turned on in Settings; nothing is downloaded without that existing setting.
- Ranges are read from the database, merged into the smallest list of prefixes, and rebuilt when the database is updated. Must be quick (seconds) for large selections, for example all countries but one, and light in memory. If the system refuses the list, keep the previous one and report the error.
- The DNS servers this computer is configured with are not blocked, otherwise nothing would work.
- Open connections to a newly blocked country are closed where the system allows it (Windows: IPv4 TCP; Linux: packets are dropped).
- `blocked_today`: blocked attempts per country and the last program, best effort, in memory.

## 2. Ask before connecting

- `mode` is `off` or `ask`. Turning it on allows every program that Nettle has already seen on this PC, plus the few parts of the system that need the network. Only programs that come later are asked about.
- A new program's connection is refused at once and a question appears. After **Allow** the program's next try works; the text says "If it does not connect by itself, try again in the program".
- Outgoing connections only. Incoming ones are the business of the system's own firewall.
- Answers: `allow` or `block`, `for`: `always` or `restart` (until the PC restarts). No answer: it stays blocked and the question stays in the list; it never expires into an allow.
- One question per program, however many tries. At most 100 waiting. An updated program that Nettle already treats as the same app is not asked about again; a different file that takes the path of an allowed program is best effort and documented.
- **Block** here is a decision of this feature and is separate from manual blocks.
- System parts that are never asked about are a short fixed list in the code with a reason each. Tools that run other people's commands (PowerShell, cmd, curl, wscript, mshta, rundll32, python, bash) are never on it.

## 3. VPN guard

- The user picks the network adapter of the VPN from a list (likely VPNs first) and the VPN's own program(s), suggested when known.
- On: internet traffic is allowed only through that adapter. The VPN's own programs may use any adapter. Local network stays open when `allow_lan` is true (the default).
- DNS outside the VPN is allowed only while the VPN is down, because the VPN program needs it to find its server. Say so in the docs.
- The adapter is remembered by a stable identity and name; many VPNs create it again on each connect. While it does not exist, internet is blocked.
- Turning it on shows clearly what will happen if the VPN is off right now.

## Answers and requests

```json
countries:  {"enabled":true,"codes":["CN","RU"],"except_apps":["C:\\a\\b.exe"],"available":true,"error":null,
             "data_date":1766600000,"ranges":9120,"blocked_today":[{"code":"CN","count":14,"last_app":"b.exe","last_time":1766600000}]}
ask:        {"mode":"ask","available":true,"error":null,
             "waiting":[{"id":7,"path":"C:\\x\\new.exe","name":"New App","publisher":"Example Ltd","remote_ip":"203.0.113.9",
                         "host":"example.com","country":"DE","port":443,"protocol":"tcp","first":1766600000,"last":1766600005,"tries":3}],
             "answers":[{"path":"C:\\x\\old.exe","name":"Old","allow":true,"until_restart":false,"time":1766600000,"known_before":false}]}
vpn_guard:  {"enabled":false,"adapter":"{guid} or name","adapter_name":"WireGuard","programs":["C:\\...\\vpn.exe"],"allow_lan":true,
             "available":true,"error":null,"adapter_up":true,"blocking":false,
             "adapters":[{"id":"…","name":"…","up":true,"likely_vpn":true,"program":null}]}
```
`publisher`, `host`, `country`, `program` can be null. `answers` lists programs allowed because they were known before with `known_before` true.

| Windows service | Socket, remote and `signed` command | Answer |
| --- | --- | --- |
| `GET /v1/countries` | `{"cmd":"countries"}` | countries |
| `PUT /v1/countries` `{enabled, codes, except_apps}` | `{"cmd":"countries_set","enabled":…,"codes":…,"except_apps":…}` | countries |
| `GET /v1/ask` | `{"cmd":"ask"}` | ask |
| `PUT /v1/ask` `{mode}` | `{"cmd":"ask_set","mode":"ask"}` | ask |
| `POST /v1/ask/answer` `{path, allow, for}` | `{"cmd":"ask_answer","path":…,"allow":true,"for":"always"}` | ask |
| `POST /v1/ask/forget` `{path}` | `{"cmd":"ask_forget","path":…}` | ask (the program is asked about again) |
| `GET /v1/vpn-guard` | `{"cmd":"vpn_guard"}` | vpn_guard |
| `PUT /v1/vpn-guard` `{enabled, adapter, programs, allow_lan}` | `{"cmd":"vpn_guard_set",…}` | vpn_guard |

`ask_answer` also changes an earlier answer. A new question is announced on the live stream that carries alerts today, as an alert of kind `ask` (id 0, not saved) with `path` and `name`; clients then read `ask`. An older Nettle answers with an error or 404; clients say that Nettle on that PC needs updating. Tauri commands on Windows: `get_countries`, `set_countries`, `get_ask`, `set_ask`, `answer_ask`, `forget_ask`, `get_vpn_guard`, `set_vpn_guard`, with the bodies above in camelCase arguments.

## Pages

The Firewall page gets one more sub-tab, **Protection**, in both apps with the same look, order and words. Three cards, each with a switch, one line on what it does and its state:

- **Ask before connecting**: waiting questions on top with Allow, Block and a small "until restart" choice; below, collapsed, the programs with an answer (search, change, ask again).
- **Blocked countries**: search and pick countries (flag and name), the chosen ones as removable chips, excepted apps, "Blocked today". Shortcut "Allow only these countries" that selects all others, with a warning.
- **VPN guard**: adapter, programs, local network switch, and state ("Protected", "VPN is off, internet is blocked").

A new question shows the same kind of popup as alerts, with **Allow** and **Block**. When Nettle is locked the popup opens Nettle to unlock it. The Apps list marks an app that waits for an answer. Remote: the same tab, read only when that PC only allows looking.

Plain English, short, 860x560 to 2560x1440, light and dark, keyboard and screen reader labels.

## Command line (Linux)

`nettle countries`, `nettle countries block CN RU`, `nettle countries unblock CN`, `nettle countries except firefox [--remove]`, `nettle countries off`; `nettle ask`, `nettle ask on|off`, `nettle ask allow|block APP [--until-restart]`, `nettle ask forget APP`; `nettle vpn-guard`, `nettle vpn-guard on --adapter wg0 [--program …] [--no-lan]`, `nettle vpn-guard off`. All with `--json`. `nettle status` shows what is on and how many questions wait. Where a server could lock its owner out, the command warns first.
