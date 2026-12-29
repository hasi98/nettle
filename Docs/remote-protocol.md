# Remote protocol 1

The same requests work for a Linux server and a desktop PC with Windows or Linux. Only the transport differs.

| | Linux server | Desktop PC |
| --- | --- | --- |
| Transport | `ssh host nettle bridge`, one JSON message per line | iroh QUIC, ALPN `nettle/remote/1`, one stream per request |
| Who may connect | SSH login that is root or in the `nettle` group | Paired PCs only |
| View only | `nettle bridge --read-only` | Set per paired PC on the controlled PC |

## Messages

The Linux bridge first prints a greeting. Clients skip any earlier lines, which can come from login scripts:

```json
{"nettle_bridge":1,"version":"0.1.0","os":"linux","name":"myserver","can_control":true}
```

Then each line is a request with an `id`, answered with the same `id`:

```json
{"id":7,"request":{"cmd":"status"}}
{"id":7,"ok":{"version":"0.1.0"}}
{"id":7,"error":"No app matches \"x\"."}
```

A desktop PC gives the same greeting fields as the answer to `{"cmd":"hello"}`. `os` is `windows` or `linux`. Over QUIC a stream carries one request object and one reply (`{"ok":...}` or `{"error":"..."}`), both ended by closing that side of the stream. Messages are limited to 512 KiB for requests and 4 MiB for replies. Before 1.5.0 on Windows and 0.5.0 on Linux, requests were limited to 64 KiB.

## Requests

Speeds are bytes per second, sizes are bytes, and times are Unix seconds. `app` is the full program path from `apps`.

| Request | Answer | Changes something |
| --- | --- | --- |
| `{"cmd":"status"}` | `version, uptime_secs, today_bytes_down, today_bytes_up, down_bps, up_bps, blocked_apps, limited_apps` | |
| `{"cmd":"live"}` | `ts, total_down_bps, total_up_bps, apps: [{exe_path, name, down_bps, up_bps}]` | |
| `{"cmd":"apps"}` | `apps: [{app_id, name, exe_path, today_bytes_down, today_bytes_up}]` | |
| `{"cmd":"usage","app":null,"days":7}` | `from, apps: [{name, exe_path, bytes_down, bytes_up}], by_day: [{day, bytes_down, bytes_up}]` | |
| `{"cmd":"connections","app":null,"limit":200}` | `connections: [{app, proto, remote_addr, remote_port, domain, domain_source, country, organization, service, first_seen, last_seen, bytes_down, bytes_up}]` | |
| `{"cmd":"rules"}` | `rules: [{app_name, exe_path, direction, action, expires_at, enabled}]` | |
| `{"cmd":"limits"}` | `limits: [{app, exe_path, download_bps, upload_bps}], error` | |
| `{"cmd":"computer_limit"}` | `download_bps, upload_bps, active_download_bps, active_upload_bps, source, available, error` | |
| `{"cmd":"auto_rules"}` | `rules: [RULE], error` | |
| `{"cmd":"countries"}` | `COUNTRIES` | |
| `{"cmd":"ask"}` | `ASK` | |
| `{"cmd":"vpn_guard"}` | `VPN_GUARD` | |
| `{"cmd":"sites"}` | `SITES` | |
| `{"cmd":"sites_check","name":"example.com"}` | `name, blocked, reason, entry` | |
| `{"cmd":"icon","app":PATH}` | `png` (base64, or null). Desktop PCs only | |
| `{"cmd":"lock"}` | `available, locked, open_until, owner: {id, name}, has_passcode, wait_until, admin_account`. `available` is false if that PC cannot be locked, for example with the portable app. An older Nettle answers with an error | |
| `{"cmd":"lock_challenge"}` | `service, nonce, key, signature` | |
| `{"cmd":"lock_request"}` | `{}`. Asks the user there to let this PC manage the lock. Desktop PCs only | yes |
| `{"cmd":"signed","command":TEXT,"nonce":HEX,"signature":HEX}` | the answer of the command | yes |
| `{"cmd":"block","app":PATH,"directions":["in","out"],"seconds":null}` | `app, exe_path, expires_at` | yes |
| `{"cmd":"unblock","app":PATH}` | `app, exe_path` | yes |
| `{"cmd":"limit","app":PATH,"down":N,"up":N,"off":false}` | `app, exe_path, download_bps, upload_bps` | yes |
| `{"cmd":"computer_limit_set","down":N,"up":N}` | as `computer_limit` | yes |
| `{"cmd":"auto_rule_save","rule":RULE}` | the saved `RULE` | yes |
| `{"cmd":"auto_rule_delete","id":3}` | `{}` | yes |
| `{"cmd":"countries_set","enabled":true,"codes":["CN"],"except_apps":[PATH]}` | `COUNTRIES` | yes |
| `{"cmd":"ask_set","mode":"ask"}` | `ASK` | yes |
| `{"cmd":"ask_answer","path":PATH,"allow":true,"for":"always"}` | `ASK` | yes |
| `{"cmd":"ask_forget","path":PATH}` | `ASK` | yes |
| `{"cmd":"vpn_guard_set","enabled":true,"adapter":ID,"programs":[PATH],"allow_lan":true}` | `VPN_GUARD` | yes |
| `{"cmd":"sites_set","enabled":true,"blocked":["youtube.com"],"allowed":[],"lists":["ads"],"block_encrypted_dns":false}` | `SITES` | yes |
| `{"cmd":"panic"}` | `blocks, limits` | yes |

`limit` changes only the directions given. `off` removes both. `panic` also turns off the limit of the whole computer and all automatic rules, which stay saved. From Nettle 1.4 the same goes for the features of Protection. Answers can contain extra fields, which clients ignore.

## Limits and schedules

From Nettle 1.3 for Windows and the Linux version that came with it. An older Nettle answers these requests with an error that starts with `Unknown request.`

`computer_limit_set` always sets both directions, and `null` means no limit in that direction. `source` tells what sets the limit that works now: `manual`, `auto` (a rule) or `null` (none).

A `RULE` to save:

```json
{"id":3,"name":"Night","enabled":true,
 "target":{"kind":"apps","apps":["C:\\Games\\game.exe"]},
 "when":{"kind":"schedule","days":[1,2,3,4,5],"from":"22:00","to":"07:00"},
 "then":{"kind":"block"}}
```

- `id` is `null` for a new rule.
- `target` can also be `{"kind":"computer"}`, which can only be limited, not blocked.
- From Nettle 1.5 for Windows and 0.5 for Linux, `target` can also be `{"kind":"websites","sites":["youtube.com"]}`, with 1 to 100 names, only with a schedule and `block`. The names are in lower case, without `www.`, address or path. An older Nettle answers such a rule with an error that starts with `Unknown request.`
- `days` are the days on which the time starts, 1 is Monday. Times are the local time of the PC that has the rule. If `to` is earlier than `from`, the time ends the next day. If both are the same, the rule works the whole day, from midnight to midnight.
- `when` can also be `{"kind":"allowance","bytes":N,"period":"day","reset_day":1}`. `period` is `day`, `week` or `month`. `reset_day` is 1 to 7 for a week and 1 to 31 for a month.
- `then` can also be `{"kind":"limit","down":N,"up":N}`, where one of the two may be `null`.

Rules in answers also have `app_names, active, next_change, used_bytes, period_start, period_end, error`.

## Protection

From Nettle 1.4 for Windows and Nettle for Linux 0.4. An older Nettle answers these requests with an error that starts with `Unknown request.`

`COUNTRIES`:

```json
{"enabled":true,"codes":["CN","RU"],"except_apps":["C:\\a\\b.exe"],"available":true,"error":null,
 "data_date":1766600000,"ranges":9120,"blocked_today":[{"code":"CN","count":14,"last_app":"b.exe","last_time":1766600000}]}
```

`ASK`:

```json
{"mode":"ask","available":true,"error":null,
 "waiting":[{"id":7,"path":"C:\\x\\new.exe","name":"New App","publisher":"Example Ltd","remote_ip":"203.0.113.9",
             "host":"example.com","country":"DE","port":443,"protocol":"tcp","first":1766600000,"last":1766600005,"tries":3}],
 "answers":[{"path":"C:\\x\\old.exe","name":"Old","allow":true,"until_restart":false,"time":1766600000,"known_before":false}]}
```

`VPN_GUARD`:

```json
{"enabled":false,"adapter":"{guid}","adapter_name":"WireGuard","programs":["C:\\x\\vpn.exe"],"allow_lan":true,
 "available":true,"error":null,"adapter_up":true,"blocking":false,
 "adapters":[{"id":"{guid}","name":"WireGuard","up":true,"likely_vpn":true,"program":null}]}
```

- `codes` are the blocked countries, as two letters, at most 250. "Allow only these countries" is sent as all the others. `except_apps` and `programs` hold at most 64 full paths each.
- `mode` is `ask` or `off`. `for` is `always` or `restart`, which means until that PC restarts. `ask_answer` also changes an earlier answer, and `ask_forget` removes it, so that the program is asked about again. Answers with `known_before` are programs that Nettle had seen before the feature was turned on.
- `publisher`, `host`, `country`, `program`, `adapter` and `adapter_name` can be `null`.
- `adapter` is the `id` of one of the `adapters`. `blocking` is true while the VPN is down and the internet is blocked because of it.
- `available` is false if a feature cannot work on that PC now, and `error` says why. `error` can also be set while a feature is on and has a problem.
- Names, paths, publishers and hosts come from programs and from the network. Show them as text only.

## Blocked websites

From Nettle 1.5 for Windows and Nettle for Linux 0.5. An older Nettle answers these requests with an error that starts with `Unknown request.`

`SITES`:

```json
{"enabled":true,"blocked":["youtube.com"],"allowed":["example.com"],"block_encrypted_dns":false,
 "available":true,"error":null,"note":null,
 "lists":[{"id":"ads","name":"Ads and trackers","author":"HaGeZi","url":"https://github.com/hagezi/dns-blocklists",
           "licence":"GPL-3.0","on":true,"state":"ready","domains":100899,"skipped":0,"updated":1766600000,"error":null}],
 "scheduled":["youtube.com"],"blocked_today":412,
 "recent":[{"name":"ads.example","count":14,"reason":"list","entry":"ads","last":1766600000}]}
```

- `sites_set` always sets everything. `lists` holds the ids of the block lists that are on. At most 500 names each in `blocked` and `allowed`. Names include their subdomains. That PC normalises them, and answers with an error that names the first one it refuses and why.
- `state` is `off`, `loading`, `ready` or `failed`. It is `off` for all lists while `enabled` is false. `ready` with an `error` means that the last update failed and the last copy is in use. The `error` of a list is only the reason, such as `no answer`. `skipped` counts lines that cannot be used.
- `reason` is `list`, `user`, `schedule` or `encrypted_dns`. `entry` is the id of the list, or the website that the name belongs to.
- `scheduled` are the websites that automatic rules block now, also while `enabled` is false.
- `sites_check` for a website that the user allowed answers `blocked: false` with the reason `user` and the entry.
- `recent` holds the last 100 blocked names. They are private, like the names in `connections`, and are sent under the same conditions.
- Names, lists and links come from another computer. Show them as text only, and open only `https` links.

## A locked PC

Windows (Nettle 1.2) and Linux (Nettle for Linux 0.2) use the same messages, so each can manage the lock of the other. `admin_account` tells whether the person using that PC is an administrator: on Windows an account in the Administrators group, on Linux root or an account in the group `sudo`, `wheel` or `admin`.

A locked PC answers changes with the error `Nettle is locked on this PC.` The PC that manages it then asks for a `lock_challenge`, checks it against the service key it saw first, and sends the change again as `signed`. `command` is the JSON text of the change. The Ed25519 signature uses the endpoint key of the managing PC and covers the service key, the nonce and the command. A nonce works once.

Two commands only work signed: `{"cmd":"lock_passcode","sealed":{…}}`, where the passcode is encrypted for the service or `sealed` is null, and `{"cmd":"lock_off"}`.

## Pairing two desktop PCs

ALPN `nettle/pair/1`. The controlled PC shows an 8-digit code that works once, for 10 minutes, and stops after 5 wrong tries.

1. Both run SPAKE2 with the code, bound to both endpoint keys. A PC in the middle cannot test guesses or reuse the exchange.
2. The PC that typed the code proves it first. The controlled PC then proves it too.
3. The controlled PC asks its user: view only, allow changes, or refuse. Only then is the other PC saved.
