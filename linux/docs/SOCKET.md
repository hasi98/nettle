# Socket requests

`nettle` and `nettled` talk over a Unix socket: one JSON request line per connection, answered with `{"ok": ...}` or `{"error": "..."}`. `nettle bridge` carries the same requests over SSH. Speeds are bytes per second, sizes are bytes, times are Unix seconds. `app` in a request is a path, a name, or part of a name. A request can be up to 512 KiB.

Answers may gain fields at any time. Clients ignore fields they do not know. Nothing here may be renamed or removed, because the Windows app uses it.

## Monitoring

| Request | Answer |
| --- | --- |
| `status` | `version, uptime_secs, today_bytes_down, today_bytes_up, down_bps, up_bps, blocked_apps, limited_apps, uncounted_packets, reverse_dns, include_loopback, geoip_auto_download, geoip_date` (null without country data)`, unread_alerts, database_bytes, metrics_listen` (null when off)`, computer_limit_down, computer_limit_up` (what applies now, null when unlimited)`, active_auto_rules, blocked_countries` (how many, 0 when off)`, ask` (bool)`, waiting_programs, vpn_guard` (bool)`, vpn_guard_blocking` (it is on and the VPN is down)`, sites` (bool, whether websites are blocked)`, blocked_sites_today` |
| `live` | `ts, total_down_bps, total_up_bps, dropped_events, apps: [{exe_path, name, down_bps, up_bps}]` |
| `recent` | `ticks: [LIVE]`, oldest first. LIVE is the `live` answer: one per second for the last 300 seconds, also those without traffic |
| `flows` | `ts, total_down_bps, total_up_bps, truncated, flows: [FLOW + down_bps, up_bps]`: everything that moved data in the last second, busiest first, at most 2000 |
| `feed`, `after` (number or null) | `last, connections: [FLOW + seq, ts]`: connections as they appear, oldest first. `after: null` returns only `last`, to start from now. A connection appears again after 5 quiet minutes. The last 1000 are kept |
| `ports` | `ports: [{proto, address, port, reach, app, exe_path, pid, user, service, service_name}]`: programs waiting for connections, by port. `reach` is `all`, `local` or `address` |
| `apps` | `apps: [{app_id, name, exe_path, today_bytes_down, today_bytes_up}]` |
| `usage`, `app` or null, `days` | `from, apps: [{name, exe_path, bytes_down, bytes_up}], by_day: [{day, bytes_down, bytes_up}]` |
| `history`, `from`, `to`, `resolution`, `app` or null | `from, to, resolution, bucket_secs, series: [{name, exe_path, points: [[ts, bytes_down, bytes_up], ...]}]`, biggest app first and points in time order |
| `breakdown`, `by`, `app` or null, `days` | `from, by, rows: [{key, label, bytes_down, bytes_up}]` |
| `connections`, `app` or null, `limit` | `connections: [{app, proto, incoming, remote_addr, remote_port, domain, domain_source, country, organization, service, first_seen, last_seen, bytes_down, bytes_up}]` |
| `metrics` | `text`: Prometheus text format |

FLOW is `{app, exe_path, pid, user, service, proto, incoming, remote_addr, domain, country, port, service_name}`. `domain`, `country` and `service_name` can be null.

- `incoming` is true when another computer opened the connection. `port` (and `remote_port` in `connections`) is then the port on this computer. Otherwise it is the port on the other computer.
- `service` says where the program runs: a systemd unit (`nginx.service`), `container NAME`, `user session`, or `system`.
- `service_name` is the usual use of the port, such as `https`.
- `by` is `hour`, `day`, `host`, `country`, `network`, `port`, `service` or `user`. `key` is a Unix time for `hour` and `day`. Rows are in time order for those two and biggest first for the others. `service` and `user` cannot be combined with `app`. For `port`, ports on this computer have the key `in:443` and the label `443 (https), incoming`. `days` is 1 to 3660; details per host, country, network and port are kept for 30 days.
- `recent` can miss a second now and then, starts empty with the service, and starts again when the clock is set back. It holds less than 300 seconds when it would become larger than 3 MB.
- `history` includes traffic that is not saved yet. `resolution` is `auto`, `1m`, `1h` or `1d`, and the answer says which one it is. `ts` is the start of a step of `bucket_secs`; days start at local midnight on this computer. Steps without traffic are left out. The first and the last step count completely, and `from` in the answer is the start of the first one. `to` itself does not belong to the period.
- One `history` answer covers at most 2 days with `1m`, 62 days with `1h` and 3660 days with `1d`, and holds at most about 50,000 points. Beyond that it is an error, except that `auto` takes larger steps. Minutes are kept for 7 days and hours for 365.
- Older services answer `recent` and `history` with an error.
- `name` and `app` are for people, and several programs can have the same one: helpers of apt, such as `/usr/lib/apt/methods/http`, are all called `apt`. `exe_path` identifies a program. A change that names more than one program is refused with a list of their paths.
- `seq` in `feed` starts at 1 each time the service starts. When `last` is smaller than your `after`, or `uptime_secs` in `status` went down, begin again with `after: null`. A gap in `seq` means that connections were missed.

## Alerts, data plan and devices

| Request | Answer |
| --- | --- |
| `alerts`, `after` (id or null), `unread` (bool), `limit` | `unread` (count)`, last_id, kinds: {new-app, new-hosts, spike, data-plan, new-device: bool}, muted: [{name, exe_path}], alerts: [{id, kind, severity, app, exe_path, title, body, created_at, read, notify}]`, newest first. `severity` is `info`, `warning` or `high`. `notify` says whether it is worth a desktop notification. Also `questions: [{id, kind, severity, path, name, title, body, created_at}]`, see [below](#countries-new-programs-and-the-vpn-guard) |
| `plan` | `enabled, limit_bytes, cycle, reset_day, include_lan, cycle_start, cycle_end` (or null)`, bytes_down, bytes_up, used_bytes, remaining_bytes, overage_bytes, used_pct` |
| `devices` | `network: {id, interface, range}` (null before the first scan)`, auto_scan, every_minutes, last_scan, scanning, progress` (0 to 100)`, error, devices: [{name, address, mac, manufacturer, router, online, first_seen, last_seen}]`. `name`, `mac` and `manufacturer` can be null |
| `log`, `limit` | `log: [{ts, action, detail, actor}]`, newest first. `detail` says what changed; for the lock also who did it |

## Changes

View-only connections refuse these. While Nettle is [locked](#lock), they need root, except `alerts_read` and `device_scan`.

| Request | Answer |
| --- | --- |
| `block`, `app`, `directions`, `seconds` or null | `app, exe_path, expires_at` |
| `unblock`, `app` | `app, exe_path, still_blocked_by`: `{id, name}` of an active automatic rule that also blocks the app, otherwise null. An error when only such a rule blocks it |
| `rules` (not a change) | `rules: [{app_name, exe_path, direction, action, expires_at, enabled}]` |
| `limit`, `app`, `down`, `up`, `off` | `app, exe_path, download_bps, upload_bps` |
| `limits` (not a change) | `limits: [{app, exe_path, download_bps, upload_bps}], error` |
| `panic` | `blocks, limits` (how many were removed)`, auto_rules` (how many were turned off)`, computer_limit` (whether there was one)`, countries, ask, vpn_guard, sites` (whether each was on). These four keep their settings |

`block` and `limit` change only the directions given. With `replace: true` (default false) the other direction is unblocked or unlimited in the same step.

| Request | Answer |
| --- | --- |
| `alerts_read`, `up_to` (id, null or absent) | `changed`: marks every alert as read, or those up to this id |
| `alerts_mute`, `app`, `muted` | `app, exe_path, muted` |
| `alerts_kind`, `kind`, `on` | `kind, on` |
| `plan_set`, `limit_bytes`, `cycle`, `reset_day`, `used_bytes`, `include_lan` (each can be null: unchanged) | the `plan` answer. `cycle` is `daily`, `weekly` or `monthly`; `reset_day` is 1 to 31, or 0 (Sunday) to 6 when weekly. `used_bytes` is what the provider says is used in this period so far |
| `plan_off` | the `plan` answer |
| `device_scan`, `interface` or null | the `devices` answer, with `scanning: true`. The scan usually takes 15 seconds, and at most 25; ask `devices` for the result |
| `device_rename`, `device` (address, MAC or name), `name` (empty removes it) | `name, address, mac` |
| `device_watch`, `on`, `every_minutes` or null | the `devices` answer. Watches the last scanned network |

### Whole computer and automatic rules

| Request | Answer |
| --- | --- |
| `computer_limit` (not a change) | COMPUTER: `{download_bps, upload_bps, active_download_bps, active_upload_bps, source, available, error}` |
| `computer_limit_set`, `down` or null, `up` or null | COMPUTER. Sets both directions; two times null removes the limit |
| `auto_rules` (not a change) | `rules: [RULE], error`. `error` is set when the saved rules cannot be read. None is active then, and the file stays as it is until something is saved |
| `auto_rule_save`, `rule` | RULE. `id: null` or 0 adds a rule, another id replaces that rule. `apps` can be paths or names |
| `auto_rule_delete`, `id` | `{}` |

- `download_bps` and `upload_bps` in COMPUTER are what somebody set, `active_...` is what applies now, together with automatic rules. `source` is `auto` when an automatic rule decides at least one direction, `manual` when none does, and null without a limit.
- Speeds are 64 KiB/s to 1 GiB/s, or null for no limit.
- A rule is `{id, name, enabled, target, when, then}`. RULE adds `app_names, active, next_change, used_bytes, period_start, period_end, error`. Unknown fields are ignored, so a RULE can be sent back after changing it.
- `target` is `{"kind": "computer"}` or `{"kind": "apps", "apps": [PATH, ...]}` with 1 to 32 apps, or `{"kind": "websites", "sites": ["youtube.com"]}` with 1 to 100 websites. Websites need a schedule and `block`.
- `when` is `{"kind": "schedule", "days": [1, 2], "from": "22:00", "to": "07:00"}` or `{"kind": "allowance", "bytes": 5000000000, "period": "month", "reset_day": 1}`. Days go from 1 (Monday) to 7 (Sunday), and times are local times of this computer. When `to` is before `from`, the rule ends on the next day; when they are equal, it lasts all day. `period` is `day`, `week` or `month`. `reset_day` is 1 to 7 for a week and 1 to 31 for a month.
- `then` is `{"kind": "block"}` or `{"kind": "limit", "down": 500000, "up": null}`. The whole computer cannot be blocked.
- An allowance counts download and upload of all its apps together, without the local network. When it is used up, there is one alert of the kind `data-plan`. `next_change` is when a schedule starts or ends next, or when a used-up allowance ends, otherwise null. `used_bytes`, `period_start` and `period_end` are null for a schedule.
- Rules, blocks and limits work together: any block blocks, and the lowest limit applies in each direction. The apps of one rule share its limit.
- There can be 64 rules. Ids are not used again.
- Older services answer these requests with an error.

### Countries, new programs, and the VPN guard

| Request | Answer |
| --- | --- |
| `countries` (not a change) | COUNTRIES: `{enabled, codes, except_apps, available, error, data_date, ranges, blocked_today: [{code, count, last_app, last_time}]}` |
| `countries_set`, `enabled`, `codes`, `except_apps` | COUNTRIES. Replaces the whole list. Can take a few seconds |
| `ask` (not a change) | ASK: `{mode, available, error, waiting: [QUESTION], answers: [{path, name, allow, until_restart, time, known_before}]}` |
| `ask_set`, `mode` | ASK. `mode` is `ask` or `off` |
| `ask_answer`, `path`, `allow`, `for` | ASK. `for` is `always` or `restart`. Also changes an earlier answer, and works before there is a question |
| `ask_forget`, `path` | ASK. The program is asked about again |
| `vpn_guard` (not a change) | GUARD: `{enabled, adapter, adapter_name, programs, allow_lan, available, error, adapter_up, blocking, adapters: [{id, name, up, likely_vpn, program}]}` |
| `vpn_guard_set`, `enabled`, `adapter` or null, `programs`, `allow_lan` | GUARD |

- All three are off until somebody turns them on. Any block wins, and an exception counts only for its own part. Traffic inside this computer, the local network, DHCP, `nettled` and the SSH server are never blocked, except that `allow_lan: false` blocks the local network too.
- `error` is null or text for people. When the saved settings cannot be read, that part is off, and the file stays as it is until something is saved.
- A change that fails is refused with an error, and what was active before stays active.
- `codes` are two letters as in ISO 3166, and `XK`; at most 250. Both directions are blocked. An address without a known country is never blocked, and neither are the DNS servers of this computer. `except_apps` can be paths or names, at most 64. `available` is false without country data; turning it on is refused then. `ranges` is the number of address ranges in the kernel, and `data_date` when their data was made, or null. `blocked_today` starts empty with the service.
- QUESTION is `{id, path, name, publisher, remote_ip, host, country, port, protocol, first, last, tries}`, about the latest try. `publisher` is always null on Linux. `host`, `country` and `port` can be null. `protocol` is `tcp`, `udp`, `icmp` or a number. There is one question for each program, and at most 100 of them. More programs stay blocked and are listed when there is room.
- Turning `ask` on allows every program that Nettle has seen, with `known_before: true`. Only outgoing connections are asked about, and only programs in the network of this computer, not containers with a network of their own. `path` in `ask_answer` and `ask_forget` can also be a name.
- `questions` in the answer of `alerts` are the programs that wait now, with `kind: "ask"`. They are not saved, so they are not in the list `alerts`, and their `id` is that of the QUESTION. Ids start again with the service: compare `id` and `created_at` to find new ones.
- `adapter` is the name of a network interface, which is also its `id`. It does not have to exist: then the internet is blocked until it does. `programs` are those of the VPN, which may use every interface; `program` in `adapters` is a suggestion, or null. While the VPN is down, all programs may ask the DNS servers of this computer. While it is up, DNS outside of it is blocked, also to a router in the local network.
- Older services answer these requests with an error.

### Websites

| Request | Answer |
| --- | --- |
| `sites` (not a change) | SITES: `{enabled, blocked, allowed, block_encrypted_dns, available, error, note, lists: [{id, name, author, url, licence, on, state, domains, skipped, updated, error}], scheduled, blocked_today, recent: [{name, count, reason, entry, last}]}` |
| `sites_set`, `enabled`, `blocked`, `allowed`, `lists`, `block_encrypted_dns` | SITES. Replaces all of it, so every field is needed. `lists` are the ids of the block lists that are on |
| `sites_check`, `name` (not a change) | `name, blocked, reason, entry` |

- A website includes everything below it. Names are changed to lower case, without `www.`, address or path. An error names the first one that is refused. At most 500 each in `blocked` and `allowed`.
- The most exact entry of the user wins, and an entry of the user wins over a block list.
- `available` is false when this kernel cannot do it; `error` then says why, and turning it on is refused. `note` is null or something to know, for people.
- `state` is `off`, `loading`, `ready` or `failed`, and `off` for all lists while `enabled` is false. `ready` with an `error` means that the last update failed and the last copy is in use. The `error` of a list is only the reason, such as `no answer`. `skipped` counts lines that cannot be used. `updated` can be null.
- `reason` is `list`, `user`, `schedule` or `encrypted_dns`. `entry` is the id of the list, or the website that the name belongs to. For a website that the user allowed, `sites_check` answers `blocked: false`, `user` and the entry.
- `scheduled` are the websites that automatic rules block now, also while `enabled` is false. A rule wins over an equal name in `allowed`, but an allowed website below it passes while `enabled` is true.
- `recent` holds the last 100 blocked names, newest first, only in memory. `blocked_today` starts at 0 with the service and at midnight.
- Older services answer these requests with an error.

## Lock

With the lock on, members of the group `nettle` can look at everything, but changes are refused with exactly `Nettle is locked on this PC.` The service asks the kernel which user is at the other end of the socket. Root, also through `sudo` or `pkexec`, may always make changes. The messages for the managing PC are those of the Windows app, described in `Docs/remote-protocol.md` of the repository.

| Request | Who | Answer |
| --- | --- | --- |
| `lock` | everyone, also view only | LOCK |
| `lock_challenge` | everyone | `service, nonce, key, signature`, for the managing PC to sign. Works once, for a minute |
| `signed`, `command`, `nonce`, `signature` | everyone | the answer of the command. `command` is JSON text |
| `lock_open`, `passcode` | everyone | LOCK. Open for 10 minutes, for everyone in the group |
| `lock_close` | everyone | LOCK |
| `lock_remove`, `passcode` | everyone | LOCK. Turns the lock off |
| `lock_set_passcode`, `new` or null, `old` or null | everyone | LOCK. `new: null` removes the passcode |
| `lock_on`, `owner` ({id, name} or null), `grant` (default false) | root | LOCK. Turns the lock on, or replaces the one that is on. `grant: true` also does what `lock_grant` does, in the same step |
| `lock_grant` | root | LOCK. Allows one `lock_set_passcode` without the old passcode, for 2 minutes |

LOCK is `{available, locked, open_until, owner: {id, name}, has_passcode, wait_until, admin_account, error}`.

- `available` is always true. `open_until` is set while the lock is on but open, `wait_until` while no passcode is accepted after too many wrong ones. Otherwise they are null, like `owner` when no other PC manages the lock.
- `admin_account` tells whether the user who asks is root or in the group `sudo`, `wheel` or `admin`. The lock does not stop such a user.
- `error` is there only when the lock cannot be read. It then counts as on, and root can remove or replace it.
- Root needs no passcode for `lock_open`, `lock_remove` and `lock_set_passcode`: send null. Others need the passcode, and being open is not enough to change it or to remove the lock.
- A passcode has 6 to 128 characters. After 5 wrong tries there is a wait of 1 minute, which doubles with each further one, up to an hour. A restart does not shorten it.
- A new lock starts closed and without a passcode. Only root can set one, unless `grant` was true. A grant lets any member of the group set the passcode, whoever is first, so ask for it only when a `lock_set_passcode` follows at once. `grant` together with an owner is refused: that PC sends the passcode itself.
- `owner.id` is the Ed25519 key of the managing PC, 64 hex digits. `owner.name` is one line of 1 to 40 characters: letters and digits of any language, single spaces inside, and `- _ . , ' ( ) + & #`. It cannot start with `-`. Anything else is refused.
- `signed` accepts the commands `block`, `unblock`, `limit`, `computer_limit_set`, `auto_rule_save`, `auto_rule_delete`, `countries_set`, `ask_set`, `ask_answer`, `ask_forget`, `vpn_guard_set`, `sites_set`, `panic`, `lock_passcode` with `sealed` (or null), and `lock_off`. `app` and the `apps` of a rule must be full paths of programs that Nettle knows. A rule can keep the paths it already has, and so can the lists of excepted and VPN programs. `path` can also be a program that waits for an answer or has one, and `programs` one that `vpn_guard` suggests. The last two answer `{}` and cannot be sent without a signature.
- A restart of the service closes an open lock and ends a grant.
- Older services answer all of these with an error.
