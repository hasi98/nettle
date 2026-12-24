# Socket requests

`nettle` and `nettled` talk over a Unix socket: one JSON request line per connection, answered with `{"ok": ...}` or `{"error": "..."}`. `nettle bridge` carries the same requests over SSH. Speeds are bytes per second, sizes are bytes, times are Unix seconds. `app` in a request is a path, a name, or part of a name.

Answers may gain fields at any time. Clients ignore fields they do not know. Nothing here may be renamed or removed, because the Windows app uses it.

## Monitoring

| Request | Answer |
| --- | --- |
| `status` | `version, uptime_secs, today_bytes_down, today_bytes_up, down_bps, up_bps, blocked_apps, limited_apps, uncounted_packets, reverse_dns, include_loopback, geoip_auto_download, geoip_date` (null without country data)`, unread_alerts, database_bytes, metrics_listen` (null when off) |
| `live` | `ts, total_down_bps, total_up_bps, dropped_events, apps: [{exe_path, name, down_bps, up_bps}]` |
| `flows` | `ts, total_down_bps, total_up_bps, truncated, flows: [FLOW + down_bps, up_bps]`: everything that moved data in the last second, busiest first, at most 2000 |
| `feed`, `after` (number or null) | `last, connections: [FLOW + seq, ts]`: connections as they appear, oldest first. `after: null` returns only `last`, to start from now. A connection appears again after 5 quiet minutes. The last 1000 are kept |
| `ports` | `ports: [{proto, address, port, reach, app, exe_path, pid, user, service, service_name}]`: programs waiting for connections, by port. `reach` is `all`, `local` or `address` |
| `apps` | `apps: [{app_id, name, exe_path, today_bytes_down, today_bytes_up}]` |
| `usage`, `app` or null, `days` | `from, apps: [{name, exe_path, bytes_down, bytes_up}], by_day: [{day, bytes_down, bytes_up}]` |
| `breakdown`, `by`, `app` or null, `days` | `from, by, rows: [{key, label, bytes_down, bytes_up}]` |
| `connections`, `app` or null, `limit` | `connections: [{app, proto, incoming, remote_addr, remote_port, domain, domain_source, country, organization, service, first_seen, last_seen, bytes_down, bytes_up}]` |
| `metrics` | `text`: Prometheus text format |

FLOW is `{app, exe_path, pid, user, service, proto, incoming, remote_addr, domain, country, port, service_name}`. `domain`, `country` and `service_name` can be null.

- `incoming` is true when another computer opened the connection. `port` (and `remote_port` in `connections`) is then the port on this computer. Otherwise it is the port on the other computer.
- `service` says where the program runs: a systemd unit (`nginx.service`), `container NAME`, `user session`, or `system`.
- `service_name` is the usual use of the port, such as `https`.
- `by` is `hour`, `day`, `host`, `country`, `network`, `port`, `service` or `user`. `key` is a Unix time for `hour` and `day`. Rows are in time order for those two and biggest first for the others. `service` and `user` cannot be combined with `app`. For `port`, ports on this computer have the key `in:443` and the label `443 (https), incoming`. `days` is 1 to 3660; details per host, country, network and port are kept for 30 days.
- `seq` in `feed` starts at 1 each time the service starts. When `last` is smaller than your `after`, or `uptime_secs` in `status` went down, begin again with `after: null`. A gap in `seq` means that connections were missed.

## Alerts, data plan and devices

| Request | Answer |
| --- | --- |
| `alerts`, `after` (id or null), `unread` (bool), `limit` | `unread` (count)`, last_id, kinds: {new-app, new-hosts, spike, data-plan, new-device: bool}, muted: [{name, exe_path}], alerts: [{id, kind, severity, app, exe_path, title, body, created_at, read, notify}]`, newest first. `severity` is `info`, `warning` or `high`. `notify` says whether it is worth a desktop notification |
| `plan` | `enabled, limit_bytes, cycle, reset_day, include_lan, cycle_start, cycle_end` (or null)`, bytes_down, bytes_up, used_bytes, remaining_bytes, overage_bytes, used_pct` |
| `devices` | `network: {id, interface, range}` (null before the first scan)`, auto_scan, every_minutes, last_scan, scanning, progress` (0 to 100)`, error, devices: [{name, address, mac, manufacturer, router, online, first_seen, last_seen}]`. `name`, `mac` and `manufacturer` can be null |
| `log`, `limit` | `log: [{ts, action, detail, actor}]`, newest first |

## Changes

View-only connections refuse these.

| Request | Answer |
| --- | --- |
| `block`, `app`, `directions`, `seconds` or null | `app, exe_path, expires_at` |
| `unblock`, `app` | `app, exe_path` |
| `rules` (not a change) | `rules: [{app_name, exe_path, direction, action, expires_at, enabled}]` |
| `limit`, `app`, `down`, `up`, `off` | `app, exe_path, download_bps, upload_bps` |
| `limits` (not a change) | `limits: [{app, exe_path, download_bps, upload_bps}], error` |
| `panic` | `blocks, limits` |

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
