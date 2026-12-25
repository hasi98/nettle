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

A desktop PC gives the same greeting fields as the answer to `{"cmd":"hello"}`. `os` is `windows` or `linux`. Over QUIC a stream carries one request object and one reply (`{"ok":...}` or `{"error":"..."}`), both ended by closing that side of the stream. Messages are limited to 64 KiB for requests and 4 MiB for replies.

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
| `{"cmd":"icon","app":PATH}` | `png` (base64, or null). Desktop PCs only | |
| `{"cmd":"lock"}` | `available, locked, open_until, owner: {id, name}, has_passcode, wait_until, admin_account`. `available` is false if that PC cannot be locked, for example with the portable app. An older Nettle answers with an error | |
| `{"cmd":"lock_challenge"}` | `service, nonce, key, signature` | |
| `{"cmd":"lock_request"}` | `{}`. Asks the user there to let this PC manage the lock. Desktop PCs only | yes |
| `{"cmd":"signed","command":TEXT,"nonce":HEX,"signature":HEX}` | the answer of the command | yes |
| `{"cmd":"block","app":PATH,"directions":["in","out"],"seconds":null}` | `app, exe_path, expires_at` | yes |
| `{"cmd":"unblock","app":PATH}` | `app, exe_path` | yes |
| `{"cmd":"limit","app":PATH,"down":N,"up":N,"off":false}` | `app, exe_path, download_bps, upload_bps` | yes |
| `{"cmd":"panic"}` | `blocks, limits` | yes |

`limit` changes only the directions given. `off` removes both. Answers can contain extra fields, which clients ignore.

## A locked PC

Windows (Nettle 1.2) and Linux (Nettle for Linux 0.2) use the same messages, so each can manage the lock of the other. `admin_account` tells whether the person using that PC is an administrator: on Windows an account in the Administrators group, on Linux root or an account in the group `sudo`, `wheel` or `admin`.

A locked PC answers changes with the error `Nettle is locked on this PC.` The PC that manages it then asks for a `lock_challenge`, checks it against the service key it saw first, and sends the change again as `signed`. `command` is the JSON text of the change. The Ed25519 signature uses the endpoint key of the managing PC and covers the service key, the nonce and the command. A nonce works once.

Two commands only work signed: `{"cmd":"lock_passcode","sealed":{…}}`, where the passcode is encrypted for the service or `sealed` is null, and `{"cmd":"lock_off"}`.

## Pairing two desktop PCs

ALPN `nettle/pair/1`. The controlled PC shows an 8-digit code that works once, for 10 minutes, and stops after 5 wrong tries.

1. Both run SPAKE2 with the code, bound to both endpoint keys. A PC in the middle cannot test guesses or reuse the exchange.
2. The PC that typed the code proves it first. The controlled PC then proves it too.
3. The controlled PC asks its user: view only, allow changes, or refuse. Only then is the other PC saved.
