# Nettle 1.3 (Windows) and 0.3 (Linux): control your speed

Three features, the same on both systems, on the PC itself, in the Linux command line and from Remote:

1. **Whole computer limit**: one download and one upload speed for all internet traffic.
2. **Schedules**: block or slow chosen apps, or slow the whole computer, on chosen days and hours.
3. **Data allowance**: when an app (or the computer) has used its amount for the day, week or month, block or slow it until the period ends.

2 and 3 are one thing, an **automatic rule**: target, when, then. Everything is off until the user sets it. No new driver and no new Windows firewall engine (that is 1.4).

## Rules of behaviour

- The strictest wins. Per app and direction, the lowest of its manual limit and its active automatic limits applies, with the budget of the limit that won. A block from any source blocks. App limits stay inside the whole computer limit.
- Whole computer limit: internet traffic only. Never slowed: loopback, local network (private, link-local, unique local, multicast, broadcast), DHCP and DNS. So Nettle's own remote control on the local network keeps working. Packets up to 128 bytes are counted but never wait or get dropped, so that connections stay responsive. Traffic in a VPN must not be counted twice.
- Rates: 64 KiB/s to 1 GiB/s per direction, empty means unlimited.
- The computer cannot be blocked by an automatic rule, only slowed. System apps and Nettle cannot be targets, by the same check as manual blocks and limits.
- Schedules use local time of the PC that has the rule. `from` later than `to` runs past midnight and belongs to the day it starts. `from` equal to `to` means the whole day. Correct across daylight saving, clock changes, sleep, restart. Rules are evaluated at least every 5 seconds and at once after a change.
- An allowance counts download plus upload of its apps together, without local network traffic, by the same method as the data plan. Going a few seconds over is fine. It ends by itself when the next period starts, or when the amount is raised. One alert when it is used up, once per period.
- A block that starts also closes open connections, as a manual block does.
- Manual blocks and limits are never changed by automatic rules, and are still there afterwards. Removing a manual block of an app that an active automatic rule also blocks says so.
- "Clear all rules" (panic) also turns off the whole computer limit and all automatic rules (it keeps them, disabled).
- Locked Nettle: looking is allowed, changing is refused, active rules keep working.
- If the service stops or crashes, speed limits end (fail open). On start the correct state is restored; leftovers of an automatic block that is over are removed.
- A damaged settings file: say so, change nothing, do not overwrite the file until the user saves.

## The shared crate `nettle-rules`

Pure logic, no I/O, no clock. The same files in `crates/nettle-rules` and `linux/crates/nettle-rules` (as `nettle-lock` does). Only `serde`.

```rust
pub struct AutoRule { pub id: i64, pub name: String, pub enabled: bool, pub target: Target, pub when: When, pub then: Then }
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target { Computer, Apps { apps: Vec<String> } }              // full program paths, 1 to 32
pub enum When {
    Schedule { days: Vec<u8>, from: String, to: String },             // 1 = Monday .. 7 = Sunday, "HH:MM"
    Allowance { bytes: u64, period: Period, reset_day: u8 },          // week: 1..7, month: 1..31, day: ignored
}
pub enum Period { Day, Week, Month }                                  // "day", "week", "month"
pub enum Then { Block, Limit { down: Option<u64>, up: Option<u64> } } // bytes per second

impl AutoRule { pub fn validate(&self) -> Result<(), String> }        // messages for people; name up to 60 characters, one line, may be empty
/// Local time as the caller read it: seconds since 1970 of the wall clock.
pub fn schedule_active(when: &When, local: i64) -> bool
pub fn schedule_next_change(when: &When, local: i64) -> Option<i64>   // wall clock, None if it never changes
pub fn allowance_period(when: &When, local: i64) -> Option<(i64, i64)> // wall clock start and end

pub enum Owner { Manual(i64), Auto(i64) }                              // who a budget belongs to
pub struct Rate { pub bps: u64, pub owner: Owner }
pub struct Source { pub owner: Owner, pub apps: Vec<String>, pub block: bool, pub down: Option<u64>, pub up: Option<u64> }
pub struct Effective { pub blocked: bool, pub down: Option<Rate>, pub up: Option<Rate> }
pub fn effective(sources: &[Source], same: impl Fn(&str) -> String) -> BTreeMap<String, Effective> // `same` folds case on Windows
```
Limits: at most 64 rules. Unknown JSON fields are ignored.

## Answers and requests

A **rule** is `AutoRule` as JSON, for example:
```json
{"id":3,"name":"No games at night","enabled":true,
 "target":{"kind":"apps","apps":["C:\\Steam\\steam.exe"]},
 "when":{"kind":"schedule","days":[1,2,3,4,5],"from":"22:00","to":"07:00"},
 "then":{"kind":"block"}}
```
In answers it also has `app_names` (same order as `apps`), `active` (it blocks or slows right now), `next_change` (Unix time or null), `used_bytes`, `period_start`, `period_end` (null for schedules) and `error` (null or text).

A **computer limit** is `{download_bps, upload_bps, active_download_bps, active_upload_bps, source, available, error}`. The first two are what the user set. The active ones include automatic rules. `source` is null, `manual` or `auto`, `available` false when it cannot work here.

| Windows service | Socket, remote and `signed` command | Answer |
| --- | --- | --- |
| `GET /v1/computer-limit` | `{"cmd":"computer_limit"}` | computer limit |
| `PUT /v1/computer-limit` `{download_bps, upload_bps}` | `{"cmd":"computer_limit_set","down":N,"up":N}` | computer limit. Both null: off |
| `GET /v1/auto-rules` | `{"cmd":"auto_rules"}` | `{rules, error}` |
| `POST /v1/auto-rules` (rule, id ignored) | `{"cmd":"auto_rule_save","rule":{…,"id":null}}` | the rule |
| `PUT /v1/auto-rules/{id}` (rule) | `{"cmd":"auto_rule_save","rule":{…,"id":3}}` | the rule |
| `DELETE /v1/auto-rules/{id}` | `{"cmd":"auto_rule_delete","id":3}` | `{}` |

An older Nettle answers these with an error or 404; clients then say that Nettle on that PC needs updating. The Tauri commands of both desktop apps are `get_computer_limit`, `set_computer_limit {downloadBps, uploadBps}`, `get_auto_rules`, `save_auto_rule {rule}` (id null or 0 is new) and `delete_auto_rule {id}` on Windows; the Linux app uses the socket requests as its other pages do.

## Pages

The Firewall page gets one more sub-tab, **Limits & schedules**, in both apps with the same look, order and words. Nothing else moves.

- Card **Whole computer** on top: switch, download and upload speed (same units and field style as the app limit dialog), what applies now, and why if a rule changed it. One line: "Applies to internet traffic. Your local network is not slowed."
- Below, **Automatic rules** with **Add rule**. Each row: name or a sentence made from the rule ("Block Steam, Mon to Fri, 22:00 to 07:00"), app icons, state ("Active until 07:00", "Starts at 22:00", "3.1 of 5 GB used", "Used up, blocked until 1 January", "Off"), switch, Edit, Delete (asks once). Allowances show a bar.
- **Add rule** dialog, one screen: *What*: chosen apps (search, several, related programs suggested as in the limit dialog) or the whole computer. *When*: on a schedule (day buttons, weekdays and weekend shortcuts, from, to; "ends the next day" when it does) or after using an amount of data. *Then*: block or slow down. A sentence at the bottom says what will happen, before saving.
- The Apps list marks an app that an automatic rule blocks or slows now ("Blocked by schedule", "Slowed by rule") and leads to the rule.
- Remote: the page of another PC gets the same tab content, read only when that PC only allows looking. Times are those of the other PC, and it says so.
- Plain English, short, 860x560 to 2560x1440, light and dark, keyboard and screen reader labels.

## Command line (Linux)

`nettle limit --computer --down 2M --up 500K`, `nettle unlimit --computer` (or the form that fits the existing arguments), `nettle auto` (list, `--json`), `nettle auto add block steam --days mon-fri --from 22:00 --to 07:00`, `nettle auto add limit firefox --down 500K --after 5G --per month [--reset-day 1]`, `--computer` instead of an app, `--name`, `nettle auto on|off|rm ID`. `nettle status` shows an active computer limit and the number of active rules. Shell completion and man page or help, if they exist, are kept up to date.

## Known limits to say in the docs

Windows: traffic that Windows forwards for others (virtual machines with NAT, WSL 2, mobile hotspot) is not slowed. On Linux, `sshd` is not slowed, so that a server stays reachable; this includes scp. A person who may change the time zone can shift a schedule. Limits manage bandwidth and do not promise that every packet is slowed.
