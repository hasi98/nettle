# Nettle 1.5 (Windows) and 0.5 (Linux): websites, ads and trackers

1. **Blocked websites**: the user's own list, for the whole computer, always or on a schedule.
2. **Block lists**: ads and trackers, malware and scams. Downloaded only after the user turns a list on.

Everything is off until the user turns it on. All rules of behaviour of 1.4 stay: any block wins, never leave a PC without internet, damaged files are not overwritten, locked Nettle only shows, panic turns it off, the service stopping turns it off.

The shared crate `nettle-sites` has names, lists, decision and parsers (identical in `crates/` and `linux/crates/`). It is finished; read its header comment.

## Behaviour

- A name includes its subdomains. The user's allowed sites win over the lists; between the user's own entries the most specific one wins.
- Whole computer, all programs. Nettle's own traffic (update check, lists, remote control) is never blocked.
- Lists: at most 4 on at once; at most 500 own blocked and 500 allowed sites. A list is fetched over HTTPS only, once a day with ETag, on a failure after an hour. The last good copy is kept on disk and used at the start. A new copy with no usable line, or less than half of the old number, is refused. Downloads never happen while no list is on.
- `block_encrypted_dns` (off by default): also block the public encrypted DNS servers that browsers use on their own.
- A schedule: the automatic rules of 1.3 get a third target, `{"kind":"websites","sites":["youtube.com"]}`, only with `block`, for schedules only (an allowance cannot count websites). Everything else about them stays. `nettle-rules` is changed the same way in both copies.
- After a change the DNS cache of the system is flushed. Open connections go on; the page says "Restart the browser if a page still opens."
- `recent`: the last 100 blocked names, with count, reason and time, in memory only, never on disk. Names are private: they are in answers for the PC itself and for paired PCs like the visited sites are.

## Windows engine

WinDivert as in 1.3, one handle, opened only while something is on. Catches only DNS questions, TLS ClientHellos and QUIC Initial packets of outbound traffic, so normal traffic never leaves the kernel. Details, filter and traps: the notes for the engines (`v15-notes.md`). Blocked DNS gets a refusal answer; blocked TLS is dropped with a reset to the program; blocked QUIC is dropped, so the browser falls back to TCP. On any error of the handle: close it, let everything pass, say so in `error`, try again later.

If Windows is set to encrypted DNS for its adapters, `block_encrypted_dns` does not apply, and `note` says so.

## Linux engine

DNS only: `connect`, `sendmsg` and `recvmsg` cgroup programs send port 53 of the host's programs to a forwarder inside `nettled`, one listener for each original server, with a watchdog so that a hanging service fails open. Not covered, and documented: browsers with encrypted DNS turned on by hand, containers, DNS over TLS in systemd-resolved.

## Lists on offer

| id | Shown as | Source |
| --- | --- | --- |
| `ads` | Ads and trackers | HaGeZi Multi Light |
| `ads-strict` | Ads and trackers, strict (may break some pages) | HaGeZi Multi Pro |
| `malware` | Malware and scams | HaGeZi Threat Intelligence, medium |
| `adguard` | Ads and trackers, by AdGuard | AdGuard DNS filter |

Author, link and licence (GPL-3.0) are shown next to each. The page says that turning a list on downloads it, and that its host sees this computer's address, as with any website. No own list addresses in this version.

## Answers and requests

```json
sites: {"enabled":true,"blocked":["youtube.com"],"allowed":["example.com"],"block_encrypted_dns":false,
        "available":true,"error":null,"note":null,
        "lists":[{"id":"ads","name":"Ads and trackers","author":"HaGeZi","url":"https://…","licence":"GPL-3.0","on":true,
                  "state":"ready","domains":100899,"skipped":0,"updated":1766600000,"error":null}],
        "scheduled":["youtube.com"],"blocked_today":412,
        "recent":[{"name":"ads.example","count":14,"reason":"list","entry":"ads","last":1766600000}]}
```
`state`: `off`, `loading`, `ready`, `failed`. `reason`: `list`, `user`, `schedule`, `encrypted_dns`; `entry` is the list id or the matching site.

| Windows service | Socket, remote and `signed` command | Answer |
| --- | --- | --- |
| `GET /v1/sites` | `{"cmd":"sites"}` | sites |
| `PUT /v1/sites` `{enabled, blocked, allowed, lists, block_encrypted_dns}` (`lists`: ids that are on) | `{"cmd":"sites_set",…}` | sites |
| `GET /v1/sites/check?name=` | `{"cmd":"sites_check","name":…}` | `{name, blocked, reason, entry}` |

Names are normalised by the service; the answer of a refused one names the entry and why. Tauri commands: `get_sites`, `set_sites`, `check_site`.

## Pages

**Protection** gets a fourth card, **Websites**, in both apps with the same look: switch; "Blocked" and "Allowed" lists with one field that accepts pasted addresses; the block lists with their state; "Block encrypted DNS in browsers" with one line on why; "Blocked just now" with the reason and an **Allow** button. The **Add rule** dialog of Limits & schedules gets **Websites** under *What*. Remote gets the same.

## Command line (Linux)

`nettle sites`, `nettle sites block|allow|remove NAME…`, `nettle sites list on|off ID`, `nettle sites check NAME`, `nettle sites on|off`, `nettle sites encrypted-dns on|off`, `nettle auto add block --site youtube.com --days … --from … --to …`. All with `--json`.
