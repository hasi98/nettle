// SPDX-License-Identifier: GPL-3.0-or-later

//! The requests in docs/SOCKET.md, in one place.

use serde_json::{json, Value};

use crate::args::{name, Action, AutoAdd, By, Days, Direction, Every, Kind, Lan, StartDay};

/// Requests without fields: `status`, `live`, `flows`, `ports`, `apps`, `metrics`, `plan`,
/// `devices`, `rules`, `limits`, `computer_limit`, `auto_rules`, `countries`, `ask`, `vpn_guard`, `sites`, `panic`, `plan_off`, `lock`, `lock_close` and `lock_grant`.
pub fn simple(cmd: &str) -> Value {
    json!({ "cmd": cmd })
}

/// Connections with a number above `after`. `None` only asks for the last number.
pub fn feed(after: Option<u64>) -> Value {
    json!({ "cmd": "feed", "after": after })
}

pub fn usage(app: Option<&str>, days: u32) -> Value {
    json!({ "cmd": "usage", "app": app, "days": days })
}

pub fn breakdown(by: By, app: Option<&str>, days: u32) -> Value {
    json!({ "cmd": "breakdown", "by": name(by), "app": app, "days": days })
}

pub fn connections(app: Option<&str>, limit: usize) -> Value {
    json!({ "cmd": "connections", "app": app, "limit": limit })
}

pub fn alerts(after: Option<u64>, unread: bool, limit: usize) -> Value {
    json!({ "cmd": "alerts", "after": after, "unread": unread, "limit": limit })
}

/// Marks all alerts as read.
pub fn alerts_read() -> Value {
    json!({ "cmd": "alerts_read", "up_to": null })
}

pub fn alerts_mute(app: &str, muted: bool) -> Value {
    json!({ "cmd": "alerts_mute", "app": app, "muted": muted })
}

pub fn alerts_kind(kind: Kind, on: bool) -> Value {
    json!({ "cmd": "alerts_kind", "kind": name(kind), "on": on })
}

pub fn log(limit: usize) -> Value {
    json!({ "cmd": "log", "limit": limit })
}

pub fn block(app: &str, direction: Direction, seconds: Option<i64>) -> Value {
    let directions: &[&str] = match direction {
        Direction::In => &["in"],
        Direction::Out => &["out"],
        Direction::Both => &["in", "out"],
    };
    json!({ "cmd": "block", "app": app, "directions": directions, "seconds": seconds })
}

pub fn unblock(app: &str) -> Value {
    json!({ "cmd": "unblock", "app": app })
}

pub fn limit(app: &str, down: Option<u64>, up: Option<u64>, off: bool) -> Value {
    json!({ "cmd": "limit", "app": app, "down": down, "up": up, "off": off })
}

/// `None` is no limit.
pub fn computer_limit_set(down: Option<u64>, up: Option<u64>) -> Value {
    json!({ "cmd": "computer_limit_set", "down": down, "up": up })
}

pub fn auto_rule_save(rule: &Value) -> Value {
    json!({ "cmd": "auto_rule_save", "rule": rule })
}

pub fn auto_rule_delete(id: i64) -> Value {
    json!({ "cmd": "auto_rule_delete", "id": id })
}

pub fn countries_set(enabled: bool, codes: &[String], except_apps: &[String]) -> Value {
    json!({ "cmd": "countries_set", "enabled": enabled, "codes": codes, "except_apps": except_apps })
}

pub fn ask_set(on: bool) -> Value {
    json!({ "cmd": "ask_set", "mode": if on { "ask" } else { "off" } })
}

pub fn ask_answer(app: &str, allow: bool, until_restart: bool) -> Value {
    let how_long = if until_restart { "restart" } else { "always" };
    json!({ "cmd": "ask_answer", "path": app, "allow": allow, "for": how_long })
}

pub fn ask_forget(app: &str) -> Value {
    json!({ "cmd": "ask_forget", "path": app })
}

pub fn vpn_guard_set(enabled: bool, adapter: Option<&str>, programs: &[String], allow_lan: bool) -> Value {
    json!({ "cmd": "vpn_guard_set", "enabled": enabled, "adapter": adapter, "programs": programs, "allow_lan": allow_lan })
}

pub fn sites_set(enabled: bool, blocked: &[String], allowed: &[String], lists: &[String], encrypted_dns: bool) -> Value {
    json!({
        "cmd": "sites_set", "enabled": enabled, "blocked": blocked, "allowed": allowed, "lists": lists,
        "block_encrypted_dns": encrypted_dns,
    })
}

pub fn sites_check(name: &str) -> Value {
    json!({ "cmd": "sites_check", "name": name })
}

/// A new rule. Its apps are what was typed, and the service finds their paths.
pub fn auto_rule(add: AutoAdd) -> Value {
    let when = match (add.after, add.per) {
        (Some(bytes), Some(per)) => {
            // The first day of the week is a Monday, which is 1 here.
            let first = match add.reset_day {
                Some(StartDay::Week(0)) => 7,
                Some(StartDay::Week(day) | StartDay::Month(day)) => day,
                None => 1,
            };
            json!({ "kind": "allowance", "bytes": bytes, "period": name(per), "reset_day": first })
        }
        _ => json!({
            "kind": "schedule", "days": add.days.unwrap_or(Days((1..=7).collect())).0,
            // The same time twice is the whole day.
            "from": add.from.as_deref().unwrap_or("00:00"), "to": add.to.as_deref().unwrap_or("00:00"),
        }),
    };
    let target = if add.computer {
        json!({ "kind": "computer" })
    } else if !add.sites.is_empty() {
        json!({ "kind": "websites", "sites": add.sites })
    } else {
        json!({ "kind": "apps", "apps": add.apps })
    };
    json!({
        "id": null, "name": add.name.unwrap_or_default(), "enabled": true, "when": when, "target": target,
        "then": match add.action {
            Action::Block => json!({ "kind": "block" }),
            Action::Limit => json!({ "kind": "limit", "down": add.down, "up": add.up }),
        },
    })
}

/// `None` fields stay as they are. A new period without a day starts on the 1st or on Monday.
pub fn plan_set(
    limit: Option<u64>,
    every: Option<Every>,
    starts: Option<StartDay>,
    used: Option<u64>,
    lan: Option<Lan>,
) -> Value {
    // A first day tells the period too: `--starts mon` is weekly.
    let cycle = match (every, starts) {
        (Some(Every::Day), _) => Some("daily"),
        (Some(Every::Week), _) | (None, Some(StartDay::Week(_))) => Some("weekly"),
        (Some(Every::Month), _) | (None, Some(StartDay::Month(_))) => Some("monthly"),
        (None, None) => None,
    };
    let reset_day = starts.map(|(StartDay::Month(day) | StartDay::Week(day))| day);
    json!({
        "cmd": "plan_set", "limit_bytes": limit, "cycle": cycle, "reset_day": reset_day,
        "used_bytes": used, "include_lan": lan.map(|l| l == Lan::Include),
    })
}

pub fn device_scan(interface: Option<&str>) -> Value {
    json!({ "cmd": "device_scan", "interface": interface })
}

pub fn device_rename(device: &str, name: &str) -> Value {
    json!({ "cmd": "device_rename", "device": device, "name": name })
}

pub fn device_watch(on: bool, every_minutes: Option<u32>) -> Value {
    json!({ "cmd": "device_watch", "on": on, "every_minutes": every_minutes })
}

/// `owner` is the key and the name of the PC that manages the lock. `grant` allows a passcode without the old
/// one for a short time.
pub fn lock_on(owner: Option<(&str, &str)>, grant: bool) -> Value {
    json!({ "cmd": "lock_on", "owner": owner.map(|(id, name)| json!({ "id": id, "name": name })), "grant": grant })
}

pub fn lock_open(passcode: Option<&str>) -> Value {
    json!({ "cmd": "lock_open", "passcode": passcode })
}

pub fn lock_remove(passcode: Option<&str>) -> Value {
    json!({ "cmd": "lock_remove", "passcode": passcode })
}

/// `new: None` removes the passcode.
pub fn lock_set_passcode(new: Option<&str>, old: Option<&str>) -> Value {
    json!({ "cmd": "lock_set_passcode", "new": new, "old": old })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// Commands and their fields, from the first column of the tables in docs/SOCKET.md.
    fn documented() -> BTreeMap<String, BTreeSet<String>> {
        include_str!("../../../docs/SOCKET.md")
            .lines()
            .filter_map(|line| line.strip_prefix("| `")?.split(" |").next())
            .map(|cell| {
                // Outside and inside backquotes take turns, starting inside.
                let mut words = cell.split('`').step_by(2).map(String::from);
                (words.next().unwrap(), words.collect())
            })
            .collect()
    }

    #[test]
    fn requests_have_the_documented_fields() {
        let documented = documented();
        let mut requests: Vec<Value> = [
            "status", "live", "flows", "ports", "apps", "metrics", "plan", "devices", "rules", "limits", "panic",
            "plan_off", "lock", "lock_close", "lock_grant", "computer_limit", "auto_rules",
            "countries", "ask", "vpn_guard", "sites",
        ]
        .map(simple)
        .into();
        requests.extend([
            feed(None),
            usage(None, 7),
            breakdown(By::Hour, Some("curl"), 1),
            connections(None, 50),
            alerts(Some(3), true, 50),
            alerts_read(),
            alerts_mute("curl", true),
            alerts_kind(Kind::NewApp, false),
            log(50),
            block("curl", Direction::Both, None),
            unblock("curl"),
            limit("curl", Some(1), None, false),
            computer_limit_set(Some(1), None),
            auto_rule_save(&json!({})),
            auto_rule_delete(1),
            countries_set(true, &[], &[]),
            ask_set(true),
            ask_answer("curl", true, false),
            ask_forget("curl"),
            vpn_guard_set(true, None, &[], true),
            sites_set(true, &[], &[], &[], false),
            sites_check("example.com"),
            plan_set(None, None, None, None, None),
            device_scan(None),
            device_rename("tv", ""),
            device_watch(true, None),
            lock_on(None, false),
            lock_open(None),
            lock_remove(None),
            lock_set_passcode(None, None),
            // Only the desktop app uses these.
            simple("recent"),
            simple("lock_challenge"),
            json!({ "cmd": "signed", "command": "{}", "nonce": "", "signature": "" }),
            json!({ "cmd": "history", "from": 1, "to": 2, "resolution": "auto", "app": null }),
        ]);
        let mut sent = BTreeSet::new();
        for request in requests {
            let mut fields: BTreeSet<String> = request.as_object().unwrap().keys().cloned().collect();
            fields.remove("cmd");
            let cmd = request["cmd"].as_str().unwrap().to_string();
            assert_eq!(documented.get(&cmd), Some(&fields), "{cmd}");
            sent.insert(cmd);
        }
        assert_eq!(sent, documented.into_keys().collect(), "every documented request is used");
    }

    #[test]
    fn rules_are_what_was_typed() {
        let rule = |line: &str| match crate::args::parse_from(line.split(' ')).map(|cli| cli.command) {
            Ok(crate::args::Command::Auto { change: Some(crate::args::AutoChange::Add(add)) }) => auto_rule(add),
            _ => panic!("{line}"),
        };
        assert_eq!(
            rule("nettle auto add block steam wget --days sat,sun --from 9:00 --to 17:00 --name Night"),
            json!({
                "id": null, "name": "Night", "enabled": true, "target": { "kind": "apps", "apps": ["steam", "wget"] },
                "when": { "kind": "schedule", "days": [6, 7], "from": "09:00", "to": "17:00" },
                "then": { "kind": "block" },
            })
        );
        let limit = rule("nettle auto add limit --computer --down 500K --after 5G --per week --reset-day sun");
        assert_eq!(limit["target"], json!({ "kind": "computer" }));
        assert_eq!(limit["then"], json!({ "kind": "limit", "down": 512_000, "up": null }));
        let when = json!({ "kind": "allowance", "bytes": 5_000_000_000u64, "period": "week", "reset_day": 7 });
        assert_eq!(limit["when"], when);
        let sites = rule("nettle auto add block --site a.com --site b.com --days mon");
        assert_eq!(sites["target"], json!({ "kind": "websites", "sites": ["a.com", "b.com"] }));
        let whole_days = rule("nettle auto add block steam --days mon")["when"].clone();
        assert_eq!((&whole_days["from"], &whole_days["to"]), (&json!("00:00"), &json!("00:00")));
    }

    #[test]
    fn values_are_the_documented_ones() {
        assert_eq!(breakdown(By::Country, None, 1)["by"], "country");
        assert_eq!(alerts_kind(Kind::NewHosts, true)["kind"], "new-hosts");
        assert_eq!(block("x", Direction::In, None)["directions"], json!(["in"]));
        let plan = |every, starts| {
            let v = plan_set(None, every, starts, None, Some(Lan::Exclude));
            assert_eq!(v["include_lan"], false);
            (v["cycle"].clone(), v["reset_day"].clone())
        };
        assert_eq!(plan(None, None), (Value::Null, Value::Null));
        assert_eq!(plan(None, Some(StartDay::Week(0))), (json!("weekly"), json!(0)));
        assert_eq!(plan(None, Some(StartDay::Month(15))), (json!("monthly"), json!(15)));
        assert_eq!(plan(Some(Every::Day), None), (json!("daily"), Value::Null));
    }
}
