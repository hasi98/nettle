// SPDX-License-Identifier: GPL-3.0-or-later

//! The requests in docs/SOCKET.md, in one place.

use serde_json::{json, Value};

use crate::args::{name, By, Direction, Every, Kind, Lan, StartDay};

/// Requests without fields: `status`, `live`, `flows`, `ports`, `apps`, `metrics`, `plan`,
/// `devices`, `rules`, `limits`, `panic`, `plan_off`, `lock`, `lock_close` and `lock_grant`.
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
            "plan_off", "lock", "lock_close", "lock_grant",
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
