// SPDX-License-Identifier: GPL-3.0-or-later

//! Adds up the `flows` answer by service, user, host and so on, for `nettle top`.

use std::collections::HashMap;

use serde_json::{json, Map, Value};

use crate::args::{name, View};
use crate::text::{number, rows};

/// The key of a `breakdown` row in time order. It can arrive as a number or as text.
pub fn time_key(row: &Value) -> Value {
    match row["key"].as_str().and_then(|k| k.parse::<i64>().ok()) {
        Some(time) => time.into(),
        None => row["key"].clone(),
    }
}

/// How a port is written after the address or app that was contacted, such as `:443 (https)`.
pub fn port_end(port: &Value, service: &Value, proto: &Value, with_name: bool) -> String {
    let udp = proto == "udp";
    let note = match (service.as_str().filter(|_| with_name), udp) {
        (Some(service), true) => format!(" ({service}, udp)"),
        (Some(service), false) => format!(" ({service})"),
        (None, true) => " (udp)".into(),
        (None, false) => String::new(),
    };
    format!(":{}{note}", number(port))
}

fn string(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

/// The host name if it is known, otherwise the address.
pub fn host(flow: &Value) -> &str {
    flow["domain"].as_str().filter(|d| !d.is_empty()).unwrap_or_else(|| string(&flow["remote_addr"]))
}

/// What identifies a row, and how it is called.
fn key_and_label(by: View, flow: &Value) -> (String, String) {
    let same = |text: &str, missing: &str| {
        let text = if text.is_empty() { missing } else { text };
        (text.to_string(), text.to_string())
    };
    let incoming = flow["incoming"] == true;
    match by {
        View::App => (string(&flow["exe_path"]).into(), string(&flow["app"]).into()),
        View::Service => same(string(&flow["service"]), "unknown"),
        View::User => same(string(&flow["user"]), "unknown"),
        View::Host => same(host(flow), "unknown"),
        View::Country => same(string(&flow["country"]), "unknown"),
        View::Process => {
            (format!("{} {}", number(&flow["pid"]), string(&flow["exe_path"])), string(&flow["app"]).into())
        }
        View::Port => {
            let port = number(&flow["port"]);
            let service = flow["service_name"].as_str().map(|s| format!(" ({s})")).unwrap_or_default();
            if incoming {
                (format!("in:{port}"), format!("{port}{service}, incoming"))
            } else {
                (port.to_string(), format!("{port}{service}"))
            }
        }
        View::Connection => {
            let (app, proto, port) = (string(&flow["app"]), string(&flow["proto"]), number(&flow["port"]));
            let arrow = if incoming { "<-" } else { "->" };
            let end = port_end(&flow["port"], &Value::Null, &Value::Null, false);
            let label = if incoming {
                format!("{app}{end} <- {}", host(flow))
            } else {
                format!("{app} -> {}{end}", host(flow))
            };
            let key = format!(
                "{proto} {} {} {arrow} {} {port}",
                number(&flow["pid"]),
                string(&flow["exe_path"]),
                string(&flow["remote_addr"]),
            );
            (key, label)
        }
    }
}

/// `{ts, by, total_down_bps, total_up_bps, truncated, rows: [{key, label, down_bps, up_bps, ...}]}`,
/// busiest first.
pub fn aggregate(answer: &Value, by: View) -> Value {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut groups: Vec<Map<String, Value>> = Vec::new();
    for flow in rows(&answer["flows"]) {
        let (key, label) = key_and_label(by, flow);
        let i = *index.entry(key.clone()).or_insert_with(|| {
            let mut group = Map::new();
            group.insert("key".into(), key.into());
            group.insert("label".into(), label.into());
            let kept: &[&str] = match by {
                View::App => &["exe_path"],
                View::Process => &["pid", "app", "exe_path", "user", "service"],
                View::Host => &["country"],
                View::Connection => &[
                    "app", "exe_path", "pid", "user", "service", "proto", "incoming", "remote_addr", "domain",
                    "country", "port", "service_name",
                ],
                _ => &[],
            };
            for field in kept {
                group.insert((*field).into(), flow[*field].clone());
            }
            if !matches!(by, View::App | View::Process | View::Connection) {
                group.insert("apps".into(), json!([]));
            }
            groups.push(group);
            groups.len() - 1
        });
        let group = &mut groups[i];
        for field in ["down_bps", "up_bps"] {
            let sum = group.get(field).map_or(0, number).saturating_add(number(&flow[field]));
            group.insert(field.into(), sum.into());
        }
        if let Some(Value::Array(apps)) = group.get_mut("apps") {
            if !apps.contains(&flow["app"]) {
                apps.push(flow["app"].clone());
            }
        }
    }
    let total = |g: &Map<String, Value>| {
        let speed = |field| g.get(field).map_or(0, number);
        speed("down_bps").saturating_add(speed("up_bps"))
    };
    // Rows with the same speed stay in the order of the service.
    groups.sort_by_key(|g| std::cmp::Reverse(total(g)));
    json!({
        "ts": answer["ts"], "by": name(by), "total_down_bps": answer["total_down_bps"],
        "total_up_bps": answer["total_up_bps"], "truncated": answer["truncated"],
        "rows": groups.into_iter().map(Value::Object).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn flows() -> Value {
        let flow = |app: &str, pid: u32, incoming: bool, addr: &str, domain: Value, port: u16, down: u64| {
            json!({
                "app": app, "exe_path": format!("/usr/bin/{app}"), "pid": pid, "user": "root",
                "service": if app == "sshd" { "ssh.service" } else { "user session" }, "proto": "tcp",
                "incoming": incoming, "remote_addr": addr, "domain": domain, "country": null, "port": port,
                "service_name": if port == 443 { json!("https") } else { Value::Null }, "down_bps": down, "up_bps": 1,
            })
        };
        json!({ "ts": 1, "total_down_bps": 70, "total_up_bps": 4, "truncated": false, "flows": [
            flow("sshd", 1, true, "10.0.0.2", Value::Null, 443, 40),
            flow("curl", 2, false, "10.0.0.3", json!("example.com"), 443, 15),
            flow("curl", 3, false, "10.0.0.4", json!("example.com"), 443, 14),
            flow("wget", 4, false, "10.0.0.4", json!("example.com"), 80, 1),
        ] })
    }

    fn summary(by: View) -> Vec<(String, u64, u64)> {
        rows(&aggregate(&flows(), by)["rows"])
            .iter()
            .map(|r| (r["key"].as_str().unwrap().into(), number(&r["down_bps"]), number(&r["up_bps"])))
            .collect()
    }

    #[test]
    fn flows_are_added_up_by_every_view() {
        assert_eq!(summary(View::Service), [("ssh.service".into(), 40, 1), ("user session".into(), 30, 3)]);
        assert_eq!(summary(View::Host), [("10.0.0.2".into(), 40, 1), ("example.com".into(), 30, 3)]);
        assert_eq!(summary(View::User), [("root".into(), 70, 4)]);
        assert_eq!(summary(View::Country), [("unknown".into(), 70, 4)]);
        assert_eq!((summary(View::Process).len(), summary(View::Connection).len(), summary(View::App).len()), (4, 4, 3));
        // The same number means something else when others connect to it.
        assert_eq!(summary(View::Port), [("in:443".into(), 40, 1), ("443".into(), 29, 2), ("80".into(), 1, 1)]);
    }

    #[test]
    fn rows_say_what_they_are() {
        let ports = aggregate(&flows(), View::Port);
        assert_eq!(ports["by"], "port");
        assert_eq!(ports["rows"][0]["label"], "443 (https), incoming");
        assert_eq!(ports["rows"][1]["label"], "443 (https)");
        let hosts = aggregate(&flows(), View::Host);
        assert_eq!(hosts["rows"][1]["apps"], json!(["curl", "wget"]));
        let connections = aggregate(&flows(), View::Connection);
        assert_eq!(connections["rows"][0]["label"], "sshd:443 <- 10.0.0.2");
        assert_eq!(connections["rows"][1]["label"], "curl -> example.com:443");
        assert_eq!(aggregate(&json!({}), View::User)["rows"], json!([]));
    }

    #[test]
    fn ports_show_what_is_unusual() {
        let end = |service: Value, proto: &str, named| port_end(&json!(443), &service, &json!(proto), named);
        assert_eq!(end(json!("https"), "tcp", true), ":443 (https)");
        assert_eq!(end(json!("https"), "udp", true), ":443 (https, udp)");
        assert_eq!(end(Value::Null, "udp", true), ":443 (udp)");
        assert_eq!(end(json!("https"), "tcp", false), ":443");
    }
}
