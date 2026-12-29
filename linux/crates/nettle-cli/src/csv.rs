// SPDX-License-Identifier: GPL-3.0-or-later

//! Tables as CSV. Columns have the names of the JSON fields, numbers are exact, times are local.

use serde_json::Value;

use crate::output::auto_rule_parts;
use crate::text::{clean, clock, date, rows};
use crate::views;

const TIMES: [&str; 10] = [
    "last_time", "first", "last", "ts", "first_seen", "last_seen", "created_at", "expires_at", "next_change", "hour",
];

/// Names, paths and domains are chosen by others, and a spreadsheet would run some as formulas.
fn text(value: &str) -> String {
    let value = clean(&value.replace(['\r', '\n'], " "));
    let formula = value.trim_start().starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠']);
    format!("\"{}{}\"", if formula { "'" } else { "" }, value.replace('"', "\"\""))
}

fn cell(column: &str, value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Number(_) if TIMES.contains(&column) => format!("{}T{}", date(value), clock(value)),
        Value::Number(_) if column == "day" => date(value),
        Value::String(s) => text(s),
        Value::Array(list) => text(&list.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")),
        other => other.to_string(),
    }
}

pub fn header(columns: &[&str]) -> String {
    columns.join(",") + "\n"
}

pub fn row(columns: &[&str], row: &Value) -> String {
    columns.iter().map(|c| cell(c, &row[*c])).collect::<Vec<_>>().join(",") + "\n"
}

fn table(columns: &[&str], list: &Value) -> String {
    let lines: String = rows(list).iter().map(|r| row(columns, r)).collect();
    header(columns) + &lines
}

pub const FEED: [&str; 12] = [
    "ts", "app", "exe_path", "pid", "user", "service", "proto", "incoming", "remote_addr", "domain", "country", "port",
];
pub const ALERTS: [&str; 9] =
    ["id", "created_at", "kind", "severity", "app", "exe_path", "title", "body", "read"];

pub fn live(v: &Value) -> String {
    table(&["name", "exe_path", "down_bps", "up_bps"], &v["apps"])
}

pub fn top(v: &Value) -> String {
    match v["by"].as_str() {
        Some("process") => {
            table(&["pid", "app", "exe_path", "user", "service", "down_bps", "up_bps"], &v["rows"])
        }
        Some("connection") => table(
            &[
                "app", "exe_path", "pid", "user", "service", "proto", "incoming", "remote_addr", "domain", "country",
                "port", "down_bps", "up_bps",
            ],
            &v["rows"],
        ),
        Some("host") => table(&["key", "label", "country", "apps", "down_bps", "up_bps"], &v["rows"]),
        Some(_) => table(&["key", "label", "apps", "down_bps", "up_bps"], &v["rows"]),
        None => live(v),
    }
}

pub fn apps(v: &Value) -> String {
    table(&["name", "exe_path", "today_bytes_down", "today_bytes_up"], &v["apps"])
}

pub fn usage(v: &Value) -> String {
    table(&["name", "exe_path", "bytes_down", "bytes_up"], &v["apps"])
}

pub fn breakdown(v: &Value) -> String {
    let by = v["by"].as_str().unwrap_or_default();
    if by != "hour" && by != "day" {
        return table(&["key", "label", "bytes_down", "bytes_up"], &v["rows"]);
    }
    let lines: String = rows(&v["rows"])
        .iter()
        .map(|r| format!("{},{},{}\n", cell(by, &views::time_key(r)), r["bytes_down"], r["bytes_up"]))
        .collect();
    header(&[by, "bytes_down", "bytes_up"]) + &lines
}

pub fn connections(v: &Value) -> String {
    let columns = [
        "first_seen", "last_seen", "app", "proto", "incoming", "remote_addr", "remote_port", "domain", "domain_source",
        "country", "organization", "service", "bytes_down", "bytes_up",
    ];
    table(&columns, &v["connections"])
}

pub fn ports(v: &Value) -> String {
    let columns = ["proto", "address", "port", "reach", "app", "exe_path", "pid", "user", "service", "service_name"];
    table(&columns, &v["ports"])
}

pub fn alerts(v: &Value) -> String {
    table(&ALERTS, &v["alerts"])
}

pub fn devices(v: &Value) -> String {
    let columns = ["name", "address", "mac", "manufacturer", "router", "online", "first_seen", "last_seen"];
    table(&columns, &v["devices"])
}

pub fn rules(v: &Value) -> String {
    table(&["app_name", "exe_path", "direction", "action", "expires_at", "enabled"], &v["rules"])
}

pub fn limits(v: &Value) -> String {
    table(&["app", "exe_path", "download_bps", "upload_bps"], &v["limits"])
}

pub fn auto_rules(v: &Value) -> String {
    let columns = ["id", "name", "rule", "for", "when", "enabled", "active", "next_change", "used_bytes", "error"];
    let mut list = v["rules"].clone();
    for rule in list.as_array_mut().into_iter().flatten() {
        let [does, target, when] = auto_rule_parts(rule);
        (rule["rule"], rule["for"], rule["when"]) = (does.into(), target.into(), when.into());
    }
    table(&columns, &list)
}

/// What was refused today.
pub fn countries(v: &Value) -> String {
    table(&["code", "count", "last_app", "last_time"], &v["blocked_today"])
}

/// The programs that wait.
pub fn ask(v: &Value) -> String {
    let columns = ["name", "path", "remote_ip", "host", "country", "port", "protocol", "first", "last", "tries"];
    table(&columns, &v["waiting"])
}

pub fn vpn_guard(v: &Value) -> String {
    table(&["name", "up", "likely_vpn", "program"], &v["adapters"])
}

/// What was blocked since the service started.
pub fn sites(v: &Value) -> String {
    table(&["name", "count", "reason", "entry", "last"], &v["recent"])
}

pub fn log(v: &Value) -> String {
    table(&["ts", "action", "detail", "actor"], &v["log"])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn spreadsheets_do_not_run_names_as_formulas() {
        for (name, safe) in [
            ("curl", "\"curl\""),
            ("=HYPERLINK(\"x\")", "\"'=HYPERLINK(\"\"x\"\")\""),
            ("+1", "\"'+1\""),
            ("@SUM", "\"'@SUM\""),
            ("\n=1", "\"' =1\""),
            ("＝1", "\"'＝1\""),
            ("a,b\u{1b}", "\"a,b?\""),
        ] {
            assert_eq!(text(name), safe);
        }
    }

    #[test]
    fn numbers_stay_exact_and_missing_values_stay_empty() {
        let v = json!({ "apps": [{ "name": "a\nb", "exe_path": null, "bytes_down": 123_456_789_012_u64, "bytes_up": 0 }] });
        assert_eq!(usage(&v), "name,exe_path,bytes_down,bytes_up\n\"a b\",,123456789012,0\n");
        assert_eq!(cell("incoming", &json!(true)), "true");
        assert_eq!(cell("apps", &json!(["curl", "ssh"])), "\"curl, ssh\"");
    }

    #[test]
    fn times_are_local_and_sortable() {
        let time = cell("ts", &json!(1_766_571_065));
        assert_eq!((time.len(), &time[..4], &time[10..11]), (19, "2025", "T"));
        let v = json!({ "by": "day", "rows": [{ "key": 1_766_571_065, "label": "x", "bytes_down": 1, "bytes_up": 2 }] });
        let out = breakdown(&v);
        assert!(out.starts_with("day,bytes_down,bytes_up\n2025-12-2") && out.ends_with(",1,2\n"), "{out}");
    }
}
