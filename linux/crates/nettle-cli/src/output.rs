// SPDX-License-Identifier: GPL-3.0-or-later

//! Turns the service's answers into tables.

use nettle_core::alerts::format_bytes;
use serde_json::Value;

/// App and host names come from other programs and the network. Remove control characters so
/// they cannot send commands to the terminal.
fn clean(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

pub fn clean_lines(text: &str) -> String {
    text.lines().map(clean).collect::<Vec<_>>().join("\n")
}

fn text(value: &Value) -> String {
    value.as_str().filter(|s| !s.is_empty()).map_or_else(|| "-".into(), clean)
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

fn size(value: &Value) -> String {
    format_bytes(number(value), false)
}

fn speed(value: &Value) -> String {
    format!("{}/s", size(value))
}

fn rows(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn local_time(utc: i64) -> libc::tm {
    // SAFETY: both pointers are valid for the call, and an all-zero `tm` is a valid value.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&utc, &mut tm);
        tm
    }
}

fn clock(value: &Value) -> String {
    let t = local_time(value.as_i64().unwrap_or(0));
    format!("{:02}:{:02}:{:02}", t.tm_hour, t.tm_min, t.tm_sec)
}

fn date(value: &Value) -> String {
    let t = local_time(value.as_i64().unwrap_or(0));
    format!("{:04}-{:02}-{:02}", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday)
}

/// Columns whose header starts with '>' are right-aligned.
fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let titles: Vec<String> = headers.iter().map(|h| h.trim_start_matches('>').to_string()).collect();
    let mut widths: Vec<usize> = titles.iter().map(|t| t.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in std::iter::once(&titles).chain(rows) {
        let mut line = String::new();
        for ((cell, width), header) in row.iter().zip(&widths).zip(headers) {
            if header.starts_with('>') {
                line.push_str(&format!("{cell:>width$}  "));
            } else {
                line.push_str(&format!("{cell:<width$}  "));
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

pub fn status(v: &Value) -> String {
    let up = number(&v["uptime_secs"]);
    let mut out = format!(
        "Nettle {} is running ({}h {:02}m)\n\nToday   down {}, up {}\nNow     down {}, up {}\n",
        text(&v["version"]),
        up / 3600,
        up % 3600 / 60,
        size(&v["today_bytes_down"]),
        size(&v["today_bytes_up"]),
        speed(&v["down_bps"]),
        speed(&v["up_bps"]),
    );
    let (blocked, limited) = (number(&v["blocked_apps"]), number(&v["limited_apps"]));
    if blocked + limited > 0 {
        out.push_str(&format!("\nBlocked apps: {blocked}, limited apps: {limited}\n"));
    }
    if v["reverse_dns"] == false {
        out.push_str("\nReverse DNS lookups are off.\n");
    }
    let missed = number(&v["uncounted_packets"]);
    if missed > 0 {
        out.push_str(&format!("\nWarning: {missed} packets were not counted because too many connections were active.\n"));
    }
    out
}

pub fn live(v: &Value, max_apps: usize) -> String {
    let mut out = format!("Total   down {}, up {}\n\n", speed(&v["total_down_bps"]), speed(&v["total_up_bps"]));
    let apps: Vec<_> = rows(&v["apps"])
        .iter()
        .take(max_apps)
        .map(|a| vec![speed(&a["down_bps"]), speed(&a["up_bps"]), text(&a["name"]), text(&a["exe_path"])])
        .collect();
    out.push_str(&table(&[">DOWN", ">UP", "APP", "PATH"], &apps));
    out
}

pub fn apps(v: &Value) -> String {
    let list: Vec<_> = rows(&v["apps"])
        .iter()
        .map(|a| vec![size(&a["today_bytes_down"]), size(&a["today_bytes_up"]), text(&a["name"]), text(&a["exe_path"])])
        .collect();
    if list.is_empty() {
        return "No traffic recorded yet.\n".into();
    }
    table(&[">DOWN TODAY", ">UP TODAY", "APP", "PATH"], &list)
}

pub fn usage(v: &Value) -> String {
    let days: Vec<_> = rows(&v["by_day"])
        .iter()
        .map(|d| vec![date(&d["day"]), size(&d["bytes_down"]), size(&d["bytes_up"])])
        .collect();
    if days.is_empty() {
        return "No traffic recorded in this period.\n".into();
    }
    let apps: Vec<_> = rows(&v["apps"])
        .iter()
        .map(|a| vec![size(&a["bytes_down"]), size(&a["bytes_up"]), text(&a["name"]), text(&a["exe_path"])])
        .collect();
    format!("{}\n{}", table(&["DAY", ">DOWN", ">UP"], &days), table(&[">DOWN", ">UP", "APP", "PATH"], &apps))
}

pub fn connections(v: &Value) -> String {
    let list: Vec<_> = rows(&v["connections"])
        .iter()
        .map(|c| {
            let host = if c["domain"].is_string() { &c["domain"] } else { &c["remote_addr"] };
            let service = c["service"].as_str().map_or_else(|| text(&c["proto"]), clean);
            vec![
                clock(&c["last_seen"]),
                text(&c["app"]),
                text(host),
                format!("{} ({service})", number(&c["remote_port"])),
                text(&c["country"]),
                size(&c["bytes_down"]),
                size(&c["bytes_up"]),
            ]
        })
        .collect();
    if list.is_empty() {
        return "No connections recorded today.\n".into();
    }
    table(&["LAST SEEN", "APP", "HOST", "PORT", "COUNTRY", ">DOWN", ">UP"], &list)
}

fn limit_speed(value: &Value) -> String {
    if value.is_u64() { speed(value) } else { "no limit".into() }
}

pub fn blocked(v: &Value) -> String {
    let until = if v["expires_at"].is_i64() {
        format!(" until {} {}", date(&v["expires_at"]), clock(&v["expires_at"]))
    } else {
        String::new()
    };
    format!("Blocked {} ({}){until}\n", text(&v["app"]), text(&v["exe_path"]))
}

pub fn unblocked(v: &Value) -> String {
    format!("Unblocked {}\n", text(&v["app"]))
}

pub fn rules(v: &Value) -> String {
    let list: Vec<_> = rows(&v["rules"])
        .iter()
        .map(|r| {
            let until = if r["expires_at"].is_i64() {
                format!("{} {}", date(&r["expires_at"]), clock(&r["expires_at"]))
            } else {
                "unblocked".into()
            };
            let direction = if r["direction"] == "in" { "incoming" } else { "outgoing" };
            vec![text(&r["app_name"]), direction.into(), until, text(&r["exe_path"])]
        })
        .collect();
    if list.is_empty() {
        return "Nothing is blocked.\n".into();
    }
    table(&["APP", "BLOCKED", "UNTIL", "PATH"], &list)
}

pub fn limited(v: &Value) -> String {
    if v["download_bps"].is_null() && v["upload_bps"].is_null() {
        return format!("Removed the speed limit of {}\n", text(&v["app"]));
    }
    format!("Limited {}: down {}, up {}\n", text(&v["app"]), limit_speed(&v["download_bps"]), limit_speed(&v["upload_bps"]))
}

pub fn limits(v: &Value) -> String {
    let list: Vec<_> = rows(&v["limits"])
        .iter()
        .map(|l| vec![limit_speed(&l["download_bps"]), limit_speed(&l["upload_bps"]), text(&l["app"]), text(&l["exe_path"])])
        .collect();
    let mut out = if list.is_empty() {
        "There are no speed limits.\n".into()
    } else {
        table(&[">DOWN", ">UP", "APP", "PATH"], &list)
    };
    if v["error"].is_string() {
        out.push_str(&format!("\nWarning: {}\n", text(&v["error"])));
    }
    out
}

pub fn panic(v: &Value) -> String {
    format!("Removed {} blocks and {} speed limits. Nothing is restricted now.\n", number(&v["blocks"]), number(&v["limits"]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hostile_names_cannot_control_the_terminal() {
        let v = json!({ "apps": [{ "name": "a\u{1b}[2Jb\n", "exe_path": "/x", "today_bytes_down": 1, "today_bytes_up": 2 }] });
        let out = apps(&v);
        assert!(!out.contains('\u{1b}'));
        assert_eq!(out.lines().count(), 2);
    }

    #[test]
    fn tables_line_up() {
        let out = table(&[">N", "NAME"], &[vec!["1".into(), "a".into()], vec!["200".into(), "b".into()]]);
        assert_eq!(out, "  N  NAME\n  1  a\n200  b\n");
    }
}
