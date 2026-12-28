// SPDX-License-Identifier: GPL-3.0-or-later

//! Turns the service's answers into text.

use nettle_core::alerts::format_bytes;
use serde_json::Value;

use crate::term;
use crate::text::{
    bar, clean, clean_lines, clock, count, date, date_time, duration, line, number, paint, rows, size, speed, style,
    table, table_with_width, text, text_or, when, wrap, Cell, Color, Cut,
};
use crate::views;

/// From this width on there is room for the names of ports, for user names, and for wide headers.
const WIDE: usize = 100;

fn is_wide(width: Option<usize>) -> bool {
    width.is_none_or(|w| w >= WIDE)
}

fn country_title(width: Option<usize>) -> &'static str {
    if is_wide(width) { "COUNTRY" } else { "CC" }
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
    if v["computer_limit_down"].is_number() || v["computer_limit_up"].is_number() {
        let (down, up) = (limit_speed(&v["computer_limit_down"]), limit_speed(&v["computer_limit_up"]));
        out.push_str(&format!("\nLimit of the whole computer: down {down}, up {up}\n"));
    }
    let rules = number(&v["active_auto_rules"]);
    if rules > 0 {
        out.push_str(&format!("\nActive automatic rules: {rules}. See them with: nettle auto\n"));
    }
    let countries = number(&v["blocked_countries"]);
    if countries > 0 {
        out.push_str(&format!("\nBlocked countries: {countries}. See them with: nettle countries\n"));
    }
    if v["ask"] == true {
        let waiting = match number(&v["waiting_programs"]) {
            0 => String::new(),
            n => format!(" {} for an answer. See: nettle ask", count(n, "program waits", "programs wait")),
        };
        out.push_str(&format!("\nNew programs are asked about.{waiting}\n"));
    }
    if v["vpn_guard"] == true {
        let state = if v["vpn_guard_blocking"] == true { "the VPN is down, so the internet is blocked" } else { "on" };
        out.push_str(&format!("\nVPN guard: {state}\n"));
    }
    if v["sites"] == true {
        let today = number(&v["blocked_sites_today"]);
        out.push_str(&format!("\nWebsites are blocked, {today} times today. See: nettle sites\n"));
    }
    let unread = number(&v["unread_alerts"]);
    if unread > 0 {
        out.push_str(&format!("\nUnread alerts: {unread}. See them with: nettle alerts --unread\n"));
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

/// `nettle top` printed once.
pub fn top(v: &Value) -> String {
    let total = format!("Total   down {}, up {}\n\n", speed(&v["total_down_bps"]), speed(&v["total_up_bps"]));
    total + &speeds(v, usize::MAX, style().width)
}

/// The rows of `nettle top`, from the `live` answer or from `views::aggregate`.
pub fn speeds(v: &Value, max: usize, width: Option<usize>) -> String {
    let by = v["by"].as_str().unwrap_or("app");
    let list = rows(if v["apps"].is_array() { &v["apps"] } else { &v["rows"] });
    if list.is_empty() {
        return "Nothing is using the network right now.\n".into();
    }
    let country = country_title(width);
    let headers: &[&str] = match by {
        "app" => &[">DOWN", ">UP", "~APP", "^PATH"],
        "service" => &[">DOWN", ">UP", "~SERVICE", "~APPS"],
        "user" => &[">DOWN", ">UP", "~USER", "~APPS"],
        "process" => &[">DOWN", ">UP", ">PID", "~APP", "~USER", "~SERVICE"],
        "host" => &[">DOWN", ">UP", "^HOST", country, "~APPS"],
        "country" => &[">DOWN", ">UP", "COUNTRY", "~APPS"],
        "port" => &[">DOWN", ">UP", "PORT", "~APPS"],
        _ => &[">DOWN", ">UP", "~APP", "", "^HOST", country],
    };
    // One line less when the last one says how many are missing.
    let shown = if list.len() > max { max.saturating_sub(1).max(1) } else { list.len() };
    let lines: Vec<Vec<Cell>> = list[..shown]
        .iter()
        .map(|r| {
            // As wide as any speed, so that the columns stand still while the numbers change.
            let mut cells: Vec<Cell> =
                vec![format!("{:>11}", speed(&r["down_bps"])).into(), format!("{:>11}", speed(&r["up_bps"])).into()];
            match by {
                "app" if r["name"].is_string() => cells.extend([text(&r["name"]).into(), text(&r["exe_path"]).into()]),
                "app" => cells.extend([text(&r["label"]).into(), text(&r["exe_path"]).into()]),
                "process" => cells.extend(
                    [number(&r["pid"]).to_string(), text(&r["app"]), text(&r["user"]), text(&r["service"])]
                        .map(Cell::from),
                ),
                "host" => cells.extend([text(&r["label"]), text(&r["country"]), names(&r["apps"])].map(Cell::from)),
                "service" | "user" | "country" | "port" => {
                    cells.extend([text(&r["label"]), names(&r["apps"])].map(Cell::from));
                }
                _ => {
                    cells.extend(who_and_whom(r, &r["port"], &r["service_name"], is_wide(width)));
                    cells.push(text(&r["country"]).into());
                }
            }
            cells
        })
        .collect();
    let mut out = table_with_width(headers, &lines, width);
    if shown < list.len() {
        out.push_str(&paint(&format!("{} more\n", list.len() - shown), Color::Dim));
    }
    if v["truncated"] == true {
        out.push_str("Only the busiest connections are in this list.\n");
    }
    out
}

fn names(value: &Value) -> String {
    rows(value).iter().map(text).collect::<Vec<_>>().join(", ")
}

/// App, arrow and host. The port is written after the side that was contacted.
fn who_and_whom(row: &Value, port: &Value, service: &Value, with_names: bool) -> [Cell; 3] {
    let app = text(&row["app"]);
    let host = clean(views::host(row));
    let end = clean(&views::port_end(port, service, &row["proto"], with_names));
    if row["incoming"] == true {
        [Cell::with_end(app, &end), "<-".into(), host.into()]
    } else {
        let host = if host.contains(':') { format!("[{host}]") } else { host };
        [app.into(), "->".into(), Cell::with_end(host, &end)]
    }
}

pub fn apps(v: &Value) -> String {
    let list: Vec<_> = rows(&v["apps"])
        .iter()
        .map(|a| {
            [size(&a["today_bytes_down"]), size(&a["today_bytes_up"]), text(&a["name"]), text(&a["exe_path"])]
                .map(Cell::from)
                .into()
        })
        .collect();
    if list.is_empty() {
        return "No traffic recorded yet.\n".into();
    }
    table(&[">DOWN TODAY", ">UP TODAY", "~APP", "^PATH"], &list)
}

fn traffic_by_app(v: &Value) -> String {
    let apps: Vec<_> = rows(&v["apps"])
        .iter()
        .map(|a| {
            [size(&a["bytes_down"]), size(&a["bytes_up"]), text(&a["name"]), text(&a["exe_path"])]
                .map(Cell::from)
                .into()
        })
        .collect();
    table(&[">DOWN", ">UP", "~APP", "^PATH"], &apps)
}

const NO_TRAFFIC: &str = "No traffic recorded in this period.\n";

pub fn usage(v: &Value) -> String {
    let days: Vec<_> = rows(&v["by_day"])
        .iter()
        .map(|d| [date(&d["day"]), size(&d["bytes_down"]), size(&d["bytes_up"])].map(Cell::from).into())
        .collect();
    if days.is_empty() {
        return NO_TRAFFIC.into();
    }
    format!("{}\n{}", table(&["DAY", ">DOWN", ">UP"], &days), traffic_by_app(v))
}

pub fn usage_by_app(v: &Value) -> String {
    if rows(&v["apps"]).is_empty() {
        return NO_TRAFFIC.into();
    }
    traffic_by_app(v)
}

pub fn breakdown(v: &Value) -> String {
    let list = rows(&v["rows"]);
    if list.is_empty() {
        return NO_TRAFFIC.into();
    }
    let by = v["by"].as_str().unwrap_or_default();
    let title = match by {
        "hour" => "HOUR",
        "day" => "DAY",
        "host" => "^HOST",
        "country" => "~COUNTRY",
        "network" => "~NETWORK",
        "port" => "PORT",
        "service" => "~SERVICE",
        "user" => "~USER",
        _ => "~NAME",
    };
    let total = |r: &Value| number(&r["bytes_down"]).saturating_add(number(&r["bytes_up"]));
    let most = list.iter().map(total).max().unwrap_or(0);
    // Bars are for people. Pipes get the plain table.
    let bars = style().width.map(|w| if w >= WIDE { 30 } else { 16 });
    let lines: Vec<Vec<Cell>> = list
        .iter()
        .map(|r| {
            let label = match by {
                "hour" => date_time(&views::time_key(r)),
                "day" => date(&views::time_key(r)),
                _ => text_or(&r["label"], "unknown"),
            };
            let mut cells: Vec<Cell> = vec![label.into(), size(&r["bytes_down"]).into(), size(&r["bytes_up"]).into()];
            if let Some(width) = bars {
                cells.push(Cell::from(bar(total(r), most, width)).color(Color::Cyan));
            }
            cells
        })
        .collect();
    let headers = [title, ">DOWN", ">UP", ""];
    table(&headers[..if bars.is_some() { 4 } else { 3 }], &lines)
}

pub fn connections(v: &Value) -> String {
    let width = style().width;
    let list: Vec<Vec<Cell>> = rows(&v["connections"])
        .iter()
        .map(|c| {
            let mut cells: Vec<Cell> = vec![clock(&c["last_seen"]).into()];
            cells.extend(who_and_whom(c, &c["remote_port"], &c["service"], is_wide(width)));
            cells.extend([text(&c["country"]), size(&c["bytes_down"]), size(&c["bytes_up"])].map(Cell::from));
            cells
        })
        .collect();
    if list.is_empty() {
        return "No connections recorded today.\n".into();
    }
    table(&["LAST SEEN", "~APP", "", "^HOST", country_title(width), ">DOWN", ">UP"], &list)
}

/// One line of `nettle connections --follow`. Pipes also get the date, user and service, uncut.
pub fn new_connection(c: &Value) -> String {
    let mut cells: Vec<Cell> = Vec::new();
    let mut widths = Vec::new();
    let mut add = |cell: Cell, width: usize| {
        cells.push(cell);
        widths.push(width);
    };
    // In the narrow column for the app, its name matters more than that of the port.
    let end = views::port_end(&c["port"], &c["service_name"], &c["proto"], true);
    let fits = c["incoming"] != true || text(&c["app"]).chars().count() + end.chars().count() <= 20;
    let named = fits || style().width.is_none();
    let [app, arrow, host] = who_and_whom(c, &c["port"], &c["service_name"], named);
    let (country, user) = (text(&c["country"]), text(&c["user"]));
    match style().width {
        Some(width) => {
            let user_width = if width >= WIDE { 12 } else { 0 };
            // What is left after time, app, arrow, country, user and the gaps between them.
            let room = width.saturating_sub(8 + 20 + 2 + 2 + 8 + user_width).max(16);
            add(clock(&c["ts"]).into(), 8);
            add(app, 20);
            add(arrow, 2);
            add(host, room);
            add(country.into(), 2);
            if user_width > 0 {
                add(user.into(), user_width - 2);
            }
        }
        None => {
            add(format!("{} {}", date(&c["ts"]), clock(&c["ts"])).into(), 19);
            add(app, 24);
            add(arrow, 2);
            add(host, 40);
            add(country.into(), 2);
            add(user.into(), 10);
            add(text(&c["service"]).into(), 0);
        }
    }
    let end = if style().width.is_some() { Cut::End } else { Cut::Never };
    let start = if style().width.is_some() { Cut::Start } else { Cut::Never };
    let cuts = [Cut::Never, end, Cut::Never, start, Cut::Never, end, end];
    line(&cells, &widths, &[false; 7], &cuts) + "\n"
}

pub fn ports(v: &Value) -> String {
    let list: Vec<Vec<Cell>> = rows(&v["ports"])
        .iter()
        .map(|p| {
            let open_to = match p["reach"].as_str() {
                Some("local") => Cell::from("this host"),
                Some("all") => Cell::from("all networks").color(Color::Yellow),
                _ => Cell::from(format!("via {}", text(&p["address"]))).color(Color::Yellow),
            };
            let pid = p["pid"].as_u64().filter(|pid| *pid > 0).map_or_else(|| "-".into(), |pid| pid.to_string());
            vec![
                format!("{}/{}", number(&p["port"]), text(&p["proto"])).into(),
                text(&p["service_name"]).into(),
                open_to,
                text(&p["app"]).into(),
                pid.into(),
                text(&p["user"]).into(),
                text(&p["service"]).into(),
            ]
        })
        .collect();
    if list.is_empty() {
        return "No program is waiting for connections.\n".into();
    }
    // Only long IPv6 addresses may be shortened: this is what people look for.
    let long = rows(&v["ports"]).iter().any(|p| text(&p["address"]).len() > 15);
    let open_to = if long { "~OPEN TO" } else { "OPEN TO" };
    table(&["PORT", "USE", open_to, "~APP", ">PID", "~USER", "~SERVICE"], &list)
}

pub fn public_ports(v: &Value) -> String {
    if rows(&v["ports"]).is_empty() {
        return "No program is waiting for connections from other computers.\n".into();
    }
    ports(v)
}

fn severity(alert: &Value) -> Cell {
    let cell = Cell::from(text(&alert["severity"]));
    match alert["severity"].as_str() {
        Some("high") => cell.color(Color::Red),
        Some("warning") => cell.color(Color::Yellow),
        _ => cell,
    }
}

pub fn alerts(v: &Value) -> String {
    let mut out = String::new();
    // The text goes below the title, where long ones have room.
    for alert in rows(&v["alerts"]) {
        let mark = if alert["read"] == false { "*" } else { "" };
        let cells =
            [Cell::from(mark), date_time(&alert["created_at"]).into(), severity(alert), text(&alert["title"]).into()];
        out.push_str(&line(&cells, &[1, 16, 7, 0], &[false; 4], &[Cut::Never; 4]));
        out.push('\n');
        out.push_str(&wrap(alert["body"].as_str().unwrap_or_default(), 21, style().width));
    }
    let unread = number(&v["unread"]);
    if out.is_empty() {
        out.push_str(if unread > 0 { "No alerts to show.\n" } else { "No alerts.\n" });
    }
    if unread > 0 {
        out.push_str(&format!("\n* {unread} not read yet. Mark all as read with: nettle alerts --read\n"));
    }
    let off: Vec<String> = v["kinds"]
        .as_object()
        .map(|kinds| kinds.iter().filter(|(_, on)| **on == false).map(|(kind, _)| clean(kind)).collect())
        .unwrap_or_default();
    if !off.is_empty() {
        out.push_str(&format!("\nTurned off: {}\n", off.join(", ")));
    }
    let muted = rows(&v["muted"]);
    // Several programs can have the same name.
    let is_double = |name: &Value| muted.iter().filter(|m| m["name"] == *name).count() > 1;
    let muted: Vec<String> =
        muted.iter().map(|m| text(&m[if is_double(&m["name"]) { "exe_path" } else { "name" }])).collect();
    if !muted.is_empty() {
        out.push_str(&format!("\nMuted apps: {}\n", muted.join(", ")));
    }
    out
}

/// One line of `nettle alerts --follow`.
pub fn new_alert(alert: &Value) -> String {
    let body = alert["body"].as_str().unwrap_or_default().split_whitespace().collect::<Vec<_>>().join(" ");
    let cells = [
        Cell::from(format!("{} {}", date(&alert["created_at"]), clock(&alert["created_at"]))),
        severity(alert),
        format!("{}. {}", text(&alert["title"]), clean(&body)).trim_end_matches([' ', '.']).into(),
    ];
    line(&cells, &[19, 7, 0], &[false; 3], &[Cut::Never; 3]) + "\n"
}

pub fn alerts_read(v: &Value) -> String {
    format!("Marked {} as read\n", count(number(&v["changed"]), "alert", "alerts"))
}

pub fn alerts_mute(v: &Value) -> String {
    let (app, path) = (text(&v["app"]), text(&v["exe_path"]));
    if v["muted"] == true {
        format!("No more alerts about {app} ({path})\n")
    } else {
        format!("Alerts about {app} ({path}) are on again\n")
    }
}

pub fn alerts_kind(v: &Value) -> String {
    format!("Alerts of the kind {} are {}\n", text(&v["kind"]), if v["on"] == true { "on" } else { "off" })
}

pub fn plan(v: &Value) -> String {
    plan_at(v, term::now())
}

fn plan_at(v: &Value, now: i64) -> String {
    let limit = number(&v["limit_bytes"]);
    if v["enabled"] != true || limit == 0 {
        return "There is no data plan. Set one with, for example: nettle plan set 100G\n".into();
    }
    let weekdays = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
    let day = number(&v["reset_day"]);
    let period = match v["cycle"].as_str() {
        Some("daily") => "per day".to_string(),
        Some("weekly") => {
            format!("per week, from {}", weekdays.get(day as usize).copied().unwrap_or("Sunday"))
        }
        _ => format!("per month, from day {day}"),
    };
    let used = number(&v["used_bytes"]);
    let percent = used as f64 * 100.0 / limit as f64;
    let color = match percent {
        p if p >= 100.0 => Color::Red,
        p if p >= 80.0 => Color::Yellow,
        _ => Color::Green,
    };
    let filled = bar(used, limit, 24);
    let empty = if style().unicode { "░" } else { "." }.repeat(24 - filled.chars().count());
    let mut out = format!(
        "Data plan   {} {period}\nUsed        {} ({percent:.0}%)  {}{}\n",
        format_bytes(limit, false),
        format_bytes(used, false),
        paint(&filled, color),
        paint(&empty, Color::Dim),
    );
    let (start, end) = (v["cycle_start"].as_i64(), v["cycle_end"].as_i64().filter(|end| *end > now));
    let left = end.map(|end| format!("{}, until {}", duration(end - now), date_time(&end.into())));
    if used > limit {
        out.push_str(&format!("Over by     {}\n", format_bytes(used - limit, false)));
        if let Some(left) = left {
            out.push_str(&format!("Time left   {left}\n"));
        }
    } else {
        let time = left.map(|left| format!(" for {left}")).unwrap_or_default();
        out.push_str(&format!("Left        {}{time}\n", format_bytes(limit - used, false)));
    }
    if let (Some(start), Some(end)) = (start, end) {
        if let Some((total, full_at)) = projection(used, limit, start, end, now) {
            out.push_str(&format!("Pace        about {} by the end", format_bytes(total, false)));
            if let Some(time) = full_at.map(Value::from) {
                let time = if v["cycle"] == "daily" { date_time(&time) } else { date(&time) };
                out.push_str(&format!(", used up around {time}"));
            }
            out.push('\n');
        }
    }
    let lan = if v["include_lan"] == true { "counts" } else { "does not count" };
    out.push_str(&format!(
        "\nDown {}, up {}. Traffic in the local network {lan}.\n",
        size(&v["bytes_down"]),
        size(&v["bytes_up"])
    ));
    out
}

/// Use at the end of the period, and when the limit is reached if that is still ahead. `None`
/// while too little of the period has passed to tell.
fn projection(used: u64, limit: u64, start: i64, end: i64, now: i64) -> Option<(u64, Option<i64>)> {
    let (passed, length) = (now.checked_sub(start)?, end.checked_sub(start)?);
    if used == 0 || passed <= 0 || passed >= length || passed < length / 10 {
        return None;
    }
    let per_second = used as f64 / passed as f64;
    let total = (per_second * length as f64) as u64;
    let full_at = (used < limit && total > limit).then(|| start + (limit as f64 / per_second) as i64);
    Some((total, full_at))
}

pub fn plan_set(v: &Value) -> String {
    format!("Saved.\n\n{}", plan(v))
}

pub fn plan_off(_: &Value) -> String {
    "There is no data plan any more. The history is kept.\n".into()
}

pub fn devices(v: &Value) -> String {
    let list = rows(&v["devices"]);
    let network = &v["network"];
    let mut out = if network.is_null() {
        String::new()
    } else {
        let online = list.iter().filter(|d| d["online"] == true).count();
        format!("{} on {}, {online} of {} online\n", text(&network["range"]), text(&network["interface"]), list.len())
    };
    let now = term::now();
    if let Some(time) = v["last_scan"].as_i64().filter(|t| *t > 0) {
        out.push_str(&format!("Last scan {} ago", duration(now - time)));
        if v["auto_scan"] == true {
            out.push_str(&format!(", repeated every {}", duration(number(&v["every_minutes"]) as i64 * 60)));
        }
        out.push('\n');
    }
    if v["scanning"] == true {
        out.push_str(&format!("A scan is running ({}%)\n", number(&v["progress"])));
    }
    if v["error"].is_string() {
        out.push_str(&format!("Warning: {}\n", text(&v["error"])));
    }
    if list.is_empty() {
        out.push_str("No devices known yet. Look for them with: nettle devices --scan\n");
        return out;
    }
    let lines: Vec<Vec<Cell>> = list
        .iter()
        .map(|d| {
            let name = match (d["router"] == true, d["name"].is_string()) {
                (true, true) if is_wide(style().width) => Cell::with_end(text(&d["name"]), " (router)"),
                (true, false) => "router".into(),
                _ => text(&d["name"]).into(),
            };
            vec![
                if d["online"] == true { Cell::from("online").color(Color::Green) } else { "offline".into() },
                name,
                text(&d["address"]).into(),
                text(&d["mac"]).into(),
                text(&d["manufacturer"]).into(),
                when(&d["last_seen"], now).into(),
            ]
        })
        .collect();
    out.push('\n');
    out.push_str(&table(&["STATE", "~NAME", "ADDRESS", "MAC", "~MAKER", "LAST SEEN"], &lines));
    out
}

pub fn device_renamed(v: &Value) -> String {
    // One of the two can be unknown.
    let known: Vec<String> =
        [&v["address"], &v["mac"]].into_iter().filter(|part| part.is_string()).map(text).collect();
    let device = known.join(", ");
    match v["name"].as_str().filter(|n| !n.is_empty()) {
        Some(name) => format!("{device} is now called {}\n", clean(name)),
        None => format!("Removed the name of {device}\n"),
    }
}

pub fn device_watch(v: &Value) -> String {
    if v["auto_scan"] != true {
        return "The network is not scanned automatically any more.\n".into();
    }
    let network = if v["network"].is_null() { "the network".into() } else { text(&v["network"]["range"]) };
    format!("Scanning {network} every {}\n", duration(number(&v["every_minutes"]) as i64 * 60))
}

pub fn log(v: &Value) -> String {
    let list: Vec<Vec<Cell>> = rows(&v["log"])
        .iter()
        .map(|l| {
            let time = format!("{} {}", date(&l["ts"]), clock(&l["ts"]));
            [time, text(&l["actor"]), text(&l["action"]), text(&l["detail"])].map(Cell::from).into()
        })
        .collect();
    if list.is_empty() {
        return "Nothing was changed yet.\n".into();
    }
    table(&["TIME", "BY", "ACTION", "DETAIL"], &list)
}

pub fn lock(v: &Value) -> String {
    lock_for(v, term::is_root())
}

fn lock_for(v: &Value, is_root: bool) -> String {
    if v["locked"] != true {
        return "The lock is off. Every member of the group nettle can change blocks, limits and settings.\n\
                Turn it on with: sudo nettle lock on\n"
            .into();
    }
    let mut out = if v["open_until"].is_i64() {
        format!(
            "The lock is open until {}. Every member of the group nettle can make changes.\n\
             Close it sooner with: nettle lock close\n",
            clock(&v["open_until"])
        )
    } else {
        "Nettle is locked on this PC. Everyone in the group nettle can look, but changes need permission.\n".into()
    };
    if v["error"].is_string() {
        out.push_str(&format!("{}\n", text(&v["error"])));
        return out;
    }
    if v["owner"].is_object() {
        out.push_str(&format!("Managed by  {}\n", text(&v["owner"]["name"])));
    }
    let opens = if v["has_passcode"] == true { "the passcode, or sudo" } else { "sudo" };
    out.push_str(&format!("Opens with  {opens}\n"));
    if v["wait_until"].is_i64() {
        out.push_str(&format!("Too many wrong tries. The passcode works again at {}.\n", clock(&v["wait_until"])));
    }
    if v["admin_account"] == true && !is_root {
        out.push_str("Your account can use sudo, so this lock does not stop you.\n");
    }
    out
}

pub fn passcode_saved(_: &Value) -> String {
    "The new passcode is saved.\n".into()
}

pub fn passcode_removed(_: &Value) -> String {
    "The passcode is removed. Only sudo opens the lock now.\n".into()
}

pub fn lock_granted(_: &Value) -> String {
    "For 2 minutes, a new passcode can be chosen in the Nettle app without the old one.\n".into()
}

/// The lock does not stop somebody who can become root.
pub fn admins_warning(admins: &[String]) -> Option<String> {
    let names = admins.iter().map(|name| clean(name)).collect::<Vec<_>>().join(", ");
    (!admins.is_empty()).then(|| {
        format!("Members of the group nettle who can also use sudo can still change everything, and remove the lock: {names}")
    })
}

pub fn metrics(v: &Value) -> String {
    let text = v["text"].as_str().unwrap_or_default();
    // Exactly as it is for programs. A terminal must not run what names contain.
    if style().width.is_some() { clean_lines(text) + "\n" } else { text.into() }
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
    let mut out = format!("Unblocked {} ({})\n", text(&v["app"]), text(&v["exe_path"]));
    let rule = &v["still_blocked_by"];
    if rule.is_object() {
        let id = text(&rule["id"]);
        out.push_str(&format!("Automatic rule {id} still blocks it. Turn that off with: nettle auto off {id}\n"));
    }
    out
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
            [text(&r["app_name"]), direction.into(), until, text(&r["exe_path"])].map(Cell::from).into()
        })
        .collect();
    if list.is_empty() {
        return "Nothing is blocked.\n".into();
    }
    table(&["~APP", "BLOCKED", "UNTIL", "^PATH"], &list)
}

pub fn limited(v: &Value) -> String {
    let (app, path) = (text(&v["app"]), text(&v["exe_path"]));
    if v["download_bps"].is_null() && v["upload_bps"].is_null() {
        return format!("Removed the speed limit of {app} ({path})\n");
    }
    format!("Limited {app} ({path}): down {}, up {}\n", limit_speed(&v["download_bps"]), limit_speed(&v["upload_bps"]))
}

pub fn computer_limited(v: &Value) -> String {
    let mut out = if v["download_bps"].is_null() && v["upload_bps"].is_null() {
        "Removed the speed limit of the whole computer\n".to_string()
    } else {
        let (down, up) = (limit_speed(&v["download_bps"]), limit_speed(&v["upload_bps"]));
        format!("Limited the whole computer: down {down}, up {up}\n")
    };
    if v["source"] == "auto" {
        let (down, up) = (limit_speed(&v["active_download_bps"]), limit_speed(&v["active_upload_bps"]));
        out.push_str(&format!("An automatic rule is active too. Together: down {down}, up {up}\n"));
    }
    out.push_str(&warning(&v["error"]));
    out
}

fn warning(error: &Value) -> String {
    if error.is_string() { format!("\nWarning: {}\n", text(error)) } else { String::new() }
}

const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// Such as `Mon-Fri` or `Mon, Wed, Sat-Sun`.
fn day_names(days: &Value) -> String {
    let on = |day: usize| rows(days).iter().any(|d| d.as_u64() == Some(day as u64 + 1));
    if (0..7).all(on) {
        return "Every day".into();
    }
    let mut parts: Vec<String> = Vec::new();
    let mut day = 0;
    while day < 7 {
        let end = (day..7).take_while(|d| on(*d)).last();
        match end {
            Some(end) if end > day => parts.push(format!("{}-{}", DAYS[day], DAYS[end])),
            Some(_) => parts.push(DAYS[day].into()),
            None => {}
        }
        day = end.unwrap_or(day) + 1;
    }
    parts.join(", ")
}

/// What a rule does, to what, and when.
pub fn auto_rule_parts(rule: &Value) -> [String; 3] {
    let then = &rule["then"];
    let does = if then["kind"] == "block" {
        "block".into()
    } else {
        let part = |name: &str, bps: &Value| (!bps.is_null()).then(|| format!("{name} {}", speed(bps)));
        [part("down", &then["down"]), part("up", &then["up"])].into_iter().flatten().collect::<Vec<_>>().join(", ")
    };
    let target = if rule["target"]["kind"] == "computer" {
        "whole computer".into()
    } else if rule["target"]["kind"] == "websites" {
        rows(&rule["target"]["sites"]).iter().map(text).collect::<Vec<_>>().join(", ")
    } else {
        rows(&rule["app_names"]).iter().map(text).collect::<Vec<_>>().join(", ")
    };
    let when = &rule["when"];
    let when = if when["kind"] == "allowance" {
        format!("after {} per {}", size(&when["bytes"]), text(&when["period"]))
    } else if when["from"] == when["to"] {
        day_names(&when["days"])
    } else {
        format!("{} {}-{}", day_names(&when["days"]), text(&when["from"]), text(&when["to"]))
    };
    [does, target, when]
}

fn auto_rule_state(rule: &Value) -> Cell {
    let until = |start: &str| match rule["next_change"].is_i64() {
        true => format!("{start} {}", date_time(&rule["next_change"])),
        false => String::new(),
    };
    if rule["enabled"] == false {
        Cell::from("off").color(Color::Dim)
    } else if rule["error"].is_string() {
        Cell::from("error").color(Color::Red)
    } else if rule["active"] == true {
        Cell::from(format!("active {}", until("until")).trim_end()).color(Color::Yellow)
    } else if rule["used_bytes"].is_number() {
        Cell::from(format!("{} used", size(&rule["used_bytes"])))
    } else {
        Cell::from(until("starts"))
    }
}

pub fn auto_rules(v: &Value) -> String {
    let list = rows(&v["rules"]);
    let cells: Vec<_> = list
        .iter()
        .map(|rule| {
            let [does, target, when] = auto_rule_parts(rule).map(Cell::from);
            vec![text(&rule["id"]).into(), does, target, when, auto_rule_state(rule), text_or(&rule["name"], "").into()]
        })
        .collect();
    let mut out = if cells.is_empty() {
        "There are no automatic rules. See: nettle auto add --help\n".into()
    } else {
        table(&[">ID", "RULE", "~FOR", "WHEN", "NOW", "~NAME"], &cells)
    };
    for rule in list.iter().filter(|rule| rule["error"].is_string()) {
        out.push_str(&format!("\nRule {}: {}\n", text(&rule["id"]), text(&rule["error"])));
    }
    out.push_str(&warning(&v["error"]));
    out
}

pub fn auto_rule_saved(rule: &Value) -> String {
    let [does, target, when] = auto_rule_parts(rule);
    let state = match (rule["enabled"] == false, rule["active"] == true) {
        (true, _) => "off",
        (_, true) => "active now",
        _ => "on",
    };
    format!("Rule {} is {state}: {does}, {target}, {when}\n{}", text(&rule["id"]), warning(&rule["error"]))
}

pub fn auto_rule_removed(_: &Value) -> String {
    "Removed the rule\n".into()
}

pub fn limits(v: &Value) -> String {
    let list: Vec<_> = rows(&v["limits"])
        .iter()
        .map(|l| {
            [limit_speed(&l["download_bps"]), limit_speed(&l["upload_bps"]), text(&l["app"]), text(&l["exe_path"])]
                .map(Cell::from)
                .into()
        })
        .collect();
    let mut out = if list.is_empty() {
        "There are no speed limits.\n".into()
    } else {
        table(&[">DOWN", ">UP", "~APP", "^PATH"], &list)
    };
    let computer = &v["computer"];
    if computer["source"].is_string() {
        let (down, up) = (limit_speed(&computer["active_download_bps"]), limit_speed(&computer["active_upload_bps"]));
        out.push_str(&format!("\nWhole computer: down {down}, up {up}\n"));
    }
    out.push_str(&warning(&v["error"]));
    out.push_str(&warning(&computer["error"]));
    out
}

pub fn countries(v: &Value) -> String {
    let codes = rows(&v["codes"]).iter().map(text).collect::<Vec<_>>().join(", ");
    let mut out = match (v["enabled"] == true, codes.is_empty()) {
        (true, _) => format!("Blocked countries: {codes}\n"),
        (_, true) => "No country is blocked. Block one with, for example: nettle countries block CN\n".into(),
        _ => format!("No country is blocked now. On the list: {codes}\nBlock them with: nettle countries on\n"),
    };
    if v["enabled"] == true && v["data_date"].is_i64() {
        let ranges = count(number(&v["ranges"]), "range", "ranges");
        out.push_str(&format!("{ranges} of addresses, from country data of {}\n", date(&v["data_date"])));
    }
    for app in rows(&v["except_apps"]) {
        out.push_str(&format!("Not for {}\n", text(app)));
    }
    let list: Vec<Vec<Cell>> = rows(&v["blocked_today"])
        .iter()
        .map(|b| [text(&b["code"]), number(&b["count"]).to_string(), text(&b["last_app"]), clock(&b["last_time"])].map(Cell::from).into())
        .collect();
    if !list.is_empty() {
        out.push_str(&format!("\n{}", table(&["BLOCKED TODAY", ">TRIES", "~LAST APP", "LAST TIME"], &list)));
    }
    out + &warning(&v["error"])
}

pub fn ask(v: &Value) -> String {
    let mut out = if v["mode"] == "ask" {
        "New programs cannot use the internet until you allow them.\n".to_string()
    } else {
        "New programs can use the internet without a question. Change that with: nettle ask on\n".into()
    };
    let waiting: Vec<Vec<Cell>> = rows(&v["waiting"])
        .iter()
        .map(|q| {
            let host = text(if q["host"].is_string() { &q["host"] } else { &q["remote_ip"] });
            let host = if host.contains(':') { format!("[{host}]") } else { host };
            let end = if q["port"].is_u64() { format!(":{}", number(&q["port"])) } else { format!(" ({})", text(&q["protocol"])) };
            vec![
                clock(&q["last"]).into(), text(&q["name"]).into(), Cell::with_end(host, &end),
                text(&q["country"]).into(), number(&q["tries"]).to_string().into(), text(&q["path"]).into(),
            ]
        })
        .collect();
    if !waiting.is_empty() {
        let headers = ["LAST TRY", "~WAITING", "^WANTS TO REACH", "CC", ">TRIES", "^PATH"];
        out.push_str(&format!("\n{}", table(&headers, &waiting)));
        out.push_str("\nAnswer with: nettle ask allow APP, or nettle ask block APP\n");
    }
    let (before, answers): (Vec<&Value>, Vec<&Value>) = rows(&v["answers"]).iter().partition(|a| a["known_before"] == true);
    let list: Vec<Vec<Cell>> = answers
        .iter()
        .map(|a| {
            let answer = if a["allow"] == true { Cell::from("allowed") } else { Cell::from("blocked").color(Color::Yellow) };
            let until = if a["until_restart"] == true { "restart" } else { "changed" };
            vec![text(&a["name"]).into(), answer, until.into(), text(&a["path"]).into()]
        })
        .collect();
    if !list.is_empty() {
        out.push_str(&format!("\n{}", table(&["~APP", "ANSWER", "UNTIL", "^PATH"], &list)));
    }
    if !before.is_empty() {
        let programs = count(before.len() as u64, "program is", "programs are");
        out.push_str(&format!("\n{programs} allowed because Nettle knew them before.\n"));
    }
    out + &warning(&v["error"])
}

pub fn vpn_guard(v: &Value) -> String {
    let adapter = text(&v["adapter_name"]);
    let mut out = match (v["enabled"] == true, v["adapter_up"] == true) {
        (true, true) => format!("Protected: the internet works only through {adapter}.\n"),
        (true, false) => format!("The VPN ({adapter}) is down, so the internet is blocked.\n"),
        _ => "The VPN guard is off. The internet works on every interface.\n".into(),
    };
    if v["enabled"] == true {
        for program in rows(&v["programs"]) {
            out.push_str(&format!("Program of the VPN, free on every interface: {}\n", text(program)));
        }
        let lan = if v["allow_lan"] == true { "works" } else { "is blocked too" };
        out.push_str(&format!("The local network {lan}.\n"));
    }
    let list: Vec<Vec<Cell>> = rows(&v["adapters"])
        .iter()
        .map(|a| {
            let state = if a["up"] == true { "up" } else { "down" };
            let kind = if a["likely_vpn"] == true { "VPN" } else { "" };
            [text(&a["name"]), state.into(), kind.into(), text_or(&a["program"], "")].map(Cell::from).into()
        })
        .collect();
    if !list.is_empty() {
        out.push_str(&format!("\n{}", table(&["INTERFACE", "STATE", "LIKELY", "^PROGRAM"], &list)));
    }
    out + &warning(&v["error"])
}

/// Why a website is blocked.
fn site_reason(v: &Value) -> String {
    match v["reason"].as_str() {
        Some("list") => format!("block list {}", text(&v["entry"])),
        Some("user") => format!("your list, {}", text(&v["entry"])),
        Some("schedule") => format!("automatic rule, {}", text(&v["entry"])),
        Some("encrypted_dns") => "encrypted DNS".into(),
        _ => "-".into(),
    }
}

pub fn sites(v: &Value) -> String {
    let names = |field: &str| rows(&v[field]).iter().map(text).collect::<Vec<_>>().join(", ");
    let is_on = v["enabled"] == true;
    let mut out = if is_on {
        format!("Websites are blocked. Today: {}\n", count(number(&v["blocked_today"]), "time", "times"))
    } else {
        "Blocking of websites is off. Start with, for example: nettle sites block youtube.com\n".into()
    };
    for (title, field) in [("Blocked", "blocked"), ("Allowed", "allowed"), ("Blocked by automatic rules now", "scheduled")] {
        let names = names(field);
        if !names.is_empty() {
            out.push_str(&format!("{title}: {names}\n"));
        }
    }
    if v["block_encrypted_dns"] == true {
        out.push_str("Browsers are kept from switching to encrypted DNS by themselves.\n");
    }
    let lists: Vec<Vec<Cell>> = rows(&v["lists"])
        .iter()
        .map(|list| {
            let state = match list["state"].as_str() {
                Some("off") if list["on"] == true => Cell::from("on, but blocking is off").color(Color::Dim),
                Some("off") => Cell::from("off").color(Color::Dim),
                Some("failed") => Cell::from("failed").color(Color::Red),
                _ => Cell::from(text(&list["state"])),
            };
            let names = if number(&list["domains"]) > 0 { number(&list["domains"]).to_string() } else { "-".into() };
            let updated = if list["updated"].is_i64() { date(&list["updated"]) } else { "-".into() };
            vec![text(&list["id"]).into(), state, names.into(), updated.into(), text(&list["name"]).into(), text(&list["author"]).into()]
        })
        .collect();
    if !lists.is_empty() {
        out.push_str(&format!("\n{}", table(&["BLOCK LIST", "STATE", ">WEBSITES", "UPDATED", "~NAME", "BY"], &lists)));
    }
    let recent: Vec<Vec<Cell>> = rows(&v["recent"])
        .iter()
        .take(20)
        .map(|r| [date_time(&r["last"]), number(&r["count"]).to_string(), text(&r["name"]), site_reason(r)].map(Cell::from).into())
        .collect();
    if !recent.is_empty() {
        out.push_str(&format!("\n{}", table(&["LAST TRY", ">TRIES", "^BLOCKED", "~BECAUSE OF"], &recent)));
    }
    for list in rows(&v["lists"]).iter().filter(|list| list["error"].is_string()) {
        let why = text(&list["error"]);
        out.push_str(&format!("\nBlock list {} could not be updated: {}.\n", text(&list["id"]), why.trim_end_matches('.')));
    }
    if v["note"].is_string() {
        out.push_str(&format!("\nNote: {}\n", text(&v["note"])));
    }
    out + &warning(&v["error"])
}

pub fn site_checked(v: &Value) -> String {
    let name = text(&v["name"]);
    match (v["blocked"] == true, v["reason"].is_string()) {
        (true, _) => format!("{name} is blocked: {}\n", site_reason(v)),
        (false, true) => format!("{name} is allowed: {}\n", site_reason(v)),
        (false, false) => format!("{name} is not blocked\n"),
    }
}

pub fn panic(v: &Value) -> String {
    let mut out = format!("Removed {} blocks and {} speed limits. ", number(&v["blocks"]), number(&v["limits"]));
    if v["computer_limit"] == true {
        out.push_str("Removed the limit of the whole computer. ");
    }
    let rules = number(&v["auto_rules"]);
    if rules > 0 {
        out.push_str(&format!("Turned off {}. ", count(rules, "automatic rule", "automatic rules")));
    }
    let on = |field: &str, name: &'static str| (v[field] == true).then_some(name);
    let off: Vec<&str> = [
        on("countries", "blocked countries"), on("ask", "asking"), on("vpn_guard", "the VPN guard"), on("sites", "blocked websites"),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !off.is_empty() {
        out.push_str(&format!("Turned off {}. ", off.join(", ")));
    }
    out.push_str("Nothing is restricted now.\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hostile_names_cannot_control_the_terminal() {
        let bad = "a\u{1b}[2Jb\n";
        let app = json!({ "apps": [{ "name": bad, "exe_path": "/x", "today_bytes_down": 1, "today_bytes_up": 2 }] });
        assert_eq!(apps(&app).lines().count(), 2);
        let row = json!({
            "app": bad, "incoming": false, "remote_addr": bad, "domain": bad, "user": bad, "service": bad,
            "country": bad, "service_name": bad, "proto": bad, "title": bad, "body": bad, "severity": bad,
            "detail": bad, "action": bad, "actor": bad, "name": bad, "manufacturer": bad, "mac": bad, "address": bad,
            "reach": bad, "label": bad, "ts": 1, "created_at": 1,
        });
        let list = json!([row]);
        for out in [
            apps(&app),
            new_connection(&row),
            new_alert(&row),
            connections(&json!({ "connections": list })),
            ports(&json!({ "ports": list })),
            alerts(&json!({ "alerts": list, "muted": list })),
            devices(&json!({ "devices": list, "error": bad })),
            log(&json!({ "log": list })),
            top(&json!({ "by": "connection", "rows": list })),
            breakdown(&json!({ "by": "host", "rows": list })),
            lock_for(&json!({ "locked": true, "owner": { "name": bad } }), false),
            lock_for(&json!({ "locked": true, "error": bad }), false),
            admins_warning(&[bad.into()]).unwrap(),
            countries(&json!({ "enabled": true, "codes": [bad], "except_apps": [bad], "error": bad,
                "blocked_today": [{ "code": bad, "last_app": bad }] })),
            ask(&json!({ "waiting": [{ "name": bad, "host": bad, "path": bad, "protocol": bad }],
                "answers": [{ "name": bad, "path": bad }] })),
            vpn_guard(&json!({ "enabled": true, "adapter_name": bad, "programs": [bad], "adapters": [{ "name": bad, "program": bad }] })),
            sites(&json!({ "enabled": true, "blocked": [bad], "note": bad, "error": bad, "recent": [{ "name": bad, "entry": bad, "reason": "list" }],
                "lists": [{ "id": bad, "name": bad, "author": bad, "state": bad, "error": bad }] })),
            site_checked(&json!({ "name": bad, "blocked": true, "reason": "user", "entry": bad })),
        ] {
            assert!(!out.contains('\u{1b}'), "{out}");
        }
    }

    #[test]
    fn the_port_belongs_to_the_side_that_was_contacted() {
        let v = json!({ "connections": [
            { "app": "curl", "proto": "tcp", "incoming": false, "remote_addr": "2001:db8::1", "remote_port": 443,
              "domain": null, "country": "US", "service": "https", "last_seen": 0, "bytes_down": 1500, "bytes_up": 1 },
            { "app": "sshd", "proto": "tcp", "incoming": true, "remote_addr": "10.0.0.2", "remote_port": 22,
              "domain": "laptop.lan", "country": null, "service": "ssh", "last_seen": 0, "bytes_down": 1, "bytes_up": 1 },
        ] });
        let out = connections(&v);
        assert!(out.contains("curl           ->  [2001:db8::1]:443 (https)  US"), "{out}");
        assert!(out.contains("sshd:22 (ssh)  <-  laptop.lan                 -"), "{out}");
    }

    #[test]
    fn followed_lines_are_complete_in_pipes() {
        let long = "a-host-name-that-is-longer-than-its-column.example.com";
        let v = json!({
            "app": "curl", "proto": "udp", "incoming": false, "remote_addr": "10.0.0.2", "domain": long, "port": 443,
            "service_name": "https", "country": null, "user": "dev", "service": "container web", "ts": 0,
        });
        let out = new_connection(&v);
        assert!(out.contains(&format!("->  {long}:443 (https, udp)  -")), "{out}");
        assert!(out.ends_with("dev         container web\n"), "{out}");
        let alert = json!({ "created_at": 0, "severity": "high", "title": "Spike", "body": "One\n\nTwo." });
        assert!(new_alert(&alert).ends_with("  high     Spike. One Two\n"));
    }

    #[test]
    fn top_shows_what_fits_and_counts_the_rest() {
        let apps: Vec<Value> =
            (0..9).map(|i| json!({ "name": format!("app{i}"), "exe_path": "/x", "down_bps": 1, "up_bps": 0 })).collect();
        let v = json!({ "apps": apps });
        let out = speeds(&v, 5, Some(80));
        assert_eq!((out.lines().count(), out.lines().last()), (6, Some("5 more")));
        assert_eq!(speeds(&v, 9, Some(80)).lines().count(), 10);
        assert!(speeds(&json!({ "apps": [] }), 5, None).starts_with("Nothing"));
    }

    #[test]
    fn plans_are_projected_only_when_that_means_something() {
        let day = 86_400;
        assert_eq!(projection(10, 100, 0, 10 * day, day / 2), None);
        assert_eq!(projection(0, 100, 0, 10 * day, 5 * day), None);
        assert_eq!(projection(10, 100, 0, 10 * day, 5 * day), Some((20, None)));
        assert_eq!(projection(80, 100, 0, 8 * day, 4 * day), Some((160, Some(5 * day))));
        assert_eq!(projection(120, 100, 0, 8 * day, 4 * day), Some((240, None)));
        assert_eq!(projection(10, 100, 0, day, 2 * day), None);

        let mut v = json!({
            "enabled": true, "limit_bytes": 100_000_000_000_u64, "used_bytes": 80_000_000_000_u64, "cycle": "weekly",
            "reset_day": 1, "cycle_start": 0, "cycle_end": 8 * day, "bytes_down": 1, "bytes_up": 1,
        });
        let out = plan_at(&v, 4 * day);
        assert!(out.contains("100.00 GB per week, from Monday") && out.contains("(80%)"), "{out}");
        assert!(out.contains("20.00 GB for 4 days") && out.contains("about 160.00 GB"), "{out}");
        v["used_bytes"] = json!(130_000_000_000_u64);
        assert!(plan_at(&v, 4 * day).contains("Over by     30.00 GB"));
        assert!(plan_at(&json!({ "enabled": false }), 0).starts_with("There is no data plan"));
    }

    #[test]
    fn programs_with_the_same_name_are_told_apart() {
        let app = |name: &str, path: &str| json!({ "name": name, "exe_path": path });
        let muted = [app("apt", "/m/http"), app("apt", "/m/https"), app("curl", "/usr/bin/curl")];
        assert!(alerts(&json!({ "muted": muted })).ends_with("Muted apps: /m/http, /m/https, curl\n"));
        assert_eq!(unblocked(&json!({ "app": "apt", "exe_path": "/m/http" })), "Unblocked apt (/m/http)\n");
    }

    #[test]
    fn the_lock_says_what_works() {
        let off = json!({ "available": true, "locked": false, "admin_account": true });
        assert!(lock_for(&off, false).starts_with("The lock is off."));
        let mut v = json!({
            "locked": true, "open_until": null, "owner": { "id": "00", "name": "Main PC" }, "has_passcode": false,
            "wait_until": null, "admin_account": false,
        });
        assert_eq!(lock_for(&v, false).lines().skip(1).collect::<Vec<_>>(), ["Managed by  Main PC", "Opens with  sudo"]);
        (v["has_passcode"], v["wait_until"], v["admin_account"]) = (json!(true), json!(60), json!(true));
        let out = lock_for(&v, false);
        assert!(out.contains("the passcode, or sudo") && out.contains("works again at") && out.contains("Your account"), "{out}");
        assert!(!lock_for(&v, true).contains("Your account"));
        v["open_until"] = json!(60);
        assert!(lock_for(&v, false).starts_with("The lock is open until"));
        assert_eq!(admins_warning(&[]), None);
        assert!(admins_warning(&["anna".into(), "ben".into()]).unwrap().ends_with(": anna, ben"));
    }

    #[test]
    fn automatic_rules_are_told_in_words() {
        let days = |days: &[u8]| day_names(&json!(days));
        assert_eq!((days(&[1, 2, 3, 4, 5]).as_str(), days(&[1, 3, 6, 7]).as_str()), ("Mon-Fri", "Mon, Wed, Sat-Sun"));
        assert_eq!(days(&[7, 6, 5, 4, 3, 2, 1]), "Every day");
        let rule = json!({
            "id": 2, "name": "Night\u{1b}", "enabled": true, "active": false, "app_names": ["steam", "discord"],
            "target": { "kind": "apps", "apps": [] }, "then": { "kind": "limit", "down": 500_000, "up": null },
            "when": { "kind": "allowance", "bytes": 5_000_000_000u64, "period": "month", "reset_day": 1 },
            "used_bytes": 3_100_000_000u64, "next_change": null, "error": null,
        });
        let out = auto_rules(&json!({ "rules": [rule], "error": "Damaged" }));
        for part in ["steam, discord", "after 5.00 GB per month", "3.10 GB used", "Night", "Warning: Damaged"] {
            assert!(out.contains(part), "{part} in {out}");
        }
        assert!(!out.contains('\u{1b}'));
        let sites = json!({
            "id": 3, "enabled": true, "active": true, "app_names": [], "then": { "kind": "block" },
            "target": { "kind": "websites", "sites": ["a.com", "b.com"] },
            "when": { "kind": "schedule", "days": [1], "from": "09:00", "to": "17:00" },
        });
        assert_eq!(auto_rule_parts(&sites), ["block", "a.com, b.com", "Mon 09:00-17:00"]);
        let limited = computer_limited(&json!({ "download_bps": 1_000_000, "source": "manual" }));
        assert_eq!(limited, "Limited the whole computer: down 1.00 MB/s, up no limit\n");
        assert!(panic(&json!({ "blocks": 0, "limits": 0, "auto_rules": 1 })).contains("Turned off 1 automatic rule. "));
    }

    #[test]
    fn protection_says_what_is_blocked() {
        let guard = |on: bool, up: bool| vpn_guard(&json!({ "enabled": on, "adapter_name": "wg0", "adapter_up": up }));
        assert!(guard(true, true).starts_with("Protected") && guard(false, true).contains("off"));
        assert!(guard(true, false).contains("(wg0) is down, so the internet is blocked"));
        let blocked = json!({ "name": "ads.a.com", "count": 14, "reason": "list", "entry": "ads", "last": 1_766_600_000 });
        let out = sites(&json!({ "enabled": true, "blocked": ["a.com"], "blocked_today": 14, "recent": [blocked] }));
        assert!(out.contains("Today: 14 times\nBlocked: a.com\n") && out.contains("block list ads"), "{out}");
        let failed = |why: &str| sites(&json!({ "enabled": true, "lists": [{ "id": "ads", "on": true, "state": "failed", "error": why }] }));
        for why in ["no answer", "no answer."] {
            assert!(failed(why).ends_with("\nBlock list ads could not be updated: no answer.\n"), "{}", failed(why));
        }
        let check = |blocked: bool, reason: Value| site_checked(&json!({ "name": "a.com", "blocked": blocked, "reason": reason, "entry": "a.com" }));
        assert_eq!(check(true, json!("schedule")), "a.com is blocked: automatic rule, a.com\n");
        assert_eq!(check(false, json!("user")), "a.com is allowed: your list, a.com\n");
        assert_eq!(check(false, Value::Null), "a.com is not blocked\n");
        let list = json!({ "enabled": false, "codes": ["CN", "RU"], "error": null });
        assert!(countries(&list).contains("On the list: CN, RU"));
        let out = ask(&json!({
            "mode": "ask", "answers": [{ "name": "a", "path": "/a", "allow": true, "known_before": true }],
            "waiting": [{ "name": "curl", "path": "/usr/bin/curl", "remote_ip": "2001:db8::1", "host": null, "port": 443,
                          "country": "DE", "tries": 3, "last": 1 }],
        }));
        assert!(out.contains("[2001:db8::1]:443") && out.contains("1 program is allowed"), "{out}");
    }

    #[test]
    fn pipes_get_no_bars() {
        let v = json!({ "by": "country", "rows": [{ "key": "US", "label": "US", "bytes_down": 1500, "bytes_up": 20 }] });
        assert_eq!(breakdown(&v), "COUNTRY    DOWN    UP\nUS       1.5 KB  20 B\n");
        assert_eq!(breakdown(&json!({ "by": "hour", "rows": [] })), NO_TRAFFIC);
    }
}
