// SPDX-License-Identifier: GPL-3.0-or-later

//! The Unix socket used by the `nettle` command.
//!
//! One JSON request line per connection, answered with one JSON line: `{"ok": ...}` or
//! `{"error": "..."}`. File permissions decide who may connect: root, plus members of the
//! `nettle` group if that group exists.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{chown, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nettle_core::batcher::{SERVED_IN, SERVED_OUT};
use nettle_core::storage::{
    local_midnight_utc, local_tz_offset_secs, AppSummaryRow, ConnectionRow, Database, GroupBy, UsageQueryError,
    UsageResolution,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::devices::Devices;
use crate::history::{self, Unsaved};
use crate::live::Live;
use crate::metrics::{self, Gauges};
use crate::now_utc_secs;
use crate::recent::{self, Recent};
use crate::rules::Rules;
use crate::service::Settings;
use crate::who::Who;
use crate::{alerts, plan, ports};

const MAX_REQUEST_BYTES: u64 = 64 * 1024;
const MAX_DAYS: u32 = 3660;
const MAX_USAGE_POINTS: usize = 500_000;
const GROUP: &std::ffi::CStr = c"nettle";

pub struct State {
    pub recent: Mutex<Recent>,
    pub live: Arc<Live>,
    pub unsaved_usage: Arc<Mutex<Unsaved>>,
    /// For changes to alerts, the data plan and devices.
    pub db: Arc<Mutex<Database>>,
    pub devices: Arc<Devices>,
    pub who: Mutex<Who>,
    /// When the country data in use was made.
    pub geoip_date: Mutex<Option<u64>>,
    pub started_at: i64,
    pub db_path: PathBuf,
    pub settings: Settings,
    pub rules: Rules,
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Request {
    Status,
    Live,
    Recent,
    Flows,
    Feed { after: Option<u64> },
    Ports,
    Metrics,
    Breakdown { by: String, app: Option<String>, days: u32 },
    Log { limit: usize },
    Alerts { after: Option<i64>, #[serde(default)] unread: bool, limit: usize },
    AlertsRead { #[serde(default)] up_to: Option<i64> },
    AlertsMute { app: String, muted: bool },
    AlertsKind { kind: String, on: bool },
    Plan,
    PlanSet {
        limit_bytes: Option<u64>,
        cycle: Option<String>,
        reset_day: Option<u32>,
        used_bytes: Option<u64>,
        include_lan: Option<bool>,
    },
    PlanOff,
    Devices,
    DeviceScan { interface: Option<String> },
    DeviceRename { device: String, name: String },
    DeviceWatch { on: bool, every_minutes: Option<u32> },
    Apps,
    Usage { app: Option<String>, days: u32 },
    History { from: i64, to: i64, resolution: String, app: Option<String> },
    Connections { app: Option<String>, limit: usize },
    Block { app: String, directions: Vec<String>, seconds: Option<i64>, #[serde(default)] replace: bool },
    Unblock { app: String },
    Rules,
    Limit { app: String, down: Option<u64>, up: Option<u64>, off: bool, #[serde(default)] replace: bool },
    Limits,
    Panic,
}

pub fn listen(path: &Path) -> Result<UnixListener, String> {
    let fail = |e: std::io::Error| format!("Cannot create {}: {e}", path.display());
    if UnixStream::connect(path).is_ok() {
        return Err("Nettle is already running".into());
    }
    if let Some(parent) = path.parent().filter(|p| !p.exists()) {
        std::fs::create_dir_all(parent).map_err(fail)?;
        std::fs::set_permissions(parent, PermissionsExt::from_mode(0o755)).map_err(fail)?;
    }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(fail(e)),
        _ => {}
    }
    // The caller's umask makes the new socket root-only until the group is set.
    let listener = UnixListener::bind(path).map_err(fail)?;
    // SAFETY: called once at startup before other threads exist; the result is read immediately.
    let group = unsafe { libc::getgrnam(GROUP.as_ptr()).as_ref().map(|g| g.gr_gid) };
    if let Some(gid) = group {
        chown(path, None, Some(gid)).map_err(fail)?;
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o660)).map_err(fail)?;
    }
    Ok(listener)
}

pub fn serve(listener: UnixListener, state: Arc<State>) -> std::io::Result<()> {
    std::thread::Builder::new().name("nettle-socket".into()).spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let state = Arc::clone(&state);
                    let _ = std::thread::Builder::new().spawn(move || answer(stream, &state));
                }
                // For example too many open files. Do not spin.
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    })?;
    Ok(())
}

fn answer(mut stream: UnixStream, state: &State) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut line = String::new();
    if BufReader::new((&stream).take(MAX_REQUEST_BYTES)).read_line(&mut line).is_err() {
        return;
    }
    let result = serde_json::from_str(&line)
        .map_err(|_| "Unknown request. Are `nettle` and `nettled` the same version?".to_string())
        .and_then(|request| handle(request, state));
    let reply = match result {
        Ok(value) => json!({ "ok": value }),
        Err(error) => json!({ "error": error }),
    };
    let _ = writeln!(stream, "{reply}");
}

/// Finds an app by path, name, or file name, then by part of a name.
pub(crate) fn find_app<'a>(apps: &'a [AppSummaryRow], query: &str) -> Result<&'a AppSummaryRow, String> {
    let wanted = query.to_lowercase();
    let file_name = |a: &AppSummaryRow| a.exe_path.rsplit('/').next().unwrap_or_default().to_lowercase();
    if let Some(app) = apps.iter().find(|a| a.exe_path == query) {
        return Ok(app);
    }
    let exact: Vec<_> =
        apps.iter().filter(|a| a.name.to_lowercase() == wanted || file_name(a) == wanted).collect();
    let matches = if exact.is_empty() {
        apps.iter().filter(|a| a.name.to_lowercase().contains(&wanted) || file_name(a).contains(&wanted)).collect()
    } else {
        exact
    };
    match matches.as_slice() {
        [] => Err(format!("No app matches \"{query}\". Run `nettle apps` to list them.")),
        [app] => Ok(app),
        several => {
            let paths: Vec<_> = several.iter().take(10).map(|a| format!("  {}", a.exe_path)).collect();
            Err(format!("\"{query}\" matches {} apps. Use a full path:\n{}", several.len(), paths.join("\n")))
        }
    }
}

/// Another computer opened the connection.
fn served(row: &ConnectionRow) -> bool {
    row.direction == SERVED_IN || row.direction == SERVED_OUT
}

/// App, protocol, address, port and whether it was incoming.
type Endpoint = (i64, String, String, u16, bool);

/// Storage keeps each direction as its own row. People expect one line per remote endpoint.
fn merge_directions(rows: Vec<(String, ConnectionRow)>, limit: usize) -> Vec<Value> {
    let mut merged: HashMap<Endpoint, (String, ConnectionRow)> = HashMap::new();
    for (app, row) in rows {
        let key = (row.app_id, row.proto.clone(), row.remote_addr.clone(), row.remote_port, served(&row));
        match merged.get_mut(&key) {
            Some((_, total)) => {
                total.bytes_down += row.bytes_down;
                total.bytes_up += row.bytes_up;
                total.first_seen = total.first_seen.min(row.first_seen);
                total.last_seen = total.last_seen.max(row.last_seen);
                if total.domain.is_none() || (total.domain_is_hint && !row.domain_is_hint) {
                    total.domain = row.domain;
                    total.domain_source = row.domain_source;
                    total.domain_is_hint = row.domain_is_hint;
                }
            }
            None => {
                merged.insert(key, (app, row));
            }
        }
    }
    let mut rows: Vec<_> = merged.into_values().collect();
    rows.sort_by(|(_, a), (_, b)| {
        b.last_seen.cmp(&a.last_seen).then((b.bytes_down + b.bytes_up).cmp(&(a.bytes_down + a.bytes_up)))
    });
    rows.truncate(limit);
    rows.into_iter()
        .map(|(app, r)| {
            json!({
                "app": app, "proto": r.proto, "incoming": served(&r), "remote_addr": r.remote_addr, "remote_port": r.remote_port,
                "domain": r.domain, "domain_source": r.domain_source, "country": r.country_code,
                "organization": r.asn_org, "service": r.service, "first_seen": r.first_seen,
                "last_seen": r.last_seen, "bytes_down": r.bytes_down, "bytes_up": r.bytes_up,
            })
        })
        .collect()
}

fn check_days(days: u32) -> Result<(), String> {
    if (1..=MAX_DAYS).contains(&days) {
        Ok(())
    } else {
        Err(format!("Days must be between 1 and {MAX_DAYS}."))
    }
}

/// Local midnight at the start of a period that ends today.
fn first_day(today: i64, days: u32, tz: i64) -> i64 {
    // Midday avoids landing on the wrong date when the clocks change.
    local_midnight_utc(today + 43_200 - i64::from(days - 1) * 86_400, tz)
}

fn usage_error(error: UsageQueryError) -> String {
    match error {
        UsageQueryError::Storage(e) => e.to_string(),
        UsageQueryError::TooManyPoints => "Too much data. Use fewer days or name one app.".into(),
    }
}

fn breakdown(db: &Database, by: &str, app: Option<&str>, from: i64, now: i64, tz: i64) -> Result<Value, String> {
    let text = |e: nettle_core::storage::StorageError| e.to_string();
    let row = |key: Value, label: String, down: u64, up: u64| {
        json!({ "key": key, "label": label, "bytes_down": down, "bytes_up": up })
    };
    let rows: Vec<Value> = if matches!(by, "service" | "user") {
        if app.is_some() {
            return Err(format!("Traffic by {by} cannot be shown for one app."));
        }
        let labels = db.read_labels(by, from, now).map_err(text)?;
        labels.into_iter().map(|(label, down, up)| row(json!(label), label.clone(), down, up)).collect()
    } else {
        let known = db.read_apps_with_today_totals(now, tz).map_err(text)?;
        let app_id = app.map(|q| find_app(&known, q).map(|a| a.app_id)).transpose()?;
        if let "hour" | "day" = by {
            let step = if by == "hour" { UsageResolution::OneHour } else { UsageResolution::OneDay };
            let series =
                db.read_usage_with_live(from, now, step, app_id, MAX_USAGE_POINTS, now, tz).map_err(usage_error)?;
            let mut times: BTreeMap<i64, (u64, u64)> = BTreeMap::new();
            for point in series.iter().flat_map(|s| &s.points) {
                let total = times.entry(point.ts).or_default();
                *total = (total.0 + point.bytes_down, total.1 + point.bytes_up);
            }
            times.into_iter().map(|(ts, (down, up))| row(json!(ts), ts.to_string(), down, up)).collect()
        } else {
            let group = match by {
                "network" => GroupBy::Asn,
                "host" | "country" | "port" => GroupBy::parse(by).expect("listed here"),
                _ => return Err(format!("Cannot show traffic by \"{by}\".")),
            };
            let groups = db.read_groups(group, from, now, app_id, 200).map_err(text)?;
            groups.into_iter().map(|g| row(json!(g.key), g.label, g.bytes_down, g.bytes_up)).collect()
        }
    };
    Ok(json!({ "from": from, "by": by, "rows": rows }))
}

/// Prometheus text.
pub fn metrics_text(state: &State) -> String {
    let (blocked_apps, limited_apps) = state.rules.counts();
    let unread = Database::open_read_only(&state.db_path).and_then(|db| db.unread_alert_count());
    metrics::render(&state.live, &Gauges {
        blocked_apps,
        limited_apps,
        uncounted_packets: state.recent.lock().unwrap().latest().dropped_events,
        unread_alerts: unread.unwrap_or(0),
        started_at: state.started_at,
    })
}

fn handle(request: Request, state: &State) -> Result<Value, String> {
    let now = now_utc_secs();
    let tz = local_tz_offset_secs();
    let today = local_midnight_utc(now, tz);
    let text = |e: nettle_core::storage::StorageError| e.to_string();
    let open = || Database::open_read_only(&state.db_path).map_err(text);
    let change = || state.db.lock().unwrap_or_else(|e| e.into_inner());
    match request {
        Request::Block { app, directions, seconds, replace } => {
            let directions: Vec<&str> = directions.iter().map(String::as_str).collect();
            state.rules.block(&app, &directions, seconds, replace)
        }
        Request::Unblock { app } => state.rules.unblock(&app),
        Request::Rules => state.rules.list(),
        Request::Limit { app, down, up, off, replace } => state.rules.limit(&app, down, up, off, replace),
        Request::Limits => state.rules.limits(),
        Request::Panic => state.rules.panic(),
        Request::Flows => Ok(state.live.flows()),
        Request::Feed { after } => Ok(state.live.feed(after)),
        Request::Ports => ports::list(&mut state.who.lock().unwrap_or_else(|e| e.into_inner())),
        Request::Metrics => Ok(json!({ "text": metrics_text(state) })),
        Request::Breakdown { by, app, days } => {
            check_days(days)?;
            breakdown(&open()?, &by, app.as_deref(), first_day(today, days, tz), now, tz)
        }
        Request::Log { limit } => Ok(json!({ "log": open()?.read_fw_log(limit.max(1)).map_err(text)? })),
        Request::Alerts { after, unread, limit } => alerts::list(&open()?, after, unread, limit),
        Request::AlertsRead { up_to } => alerts::mark_read(&change(), up_to, now),
        Request::AlertsMute { app, muted } => alerts::mute(&change(), &app, muted, now),
        Request::AlertsKind { kind, on } => alerts::set_kind(&mut change(), &kind, on, now),
        Request::Plan => plan::status(&open()?, now, tz),
        Request::PlanSet { limit_bytes, cycle, reset_day, used_bytes, include_lan } => {
            let wanted = plan::Change { limit_bytes, cycle, reset_day, used_bytes, include_lan };
            plan::set(&mut change(), wanted, now, tz)
        }
        Request::PlanOff => plan::off(&mut change(), now, tz),
        Request::Devices => state.devices.snapshot(),
        Request::DeviceScan { interface } => state.devices.scan(interface.as_deref()),
        Request::DeviceRename { device, name } => state.devices.rename(&device, &name),
        Request::DeviceWatch { on, every_minutes } => state.devices.watch(on, every_minutes),
        Request::Status => {
            let (blocked, limited) = state.rules.counts();
            let live = state.recent.lock().unwrap().latest();
            let db = open()?;
            let apps = db.read_apps_with_today_totals(now, tz).map_err(text)?;
            Ok(json!({
                "version": env!("CARGO_PKG_VERSION"),
                "uptime_secs": now - state.started_at,
                "today_bytes_down": apps.iter().map(|a| a.today_bytes_down).sum::<u64>(),
                "today_bytes_up": apps.iter().map(|a| a.today_bytes_up).sum::<u64>(),
                "down_bps": live.total_down_bps,
                "up_bps": live.total_up_bps,
                "blocked_apps": blocked,
                "limited_apps": limited,
                "uncounted_packets": live.dropped_events,
                "reverse_dns": state.settings.reverse_dns,
                "include_loopback": state.settings.include_loopback,
                "geoip_auto_download": state.settings.geoip_auto_download,
                "geoip_date": *state.geoip_date.lock().unwrap(),
                "unread_alerts": db.unread_alert_count().map_err(text)?,
                "database_bytes": std::fs::metadata(&state.db_path).map_or(0, |m| m.len()),
                "metrics_listen": state.settings.metrics_listen,
            }))
        }
        Request::Live => {
            let tick = state.recent.lock().unwrap().latest();
            Ok(json!(*tick))
        }
        Request::Recent => {
            let ticks = state.recent.lock().unwrap().all();
            Ok(recent::answer(&ticks))
        }
        Request::History { from, to, resolution, app } => {
            history::read(&open()?, &state.unsaved_usage, &history::Query { from, to, resolution, app }, now, tz)
        }
        Request::Apps => Ok(json!({ "apps": open()?.read_apps_with_today_totals(now, tz).map_err(text)? })),
        Request::Usage { app, days } => {
            check_days(days)?;
            let db = open()?;
            let known = db.read_apps_with_today_totals(now, tz).map_err(text)?;
            let app_id = app.map(|q| find_app(&known, &q).map(|a| a.app_id)).transpose()?;
            let from = first_day(today, days, tz);
            let series = db
                .read_usage_with_live(from, now, UsageResolution::OneDay, app_id, MAX_USAGE_POINTS, now, tz)
                .map_err(usage_error)?;
            let mut by_day: BTreeMap<i64, (u64, u64)> = BTreeMap::new();
            let mut apps = Vec::new();
            for s in &series {
                let mut total = (0u64, 0u64);
                for p in &s.points {
                    let day = by_day.entry(p.ts).or_default();
                    *day = (day.0 + p.bytes_down, day.1 + p.bytes_up);
                    total = (total.0 + p.bytes_down, total.1 + p.bytes_up);
                }
                apps.push((total.0 + total.1, json!({
                    "name": s.name, "exe_path": s.exe_path, "bytes_down": total.0, "bytes_up": total.1,
                })));
            }
            apps.sort_by_key(|(total, _)| std::cmp::Reverse(*total));
            Ok(json!({
                "from": from,
                "apps": apps.into_iter().map(|(_, a)| a).collect::<Vec<_>>(),
                "by_day": by_day.iter().map(|(ts, (down, up))| json!({
                    "day": ts, "bytes_down": down, "bytes_up": up,
                })).collect::<Vec<_>>(),
            }))
        }
        Request::Connections { app, limit } => {
            let db = open()?;
            let known = db.read_apps_with_today_totals(now, tz).map_err(text)?;
            let selected: Vec<&AppSummaryRow> = match app {
                Some(query) => vec![find_app(&known, &query)?],
                None => known.iter().filter(|a| a.today_bytes_down + a.today_bytes_up > 0).collect(),
            };
            let mut rows = Vec::new();
            for app in selected {
                let found = db.read_connections(app.app_id, Some(today), 500).map_err(text)?;
                rows.extend(found.into_iter().map(|row| (app.name.clone(), row)));
            }
            Ok(json!({ "connections": merge_directions(rows, limit) }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(id: i64, name: &str, path: &str) -> AppSummaryRow {
        AppSummaryRow {
            app_id: id,
            name: name.into(),
            exe_path: path.into(),
            today_bytes_down: 0,
            today_bytes_up: 0,
        }
    }

    #[test]
    fn finds_apps_the_way_people_type_them() {
        let apps = [
            app(1, "firefox", "/usr/lib/firefox/firefox"),
            app(2, "firefox-helper", "/usr/lib/firefox/helper"),
            app(3, "python3.10", "/usr/bin/python3.10"),
            app(4, "python3.10", "/opt/python3.10"),
            app(5, "apt", "/usr/lib/apt/methods/http"),
            app(6, "apt", "/usr/lib/apt/methods/https"),
        ];
        let id = |q: &str| find_app(&apps, q).map(|a| a.app_id);
        assert_eq!(id("Firefox"), Ok(1));
        assert_eq!(id("helper"), Ok(2));
        assert_eq!(id("/opt/python3.10"), Ok(4));
        assert!(id("python3.10").unwrap_err().contains("matches 2 apps"));
        assert_eq!(
            id("apt").unwrap_err(),
            "\"apt\" matches 2 apps. Use a full path:\n  /usr/lib/apt/methods/http\n  /usr/lib/apt/methods/https"
        );
        assert_eq!((id("http"), id("/usr/lib/apt/methods/https")), (Ok(5), Ok(6)));
        assert!(id("chrome").unwrap_err().contains("No app matches"));
    }

    #[test]
    fn requests_match_what_the_command_sends() {
        for text in [
            r#"{"cmd":"status"}"#,
            r#"{"cmd":"live"}"#,
            r#"{"cmd":"recent"}"#,
            r#"{"cmd":"history","from":1,"to":2,"resolution":"auto","app":null}"#,
            r#"{"cmd":"apps"}"#,
            r#"{"cmd":"usage","app":null,"days":7}"#,
            r#"{"cmd":"connections","app":"curl","limit":50}"#,
            r#"{"cmd":"block","app":"curl","directions":["in","out"],"seconds":null}"#,
            r#"{"cmd":"unblock","app":"curl"}"#,
            r#"{"cmd":"rules"}"#,
            r#"{"cmd":"limit","app":"curl","down":65536,"up":null,"off":false}"#,
            r#"{"cmd":"limits"}"#,
            r#"{"cmd":"panic"}"#,
            r#"{"cmd":"flows"}"#,
            r#"{"cmd":"feed","after":null}"#,
            r#"{"cmd":"ports"}"#,
            r#"{"cmd":"metrics"}"#,
            r#"{"cmd":"breakdown","by":"host","app":null,"days":7}"#,
            r#"{"cmd":"log","limit":50}"#,
            r#"{"cmd":"alerts","after":null,"unread":false,"limit":50}"#,
            r#"{"cmd":"alerts_read"}"#,
            r#"{"cmd":"alerts_mute","app":"curl","muted":true}"#,
            r#"{"cmd":"alerts_kind","kind":"spike","on":false}"#,
            r#"{"cmd":"plan"}"#,
            r#"{"cmd":"plan_set","limit_bytes":1,"cycle":null,"reset_day":null,"used_bytes":null,"include_lan":null}"#,
            r#"{"cmd":"plan_off"}"#,
            r#"{"cmd":"devices"}"#,
            r#"{"cmd":"device_scan","interface":null}"#,
            r#"{"cmd":"device_rename","device":"10.0.0.2","name":"tv"}"#,
            r#"{"cmd":"device_watch","on":true,"every_minutes":null}"#,
        ] {
            assert!(serde_json::from_str::<Request>(text).is_ok(), "{text}");
        }
    }
}
