// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers requests from another PC with what the local Nettle service knows.

use std::collections::{BTreeMap, HashMap, HashSet};

use futures_util::future::{try_join_all, BoxFuture};
use serde::Deserialize;
use serde_json::{json, Value};
use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};

use super::VIEW_ONLY;
use crate::service_client::{AppSummary, ConnectionRow, FwRuleRow, NettleClient, ServiceStatus, SpeedLimitsResponse, UsageResponse};

const DAY: i64 = 86_400;
const MAX_DAYS: u32 = 3660;
/// The service refuses to return more points than this at once.
const MAX_POINTS: usize = 5000;
const MAX_CONNECTIONS: usize = 5000;

type Reply<'a, T> = BoxFuture<'a, Result<T, String>>;

/// What the answers need from the local service. Tests use a fake one.
pub trait Service: Send + Sync {
    fn status(&self) -> Reply<'_, ServiceStatus>;
    fn apps(&self) -> Reply<'_, Vec<AppSummary>>;
    fn daily_usage(&self, from: i64, to: i64, app_id: Option<i64>) -> Reply<'_, UsageResponse>;
    fn connections(&self, app_id: i64) -> Reply<'_, Vec<ConnectionRow>>;
    fn rules(&self) -> Reply<'_, Vec<FwRuleRow>>;
    fn limits(&self) -> Reply<'_, SpeedLimitsResponse>;
    fn computer_limit(&self) -> Reply<'_, Value>;
    fn auto_rules(&self) -> Reply<'_, Value>;
    /// `countries`, `ask`, `vpn-guard` or `sites`.
    fn protection(&self, part: &'static str) -> Reply<'_, Value>;
    fn check_site(&self, name: String) -> Reply<'_, Value>;
    /// Runs a changing request. `signed` is a nonce and a signature.
    fn change(&self, command: String, signed: Option<(String, String)>) -> Reply<'_, Value>;
    fn lock_status(&self) -> Reply<'_, Value>;
    fn lock_challenge(&self) -> Reply<'_, Value>;
    /// Lets this app through Windows Firewall, on private and domain networks only.
    fn set_remote_access(&self, enabled: bool) -> Reply<'_, ()>;
    /// Bits of the active network types: 1 domain, 2 private, 4 public. `None` if unknown.
    fn network_types(&self) -> BoxFuture<'_, Option<i64>>;
}

impl Service for NettleClient {
    fn status(&self) -> Reply<'_, ServiceStatus> { Box::pin(self.get_status()) }
    fn apps(&self) -> Reply<'_, Vec<AppSummary>> { Box::pin(self.get_apps()) }
    fn daily_usage(&self, from: i64, to: i64, app_id: Option<i64>) -> Reply<'_, UsageResponse> {
        Box::pin(self.get_usage(from, to, Some("1d".into()), app_id))
    }
    fn connections(&self, app_id: i64) -> Reply<'_, Vec<ConnectionRow>> { Box::pin(self.get_connections(app_id, None)) }
    fn rules(&self) -> Reply<'_, Vec<FwRuleRow>> { Box::pin(self.get_firewall_rules()) }
    fn limits(&self) -> Reply<'_, SpeedLimitsResponse> { Box::pin(self.get_speed_limits()) }
    fn computer_limit(&self) -> Reply<'_, Value> { Box::pin(self.get_computer_limit()) }
    fn auto_rules(&self) -> Reply<'_, Value> { Box::pin(self.get_auto_rules()) }
    fn protection(&self, part: &'static str) -> Reply<'_, Value> { Box::pin(self.get_protection(part)) }
    fn check_site(&self, name: String) -> Reply<'_, Value> { Box::pin(async move { NettleClient::check_site(self, &name).await }) }
    fn change(&self, command: String, signed: Option<(String, String)>) -> Reply<'_, Value> { Box::pin(self.run_command(command, signed)) }
    fn lock_status(&self) -> Reply<'_, Value> { Box::pin(NettleClient::lock_status(self)) }
    fn lock_challenge(&self) -> Reply<'_, Value> { Box::pin(self.lock_action("challenge", json!({}))) }
    fn set_remote_access(&self, enabled: bool) -> Reply<'_, ()> { Box::pin(self.set_remote_access(enabled)) }
    fn network_types(&self) -> BoxFuture<'_, Option<i64>> { Box::pin(self.get_network_types()) }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Hello,
    Status,
    Live,
    Apps,
    Usage { app: Option<String>, days: u32 },
    Connections { app: Option<String>, limit: usize },
    Rules,
    Limits,
    ComputerLimit,
    AutoRules,
    Countries,
    Ask,
    VpnGuard,
    Sites,
    SitesCheck { name: String },
    Icon { app: String },
    Lock,
    LockChallenge,
    /// Asks the user of this PC to let the other PC manage it.
    #[serde(rename = "lock_request")]
    AskForLock,
    /// The service reads the details of these.
    Block {},
    Unblock {},
    Limit {},
    ComputerLimitSet {},
    AutoRuleSave {},
    AutoRuleDelete {},
    CountriesSet {},
    AskSet {},
    AskAnswer {},
    AskForget {},
    VpnGuardSet {},
    SitesSet {},
    Panic,
    /// Any changing command, signed by the PC that manages this one. The service checks it.
    Signed { command: String, nonce: String, signature: String },
}

impl Request {
    /// Everything not listed counts as a change, so a new request is refused until it is added here.
    fn only_reads(&self) -> bool {
        use Request::*;
        matches!(self, Hello | Status | Live | Apps | Usage { .. } | Connections { .. } | Rules | Limits | ComputerLimit | AutoRules
            | Countries | Ask | VpnGuard | Sites | SitesCheck { .. } | Icon { .. } | Lock)
    }
}

/// What else this PC has to do after a request was answered.
pub enum After {
    Nothing,
    /// Blocks, speed limits or the lock may have changed.
    Refresh,
    AskForLock,
}

pub fn after(request: &[u8]) -> After {
    use Request::*;
    match serde_json::from_slice::<Value>(request).and_then(serde_json::from_value::<Request>) {
        Ok(Block {} | Unblock {} | Limit {} | ComputerLimitSet {} | AutoRuleSave {} | AutoRuleDelete {}
            | CountriesSet {} | AskSet {} | AskAnswer {} | AskForget {} | VpnGuardSet {} | SitesSet {} | Panic | Signed { .. }) => After::Refresh,
        Ok(AskForLock) => After::AskForLock,
        _ => After::Nothing,
    }
}

/// Who is asked, as told in the greeting.
pub struct Greeter<'a> {
    pub name: &'a str,
    pub can_control: bool,
}

pub async fn answer(service: &dyn Service, request: &[u8], us: Greeter<'_>) -> Result<Value, String> {
    // Through a `Value`, so that a repeated key means the same thing everywhere.
    const UNKNOWN: &str = "Unknown request. Is Nettle up to date on both PCs?";
    let text = serde_json::from_slice::<Value>(request).map_err(|_| UNKNOWN)?;
    let request = Request::deserialize(&text).map_err(|_| UNKNOWN)?;
    if !us.can_control && !request.only_reads() {
        return Err(VIEW_ONLY.into());
    }
    let result = match request {
        Request::Hello => Ok(json!({
            "nettle_bridge": 1, "version": env!("CARGO_PKG_VERSION"), "os": "windows", "name": us.name, "can_control": us.can_control,
        })),
        Request::Status => status(service).await,
        Request::Live => live(service).await,
        Request::Apps => service.apps().await.map(|apps| {
            let row = |a: &AppSummary| json!({
                "app_id": a.app_id, "name": a.name, "exe_path": a.exe_path,
                "today_bytes_down": a.today_bytes_down, "today_bytes_up": a.today_bytes_up,
            });
            json!({ "apps": apps.iter().map(row).collect::<Vec<_>>() })
        }),
        Request::Usage { app, days } => usage(service, app, days, super::now(), time_zone_offset()).await,
        Request::Connections { app, limit } => connections(service, app, limit).await,
        Request::Rules => service.rules().await.map(|rules| {
            let row = |r: &FwRuleRow| json!({
                "app_name": r.app_name, "exe_path": r.exe_path, "direction": r.direction,
                "action": r.action, "expires_at": r.expires_at, "enabled": r.enabled,
            });
            json!({ "rules": rules.iter().map(row).collect::<Vec<_>>() })
        }),
        Request::Limits => limits(service).await,
        Request::ComputerLimit => service.computer_limit().await,
        Request::AutoRules => service.auto_rules().await,
        Request::Countries => service.protection("countries").await,
        Request::Ask => service.protection("ask").await,
        Request::VpnGuard => service.protection("vpn-guard").await,
        Request::Sites => service.protection("sites").await,
        Request::SitesCheck { name } => service.check_site(name).await,
        Request::Icon { app } => icon(service, &app).await,
        Request::Lock => service.lock_status().await.map(with_account),
        Request::LockChallenge => service.lock_challenge().await,
        Request::AskForLock => match service.lock_status().await {
            Ok(lock) if lock["available"] != true => Err("The lock needs the installed Nettle on that PC, not the portable one.".into()),
            lock => lock.map(|_| json!({})),
        },
        Request::Block {} | Request::Unblock {} | Request::Limit {} | Request::ComputerLimitSet {} | Request::AutoRuleSave {} | Request::AutoRuleDelete {}
        | Request::CountriesSet {} | Request::AskSet {} | Request::AskAnswer {} | Request::AskForget {} | Request::VpnGuardSet {} | Request::SitesSet {} | Request::Panic => service.change(text.to_string(), None).await,
        Request::Signed { command, nonce, signature } => service.change(command, Some((nonce, signature))).await,
    };
    result.map_err(|e| {
        if e.starts_with("Service not running") {
            "The Nettle service is not running on that PC. Open Nettle there and start it.".into()
        } else {
            e
        }
    })
}

async fn find_app(service: &dyn Service, path: &str) -> Result<AppSummary, String> {
    let wanted = path.to_lowercase();
    let apps = service.apps().await?;
    apps.into_iter().find(|a| a.exe_path.to_lowercase() == wanted).ok_or_else(|| format!("Nettle on that PC does not know the app {path}."))
}

/// The icon of an app that Nettle knows. Never of any other path, so that nobody can test which files exist here.
async fn icon(service: &dyn Service, path: &str) -> Result<Value, String> {
    let path = find_app(service, path).await?.exe_path;
    let uri = tokio::task::spawn_blocking(move || crate::icons::get_app_icon_data_uri(&path)).await.unwrap_or_default();
    let png = uri.as_deref().and_then(|u| u.strip_prefix("data:image/png;base64,"));
    Ok(json!({ "png": png }))
}

async fn status(service: &dyn Service) -> Result<Value, String> {
    let (status, apps, rules, limits) = tokio::join!(service.status(), service.apps(), service.rules(), service.limits());
    let (status, apps) = (status?, apps?);
    let blocked: HashSet<i64> = rules.unwrap_or_default().iter().filter(|r| r.enabled && r.action == "block").map(|r| r.app_id).collect();
    let sum = |f: fn(&AppSummary) -> u64| apps.iter().map(f).sum::<u64>();
    Ok(json!({
        "version": status.version, "uptime_secs": status.uptime_secs,
        "today_bytes_down": sum(|a| a.today_bytes_down), "today_bytes_up": sum(|a| a.today_bytes_up),
        "down_bps": sum(|a| a.down_bps), "up_bps": sum(|a| a.up_bps),
        "blocked_apps": blocked.len(), "limited_apps": limits.map_or(0, |l| l.limits.len()),
    }))
}

async fn live(service: &dyn Service) -> Result<Value, String> {
    let apps = service.apps().await?;
    let active: Vec<_> = apps.iter().filter(|a| a.down_bps + a.up_bps > 0).collect();
    Ok(json!({
        // The service reports the speeds of the last full second.
        "ts": super::now() - 1,
        "total_down_bps": active.iter().map(|a| a.down_bps).sum::<u64>(),
        "total_up_bps": active.iter().map(|a| a.up_bps).sum::<u64>(),
        "apps": active.iter().map(|a| json!({
            "exe_path": a.exe_path, "name": a.name, "down_bps": a.down_bps, "up_bps": a.up_bps,
        })).collect::<Vec<_>>(),
    }))
}

/// Seconds that local time is ahead of UTC now.
fn time_zone_offset() -> i64 {
    let mut zone = TIME_ZONE_INFORMATION::default();
    // SAFETY: the pointer is valid for the call. 1 means standard time, 2 daylight saving time.
    let extra = match unsafe { GetTimeZoneInformation(&mut zone) } {
        1 => zone.StandardBias,
        2 => zone.DaylightBias,
        _ => 0,
    };
    -i64::from(zone.Bias + extra) * 60
}

async fn usage(service: &dyn Service, app: Option<String>, days: u32, now: i64, offset: i64) -> Result<Value, String> {
    if !(1..=MAX_DAYS).contains(&days) {
        return Err(format!("Days must be between 1 and {MAX_DAYS}."));
    }
    let app_id = match &app {
        Some(path) => Some(find_app(service, path).await?.app_id),
        None => None,
    };
    let midnight = |ts: i64| (ts + offset).div_euclid(DAY) * DAY - offset;
    let from = midnight(now) - i64::from(days - 1) * DAY;
    // Days from before the clocks changed start an hour earlier or later.
    let start = from - 7200;
    let apps = if app_id.is_some() { 1 } else { service.apps().await?.len().max(1) };
    // Every app has one point a day, or two when the clocks change.
    let step = (MAX_POINTS / (apps + 1)).clamp(1, days as usize + 1) as i64 * DAY;

    let mut by_day: BTreeMap<i64, (i64, u64, u64)> = BTreeMap::new();
    let mut by_app: HashMap<i64, (String, String, u64, u64)> = HashMap::new();
    let mut part = start;
    while part <= now {
        let usage = service.daily_usage(part, (part + step - 1).min(now), app_id).await?;
        for series in usage.series {
            for p in series.points.iter().filter(|p| p.ts >= start) {
                let day = by_day.entry(midnight(p.ts + DAY / 2)).or_insert((p.ts, 0, 0));
                *day = (day.0.max(p.ts), day.1 + p.bytes_down, day.2 + p.bytes_up);
                let app = by_app.entry(series.app_id).or_insert_with(|| (series.name.clone(), series.exe_path.clone(), 0, 0));
                app.2 += p.bytes_down;
                app.3 += p.bytes_up;
            }
        }
        part += step;
    }
    let mut apps: Vec<_> = by_app.into_values().collect();
    apps.sort_by_key(|(_, _, down, up)| std::cmp::Reverse(down + up));
    Ok(json!({
        "from": from,
        "apps": apps.iter().map(|(name, path, down, up)| json!({
            "name": name, "exe_path": path, "bytes_down": down, "bytes_up": up,
        })).collect::<Vec<_>>(),
        "by_day": by_day.values().map(|(day, down, up)| json!({ "day": day, "bytes_down": down, "bytes_up": up })).collect::<Vec<_>>(),
    }))
}

async fn connections(service: &dyn Service, app: Option<String>, limit: usize) -> Result<Value, String> {
    let apps: Vec<AppSummary> = match app {
        Some(path) => vec![find_app(service, &path).await?],
        None => service.apps().await?.into_iter().filter(|a| a.today_bytes_down + a.today_bytes_up > 0).collect(),
    };
    let mut rows = Vec::new();
    for some in apps.chunks(8) {
        let asked: Vec<_> = some.iter().map(|app| service.connections(app.app_id)).collect();
        for (app, found) in some.iter().zip(try_join_all(asked).await?) {
            rows.extend(found.into_iter().map(|row| (app.name.clone(), row)));
        }
    }
    Ok(json!({ "connections": merge_directions(rows, limit.min(MAX_CONNECTIONS)) }))
}

/// The service keeps each direction as its own row. People expect one line per remote address.
fn merge_directions(rows: Vec<(String, ConnectionRow)>, limit: usize) -> Vec<Value> {
    let mut merged: HashMap<(i64, String, String, u16), (String, ConnectionRow)> = HashMap::new();
    for (app, row) in rows {
        let key = (row.app_id, row.proto.clone(), row.remote_addr.clone(), row.remote_port);
        let Some((_, total)) = merged.get_mut(&key) else {
            merged.insert(key, (app, row));
            continue;
        };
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
    let mut rows: Vec<_> = merged.into_values().collect();
    rows.sort_by_key(|(_, r)| std::cmp::Reverse((r.last_seen, r.bytes_down + r.bytes_up)));
    rows.truncate(limit);
    rows.iter()
        .map(|(app, r)| {
            json!({
                "app": app, "proto": r.proto, "remote_addr": r.remote_addr, "remote_port": r.remote_port,
                "domain": r.domain, "domain_source": r.domain_source, "country": r.country_code,
                "organization": r.asn_org, "service": r.service, "first_seen": r.first_seen,
                "last_seen": r.last_seen, "bytes_down": r.bytes_down, "bytes_up": r.bytes_up,
            })
        })
        .collect()
}

async fn limits(service: &dyn Service) -> Result<Value, String> {
    let (limits, apps) = tokio::join!(service.limits(), service.apps());
    let (limits, apps) = (limits?, apps?);
    let rows: Vec<_> = limits.limits.iter().filter_map(|l| {
        let app = apps.iter().find(|a| a.app_id == l.app_id)?;
        Some(json!({ "app": app.name, "exe_path": app.exe_path, "download_bps": l.download_bps, "upload_bps": l.upload_bps }))
    }).collect();
    Ok(json!({ "limits": rows, "error": limits.error }))
}

/// A lock does not hold against an administrator, so the other side is told what kind of account uses this PC.
pub fn with_account(mut lock: Value) -> Value {
    lock["admin_account"] = crate::lock::is_admin_account().into();
    lock
}
