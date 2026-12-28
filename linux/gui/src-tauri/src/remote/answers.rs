// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers requests from another PC with what the local Nettle service knows. The service speaks
//! the same language, but offers more than another PC may have. So only what is listed here goes
//! in, and only the listed fields go out.

use futures_util::future::BoxFuture;
use serde::Deserialize;
use serde_json::{json, Value};

use super::VIEW_ONLY;
use crate::client::Failure;

const MAX_CONNECTIONS: usize = 5000;
const UNKNOWN: &str = "Unknown request. Is Nettle up to date on both PCs?";
const NO_LOCK: &str = "The Nettle service on that PC cannot be locked. Is it up to date?";

/// The local service. Tests use a fake one.
pub trait Service: Send + Sync {
    fn ask(&self, request: Value) -> BoxFuture<'_, Result<Value, String>>;
}

/// Asks `nettled` with the rights of the user who runs this app, and never with more.
pub struct LocalService;

impl Service for LocalService {
    fn ask(&self, request: Value) -> BoxFuture<'_, Result<Value, String>> {
        Box::pin(async move {
            let answer = tokio::task::spawn_blocking(move || crate::client::ask(&request)).await;
            answer.map_err(|e| e.to_string())?.map_err(tell)
        })
    }
}

/// The reason in words for the person at the other PC, who cannot follow advice for this one.
fn tell(failure: Failure) -> String {
    match failure {
        Failure::Refused(message) => message,
        // The other side knows an error of this kind by "service is not running".
        Failure::NotRunning | Failure::NotInstalled | Failure::Unreachable(_) => {
            "The Nettle service is not running on that PC. Start it there with: sudo systemctl start nettled".into()
        }
        Failure::NotAllowed => "The user of that PC is not in the nettle group there, so Nettle shows no traffic.".into(),
        Failure::OtherVersion | Failure::BadRequest => UNKNOWN.into(),
        Failure::NoAnswer => "The Nettle service on that PC did not answer in time. Try again.".into(),
        Failure::TooLarge => "The answer is too long. Ask for fewer days or for one app.".into(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Request {
    Hello,
    Status,
    Live,
    Recent,
    Apps,
    Usage { app: Option<String>, days: u32 },
    History { from: i64, to: i64, resolution: String, app: Option<String> },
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
    /// Any changing command, signed by the PC that manages this one. The service checks it.
    Signed { command: String, nonce: String, signature: String },
    Block { app: String, directions: Vec<String>, seconds: Option<i64>, #[serde(default)] replace: bool },
    Unblock { app: String },
    Limit { app: String, down: Option<u64>, up: Option<u64>, #[serde(default)] off: bool, #[serde(default)] replace: bool },
    ComputerLimitSet { down: Option<u64>, up: Option<u64> },
    AutoRuleSave { rule: Value },
    AutoRuleDelete { id: i64 },
    CountriesSet { enabled: bool, codes: Vec<String>, #[serde(default)] except_apps: Vec<String> },
    AskSet { mode: String },
    AskAnswer { path: String, allow: bool, #[serde(rename = "for")] how_long: String },
    AskForget { path: String },
    VpnGuardSet { enabled: bool, adapter: Option<String>, #[serde(default)] programs: Vec<String>, allow_lan: Option<bool> },
    SitesSet { enabled: bool, blocked: Vec<String>, allowed: Vec<String>, lists: Vec<String>, block_encrypted_dns: bool },
    Panic,
}

impl Request {
    /// Everything not listed counts as a change, so a new request is refused until it is added here.
    fn only_reads(&self) -> bool {
        use Request::*;
        matches!(
            self,
            Hello | Status | Live | Recent | Apps | Usage { .. } | History { .. } | Connections { .. } | Rules | Limits | ComputerLimit
                | AutoRules | Countries | Ask | VpnGuard | Sites | SitesCheck { .. } | Icon { .. } | Lock
        )
    }
}

fn read(request: &[u8]) -> Option<Request> {
    // Through a `Value`, so that a repeated key means the same thing everywhere.
    serde_json::from_slice::<Value>(request).and_then(serde_json::from_value).ok()
}

/// What else this PC has to do after a request was answered.
#[derive(Debug, PartialEq)]
pub enum After {
    Nothing,
    /// Blocks, speed limits, automatic rules or Protection may have changed.
    Refresh,
    /// Also the lock.
    RefreshLock,
    AskForLock,
}

pub fn after(request: &[u8]) -> After {
    use Request::*;
    match read(request) {
        Some(
            Block { .. } | Unblock { .. } | Limit { .. } | ComputerLimitSet { .. } | AutoRuleSave { .. } | AutoRuleDelete { .. }
            | CountriesSet { .. } | AskSet { .. } | AskAnswer { .. } | AskForget { .. } | VpnGuardSet { .. } | SitesSet { .. } | Panic,
        ) => After::Refresh,
        Some(Signed { .. }) => After::RefreshLock,
        Some(AskForLock) => After::AskForLock,
        _ => After::Nothing,
    }
}

/// Who is asked, as told in the greeting.
pub struct Greeter<'a> {
    pub name: &'a str,
    pub can_control: bool,
}

const TOTALS: &[&str] = &["ts", "total_down_bps", "total_up_bps"];
const SPEEDS: &[&str] = &["exe_path", "name", "down_bps", "up_bps"];
const COMPUTER: &[&str] =
    &["download_bps", "upload_bps", "active_download_bps", "active_upload_bps", "source", "available", "error"];
const RULE: &[&str] = &[
    "id", "name", "enabled", "target", "when", "then", "app_names", "active", "next_change", "used_bytes", "period_start", "period_end", "error",
];
const COUNTRIES: &[&str] = &["enabled", "codes", "except_apps", "available", "error", "data_date", "ranges", "blocked_today"];
const ASK: &[&str] = &["mode", "available", "error"];
const QUESTION: &[&str] =
    &["id", "path", "name", "publisher", "remote_ip", "host", "country", "port", "protocol", "first", "last", "tries"];
const ANSWERED: &[&str] = &["path", "name", "allow", "until_restart", "time", "known_before"];
const GUARD: &[&str] =
    &["enabled", "adapter", "adapter_name", "programs", "allow_lan", "available", "error", "adapter_up", "blocking"];
const ADAPTER: &[&str] = &["id", "name", "up", "likely_vpn", "program"];
const SITES: &[&str] =
    &["enabled", "blocked", "allowed", "block_encrypted_dns", "available", "error", "note", "scheduled", "blocked_today"];
const BLOCK_LIST: &[&str] =
    &["id", "name", "author", "url", "licence", "on", "state", "domains", "skipped", "updated", "error"];
const BLOCKED_SITE: &[&str] = &["name", "count", "reason", "entry", "last"];

pub async fn answer(service: &dyn Service, request: &[u8], us: Greeter<'_>) -> Result<Value, String> {
    let request = read(request).ok_or(UNKNOWN)?;
    if !us.can_control && !request.only_reads() {
        return Err(VIEW_ONLY.into());
    }
    let ask = |request: Value| service.ask(request);
    match request {
        Request::Hello => Ok(json!({
            "nettle_bridge": 1, "version": env!("CARGO_PKG_VERSION"), "os": "linux", "name": us.name, "can_control": us.can_control,
        })),
        Request::Status => {
            let status = ask(json!({ "cmd": "status" })).await?;
            Ok(keep(&status, &[
                "version", "uptime_secs", "today_bytes_down", "today_bytes_up", "down_bps", "up_bps", "blocked_apps", "limited_apps",
            ]))
        }
        Request::Live => Ok(live(&ask(json!({ "cmd": "live" })).await?)),
        Request::Recent => {
            let recent = ask(json!({ "cmd": "recent" })).await?;
            Ok(json!({ "ticks": recent["ticks"].as_array().map(|t| t.iter().map(live).collect::<Vec<_>>()).unwrap_or_default() }))
        }
        Request::Apps => {
            let apps = ask(json!({ "cmd": "apps" })).await?;
            Ok(json!({ "apps": rows(&apps["apps"], &["app_id", "name", "exe_path", "today_bytes_down", "today_bytes_up"]) }))
        }
        Request::Usage { app, days } => {
            let app = known_app(service, app).await?;
            let usage = ask(json!({ "cmd": "usage", "app": app, "days": days })).await?;
            Ok(json!({
                "from": usage["from"],
                "apps": rows(&usage["apps"], &["name", "exe_path", "bytes_down", "bytes_up"]),
                "by_day": rows(&usage["by_day"], &["day", "bytes_down", "bytes_up"]),
            }))
        }
        Request::History { from, to, resolution, app } => {
            let app = known_app(service, app).await?;
            let history = ask(json!({ "cmd": "history", "from": from, "to": to, "resolution": resolution, "app": app })).await?;
            let mut kept = keep(&history, &["from", "to", "resolution", "bucket_secs"]);
            kept["series"] = rows(&history["series"], &["name", "exe_path", "points"]);
            Ok(kept)
        }
        Request::Connections { app, limit } => {
            let app = known_app(service, app).await?;
            let found = ask(json!({ "cmd": "connections", "app": app, "limit": limit.min(MAX_CONNECTIONS) })).await?;
            Ok(json!({ "connections": rows(&found["connections"], &[
                "app", "proto", "incoming", "remote_addr", "remote_port", "domain", "domain_source", "country", "organization", "service",
                "first_seen", "last_seen", "bytes_down", "bytes_up",
            ]) }))
        }
        Request::Rules => {
            let rules = ask(json!({ "cmd": "rules" })).await?;
            Ok(json!({ "rules": rows(&rules["rules"], &["app_name", "exe_path", "direction", "action", "expires_at", "enabled"]) }))
        }
        Request::Limits => {
            let limits = ask(json!({ "cmd": "limits" })).await?;
            Ok(json!({ "limits": rows(&limits["limits"], &["app", "exe_path", "download_bps", "upload_bps"]), "error": limits["error"] }))
        }
        Request::ComputerLimit => Ok(keep(&ask(json!({ "cmd": "computer_limit" })).await?, COMPUTER)),
        Request::AutoRules => {
            let rules = ask(json!({ "cmd": "auto_rules" })).await?;
            Ok(json!({ "rules": rows(&rules["rules"], RULE), "error": rules["error"] }))
        }
        Request::Countries => Ok(countries(&ask(json!({ "cmd": "countries" })).await?)),
        Request::Ask => Ok(questions(&ask(json!({ "cmd": "ask" })).await?)),
        Request::VpnGuard => Ok(guard(&ask(json!({ "cmd": "vpn_guard" })).await?)),
        Request::Sites => Ok(sites(&ask(json!({ "cmd": "sites" })).await?)),
        Request::SitesCheck { name } => {
            Ok(keep(&ask(json!({ "cmd": "sites_check", "name": name })).await?, &["name", "blocked", "reason", "entry"]))
        }
        Request::Icon { app } => icon(find_app(service, &app).await?).await,
        Request::Lock => {
            let lock = ask(json!({ "cmd": "lock" })).await?;
            Ok(keep(&lock, &["available", "locked", "open_until", "owner", "has_passcode", "wait_until", "admin_account"]))
        }
        Request::LockChallenge => Ok(keep(&ask(json!({ "cmd": "lock_challenge" })).await?, &["service", "nonce", "key", "signature"])),
        Request::AskForLock => {
            let lock = ask(json!({ "cmd": "lock" })).await?;
            if lock["available"] == true { Ok(json!({})) } else { Err(NO_LOCK.into()) }
        }
        // As it came: the signature covers every byte of the command.
        Request::Signed { command, nonce, signature } => {
            ask(json!({ "cmd": "signed", "command": command, "nonce": nonce, "signature": signature })).await
        }
        Request::Block { app, directions, seconds, replace } => {
            let app = find_app(service, &app).await?;
            ask(json!({ "cmd": "block", "app": app, "directions": directions, "seconds": seconds, "replace": replace })).await
        }
        Request::Unblock { app } => ask(json!({ "cmd": "unblock", "app": find_app(service, &app).await? })).await,
        Request::Limit { app, down, up, off, replace } => {
            let app = find_app(service, &app).await?;
            ask(json!({ "cmd": "limit", "app": app, "down": down, "up": up, "off": off, "replace": replace })).await
        }
        Request::ComputerLimitSet { down, up } => ask(json!({ "cmd": "computer_limit_set", "down": down, "up": up })).await,
        Request::AutoRuleSave { rule } => {
            check_rule_apps(service, &rule).await?;
            ask(json!({ "cmd": "auto_rule_save", "rule": rule })).await
        }
        Request::AutoRuleDelete { id } => ask(json!({ "cmd": "auto_rule_delete", "id": id })).await,
        Request::CountriesSet { enabled, codes, except_apps } => {
            let now = ask(json!({ "cmd": "countries" })).await?;
            check_apps(service, &except_apps, &list(&now["except_apps"])).await?;
            let set = json!({ "cmd": "countries_set", "enabled": enabled, "codes": codes, "except_apps": except_apps });
            Ok(countries(&ask(set).await?))
        }
        Request::AskSet { mode } => Ok(questions(&ask(json!({ "cmd": "ask_set", "mode": mode })).await?)),
        Request::AskAnswer { path, allow, how_long } => {
            let path = find_asked(service, path).await?;
            Ok(questions(&ask(json!({ "cmd": "ask_answer", "path": path, "allow": allow, "for": how_long })).await?))
        }
        Request::AskForget { path } => {
            let path = find_asked(service, path).await?;
            Ok(questions(&ask(json!({ "cmd": "ask_forget", "path": path })).await?))
        }
        Request::VpnGuardSet { enabled, adapter, programs, allow_lan } => {
            let now = ask(json!({ "cmd": "vpn_guard" })).await?;
            let mut kept = list(&now["programs"]);
            kept.extend(list(&now["adapters"]).iter().map(|a| a["program"].clone()));
            check_apps(service, &programs, &kept).await?;
            let allow_lan = allow_lan.unwrap_or(true);
            let set = json!({ "cmd": "vpn_guard_set", "enabled": enabled, "adapter": adapter, "programs": programs, "allow_lan": allow_lan });
            Ok(guard(&ask(set).await?))
        }
        Request::SitesSet { enabled, blocked, allowed, lists, block_encrypted_dns } => {
            let set = json!({
                "cmd": "sites_set", "enabled": enabled, "blocked": blocked, "allowed": allowed, "lists": lists,
                "block_encrypted_dns": block_encrypted_dns,
            });
            Ok(sites(&ask(set).await?))
        }
        Request::Panic => ask(json!({ "cmd": "panic" })).await,
    }
}

fn keep(value: &Value, fields: &[&str]) -> Value {
    fields.iter().map(|f| (f.to_string(), value[*f].clone())).collect::<serde_json::Map<_, _>>().into()
}

fn rows(list: &Value, fields: &[&str]) -> Value {
    list.as_array().map(|rows| rows.iter().map(|row| keep(row, fields)).collect::<Vec<_>>()).unwrap_or_default().into()
}

fn countries(answer: &Value) -> Value {
    keep(answer, COUNTRIES)
}

fn questions(answer: &Value) -> Value {
    let mut kept = keep(answer, ASK);
    kept["waiting"] = rows(&answer["waiting"], QUESTION);
    kept["answers"] = rows(&answer["answers"], ANSWERED);
    kept
}

fn guard(answer: &Value) -> Value {
    let mut kept = keep(answer, GUARD);
    kept["adapters"] = rows(&answer["adapters"], ADAPTER);
    kept
}

fn sites(answer: &Value) -> Value {
    let mut kept = keep(answer, SITES);
    kept["lists"] = rows(&answer["lists"], BLOCK_LIST);
    kept["recent"] = rows(&answer["recent"], BLOCKED_SITE);
    kept
}

fn list(answer: &Value) -> Vec<Value> {
    answer.as_array().cloned().unwrap_or_default()
}

fn live(tick: &Value) -> Value {
    let mut kept = keep(tick, TOTALS);
    kept["apps"] = rows(&tick["apps"], SPEEDS);
    kept
}

/// The service also takes a part of a name. From another PC only a whole path counts, so that a
/// change can never hit another app than the one that was chosen there.
async fn find_app(service: &dyn Service, path: &str) -> Result<String, String> {
    let apps = service.ask(json!({ "cmd": "apps" })).await?;
    let known = apps["apps"].as_array().is_some_and(|apps| apps.iter().any(|a| a["exe_path"] == path));
    known.then(|| path.to_string()).ok_or_else(|| format!("Nettle on that PC does not know the app {path}."))
}

/// An app that a rule here already names is fine too, so that a rule for an app that is gone can still be changed.
async fn check_rule_apps(service: &dyn Service, rule: &Value) -> Result<(), String> {
    let Some(wanted) = rule["target"]["apps"].as_array() else { return Ok(()) };
    let rules = service.ask(json!({ "cmd": "auto_rules" })).await?;
    let kept: Vec<Value> = list(&rules["rules"]).iter().flat_map(|r| list(&r["target"]["apps"])).collect();
    if let Some(odd) = wanted.iter().find(|app| !app.is_string()) {
        return Err(format!("Nettle on that PC does not know the app {odd}."));
    }
    check_apps(service, &wanted.iter().filter_map(|app| app.as_str().map(String::from)).collect::<Vec<_>>(), &kept).await
}

/// Apps that Nettle knows, or that `kept` names.
async fn check_apps(service: &dyn Service, wanted: &[String], kept: &[Value]) -> Result<(), String> {
    let apps = service.ask(json!({ "cmd": "apps" })).await?;
    let mut known: Vec<Value> = list(&apps["apps"]).iter().map(|a| a["exe_path"].clone()).collect();
    known.extend_from_slice(kept);
    match wanted.iter().find(|app| !known.iter().any(|k| k == app.as_str())) {
        Some(app) => Err(format!("Nettle on that PC does not know the app {app}.")),
        None => Ok(()),
    }
}

/// A program that waits for an answer may be too new for the list of apps.
async fn find_asked(service: &dyn Service, path: String) -> Result<String, String> {
    let asked = service.ask(json!({ "cmd": "ask" })).await?;
    let rows = [list(&asked["waiting"]), list(&asked["answers"])].concat();
    if rows.iter().any(|row| row["path"] == path.as_str()) { Ok(path) } else { find_app(service, &path).await }
}

async fn known_app(service: &dyn Service, path: Option<String>) -> Result<Option<String>, String> {
    match path {
        Some(path) => find_app(service, &path).await.map(Some),
        None => Ok(None),
    }
}

/// The icon of an app that Nettle knows. Never of any other path, so that nobody can test which files exist here.
async fn icon(path: String) -> Result<Value, String> {
    use base64::prelude::{Engine, BASE64_STANDARD};
    let png = tokio::task::spawn_blocking(move || crate::icons::png(&path)).await.unwrap_or_default();
    Ok(json!({ "png": png.map(|p| BASE64_STANDARD.encode(p)) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_say_what_the_other_side_can_understand() {
        assert!(tell(Failure::NotRunning).contains("service is not running"));
        assert_eq!(tell(Failure::Refused("No".into())), "No");
        // Advice for this PC would be run on the wrong one.
        assert!(!tell(Failure::NotAllowed).contains("$USER"));
    }
}
