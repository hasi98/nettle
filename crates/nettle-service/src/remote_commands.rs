// SPDX-License-Identifier: GPL-3.0-or-later

//! Changes asked for by another PC, and the requests of the lock.
//!
//! A command is the JSON text of `Docs/remote-protocol.md`. While Nettle is locked it must carry the
//! signature of the PC that manages this one, so the command itself says what is changed.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use nettle_core::storage::AppInfoRow;
use nettle_lock::Sealed;
use nettle_rules::AutoRule;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{check_fw_write_guard, clear_rules, create_rule, delete_rule, json_error, locked_error, still_blocked_note, yes, ApiState, CreateRuleBody, RuleDuration};
use crate::computer_limit::Rates;
use crate::lock::{Lock, Signed};
use crate::protection::{AnswerDuration, CountrySettings, Mode};
use crate::sites::SitesSettings;
use crate::speed_limits::SpeedLimit;

const DAY: i64 = 86_400;

type Peer = Option<Extension<ConnectInfo<SocketAddr>>>;

pub fn routes() -> Router<ApiState> {
    Router::new()
        .route("/v1/commands", post(post_command))
        .route("/v1/lock", get(get_lock))
        .route("/v1/lock/challenge", post(post_challenge))
        .route("/v1/lock/open", post(post_open))
        .route("/v1/lock/close", post(post_close))
        .route("/v1/lock/passcode", post(post_passcode))
        .route("/v1/lock/remove", post(post_remove))
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Command {
    Block { app: String, directions: Vec<String>, seconds: Option<i64> },
    Unblock { app: String },
    Limit { app: String, down: Option<u64>, up: Option<u64>, #[serde(default)] off: bool },
    ComputerLimit,
    ComputerLimitSet { down: Option<u64>, up: Option<u64> },
    Modes,
    ModeSave { mode: crate::modes::Mode },
    ModeStart(crate::modes::Start),
    ModeStop,
    Priorities,
    PrioritiesSet(crate::priorities::Config),
    AutoRules,
    /// Without an id the rule is new.
    AutoRuleSave { rule: AutoRule },
    AutoRuleDelete { id: i64 },
    Countries,
    CountriesSet(CountrySettings),
    Ask,
    AskSet { mode: Mode },
    AskAnswer { path: String, allow: bool, r#for: AnswerDuration },
    AskForget { path: String },
    VpnGuard,
    VpnGuardSet { enabled: bool, adapter: Option<String>, #[serde(default)] programs: Vec<String>, #[serde(default = "yes")] allow_lan: bool },
    Sites,
    SitesSet(SitesSettings),
    SitesCheck { name: String },
    Panic,
    /// `null` leaves only the managing PC and administrators.
    LockPasscode { sealed: Option<Sealed> },
    LockOff,
}

#[derive(Deserialize)]
struct CommandBody {
    /// Text, because that is what was signed.
    command: String,
    signed: Option<Signature>,
}

#[derive(Deserialize)]
struct Signature {
    nonce: String,
    signature: String,
}

/// File, firewall and passcode work does not belong on the threads that answer requests.
async fn away<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, Response> {
    tokio::task::spawn_blocking(work).await.map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "The change failed."))
}

fn answer(result: Result<Result<Value, String>, Response>) -> Response {
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(error)) => json_error(StatusCode::BAD_REQUEST, error),
        Err(response) => response,
    }
}

async fn post_command(State(state): State<ApiState>, peer: Peer, Json(body): Json<CommandBody>) -> Response {
    // Through a `Value`, so that a repeated key means the same thing everywhere.
    let command = serde_json::from_str::<Value>(&body.command).and_then(serde_json::from_value::<Command>);
    // Looking is always allowed, as it is with a GET.
    if let Ok(
        command @ (Command::Modes | Command::Priorities | Command::ComputerLimit | Command::AutoRules | Command::Countries | Command::Ask | Command::VpnGuard | Command::Sites | Command::SitesCheck { .. }),
    ) = command
    {
        return answer(away(move || run(&state, command, None)).await);
    }
    let signed = match &body.signed {
        Some(s) => match state.lock.check_signed(&body.command, &s.nonce, &s.signature) {
            Ok(signed) => Some(signed),
            Err(error) => return json_error(StatusCode::FORBIDDEN, error),
        },
        None if state.lock.is_closed() => return locked_error(),
        None => None,
    };
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    let Ok(command) = command else {
        return json_error(StatusCode::BAD_REQUEST, "Unknown request. Is Nettle up to date on both PCs?");
    };
    answer(away(move || run(&state, command, signed)).await)
}

fn run(state: &ApiState, command: Command, signed: Option<Signed>) -> Result<Value, String> {
    match (command, signed) {
        (Command::Block { app, directions, seconds }, _) => block(state, &app, &directions, seconds),
        (Command::Unblock { app }, _) => unblock(state, &app),
        (Command::Limit { app, down, up, off }, _) => limit(state, &app, down, up, off),
        (Command::ComputerLimit, _) => Ok(json!(state.computer_limit.status())),
        (Command::ComputerLimitSet { down, up }, _) => state.computer_limit.set(Rates { download_bps: down, upload_bps: up }).map(|s| json!(s)),
        (Command::Modes, _) => Ok(json!(state.modes.status())),
        (Command::ModeSave { mode }, _) => state.modes.save(mode).map(|s| json!(s)),
        (Command::ModeStart(start), _) => state.modes.start(start).map(|s| json!(s)),
        (Command::ModeStop, _) => state.modes.stop().map(|s| json!(s)),
        (Command::Priorities, _) => Ok(json!(state.priorities.status())),
        (Command::PrioritiesSet(config), _) => state.priorities.set(config).map(|s| json!(s)),
        (Command::AutoRules, _) => Ok(json!(state.auto_rules.list())),
        (Command::AutoRuleSave { rule }, _) => state.auto_rules.save(rule).map(|r| json!(r)),
        (Command::AutoRuleDelete { id }, _) => state.auto_rules.delete(id).map(|()| json!({})),
        (Command::Countries, _) => Ok(json!(state.protection.countries())),
        (Command::CountriesSet(new), _) => state.protection.set_countries(new).map(|s| json!(s)),
        (Command::Ask, _) => Ok(json!(state.protection.ask())),
        (Command::AskSet { mode }, _) => state.protection.set_ask(mode).map(|s| json!(s)),
        (Command::AskAnswer { path, allow, r#for }, _) => state.protection.answer(&path, allow, r#for).map(|s| json!(s)),
        (Command::AskForget { path }, _) => state.protection.forget(&path).map(|s| json!(s)),
        (Command::VpnGuard, _) => Ok(json!(state.protection.guard())),
        (Command::VpnGuardSet { enabled, adapter, programs, allow_lan }, _) => {
            state.protection.set_guard(enabled, adapter.as_deref(), programs, allow_lan).map(|s| json!(s))
        }
        (Command::Sites, _) => Ok(json!(state.sites.status())),
        (Command::SitesSet(new), _) => state.sites.set(new).map(|s| json!(s)),
        (Command::SitesCheck { name }, _) => state.sites.check(&name).map(|c| json!(c)),
        (Command::Panic, _) => panic(state),
        (Command::LockPasscode { sealed }, Some(signed)) => {
            state.lock.choose_passcode_signed(signed, sealed.as_ref()).map(|()| json!({}))
        }
        (Command::LockOff, Some(signed)) => state.lock.remove_signed(signed).map(|()| json!({})),
        (Command::LockPasscode { .. } | Command::LockOff, None) => Err("Only the PC that manages this one can do that.".into()),
    }
}

fn find_app(state: &ApiState, path: &str) -> Result<AppInfoRow, String> {
    let wanted = path.to_lowercase();
    let apps = state.read_db.lock().unwrap_or_else(|e| e.into_inner()).read_all_app_infos().map_err(|e| e.to_string())?;
    apps.into_iter().find(|a| a.exe_path.to_lowercase() == wanted).ok_or_else(|| format!("Nettle on that PC does not know the app {path}."))
}

fn block(state: &ApiState, app: &str, directions: &[String], seconds: Option<i64>) -> Result<Value, String> {
    if directions.is_empty() || directions.iter().any(|d| d != "in" && d != "out") {
        return Err("The direction must be in, out or both.".into());
    }
    if seconds.is_some_and(|s| !(1..=366 * DAY).contains(&s)) {
        return Err("The time must be between 1 second and 1 year.".into());
    }
    let app = find_app(state, app)?;
    let mut expires_at = None;
    let mut done = false;
    for direction in ["out", "in"].into_iter().filter(|d| directions.iter().any(|given| given == d)) {
        let body = CreateRuleBody {
            app_id: app.id,
            exe_path: None,
            app_name: None,
            direction: direction.into(),
            action: "block".into(),
            duration: seconds.map_or_else(|| RuleDuration::Label("forever".into()), RuleDuration::Seconds),
            source: "user".into(),
        };
        match create_rule(state, body) {
            Ok((rule, ..)) => expires_at = rule.expires_at,
            Err(e) if done => return Err(format!("Only outgoing connections of {} were blocked: {}", app.name, e.2)),
            Err(e) => return Err(e.2),
        }
        done = true;
    }
    Ok(json!({ "app": app.name, "exe_path": app.exe_path, "expires_at": expires_at }))
}

fn unblock(state: &ApiState, app: &str) -> Result<Value, String> {
    let app = find_app(state, app)?;
    let mut rules = state.read_db.lock().unwrap_or_else(|e| e.into_inner()).read_fw_rules().map_err(|e| e.to_string())?;
    rules.retain(|r| r.app_id == app.id && r.action == "block");
    if rules.is_empty() {
        return Err(match state.auto_rules.blocked_by(&app.exe_path) {
            Some(rule) => format!("{} is blocked by an automatic rule: {rule}. Change that rule instead.", app.name),
            None => format!("{} is not blocked.", app.name),
        });
    }
    for rule in rules {
        delete_rule(state, rule.id).map_err(|e| e.2)?;
    }
    Ok(json!({ "app": app.name, "exe_path": app.exe_path, "note": still_blocked_note(state, &app.exe_path) }))
}

fn limit(state: &ApiState, app: &str, down: Option<u64>, up: Option<u64>, off: bool) -> Result<Value, String> {
    if !off && down.is_none() && up.is_none() {
        return Err("Give a download or an upload speed.".into());
    }
    let app = find_app(state, app)?;
    let current = state.speed_limits.status().limits.into_iter().find(|l| l.app_id == app.id);
    if current.as_ref().is_some_and(|l| l.group_id.is_some()) {
        return Err(format!("{} shares its speed limit with related programs. Change it in Nettle on that PC.", app.name));
    }
    if off && current.is_none() {
        return Err(format!("{} has no speed limit.", app.name));
    }
    let old = current.filter(|_| !off);
    let limit = SpeedLimit {
        app_id: app.id,
        group_id: None,
        download_bps: down.filter(|_| !off).or(old.as_ref().and_then(|l| l.download_bps)),
        upload_bps: up.filter(|_| !off).or(old.as_ref().and_then(|l| l.upload_bps)),
    };
    let answer = json!({ "app": app.name, "exe_path": app.exe_path, "download_bps": limit.download_bps, "upload_bps": limit.upload_bps });
    state.speed_limits.set(limit, Some(app))?;
    Ok(answer)
}

/// Removes every block and every speed limit, and switches the automatic rules, blocked countries,
/// questions about new programs, the VPN guard and blocked websites off.
fn panic(state: &ApiState) -> Result<Value, String> {
    let cleared = clear_rules(state)?;
    let limits = state.speed_limits.status().limits;
    state.speed_limits.clear().map_err(|e| format!("All blocks were removed, but: {e}"))?;
    Ok(json!({
        "blocks": cleared.blocks, "limits": limits.len(), "auto_rules": cleared.auto_rules, "computer_limit": cleared.computer_limit,
    }))
}

async fn get_lock(State(state): State<ApiState>) -> Response {
    match state.lock.status() {
        Ok(status) => Json(status).into_response(),
        Err(error) => json_error(StatusCode::INTERNAL_SERVER_ERROR, error),
    }
}

async fn post_challenge(State(state): State<ApiState>) -> Response {
    answer(Ok(state.lock.challenge().map(|c| json!(c))))
}

#[derive(Deserialize)]
struct PasscodeBody {
    passcode: String,
}

#[derive(Deserialize)]
struct NewPasscodeBody {
    new: Option<String>,
    old: Option<String>,
}

/// Runs a change of the lock for the Nettle app of this PC.
async fn change_lock(state: ApiState, peer: Peer, change: impl FnOnce(&Lock) -> Result<(), String> + Send + 'static) -> Response {
    if let Err(reason) = state.client_verifier.verify_peer(peer.map(|c| c.0 .0), state.port) {
        return json_error(StatusCode::FORBIDDEN, reason);
    }
    answer(away(move || { change(&state.lock)?; Ok(json!(state.lock.status()?)) }).await)
}

async fn post_open(State(state): State<ApiState>, peer: Peer, Json(body): Json<PasscodeBody>) -> Response {
    change_lock(state, peer, move |lock| lock.open_with_passcode(&body.passcode)).await
}

async fn post_close(State(state): State<ApiState>, peer: Peer) -> Response {
    change_lock(state, peer, Lock::close).await
}

async fn post_passcode(State(state): State<ApiState>, peer: Peer, Json(body): Json<NewPasscodeBody>) -> Response {
    change_lock(state, peer, move |lock| lock.choose_passcode(body.new.as_deref(), body.old.as_deref())).await
}

async fn post_remove(State(state): State<ApiState>, peer: Peer, Json(body): Json<PasscodeBody>) -> Response {
    change_lock(state, peer, move |lock| lock.remove_with_passcode(&body.passcode)).await
}
