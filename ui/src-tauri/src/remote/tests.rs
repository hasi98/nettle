// SPDX-License-Identifier: GPL-3.0-or-later

//! Two Nettles on this computer that talk to each other over loopback, without discovery.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use serde_json::{json, Value};
use tokio::time::{sleep, timeout, Instant};

use super::answers::{answer, Greeter, Service};
use super::net::{PcLink, REMOTE_ALPN};
use super::store::Device;
use super::*;
use crate::service_client::{AppSummary, AppUsageSeries, ConnectionRow, FwRuleRow, ServiceStatus, SpeedLimit, SpeedLimitsResponse, UsagePoint, UsageResponse};

const CHROME: &str = r"C:\Program Files\Chrome\chrome.exe";
const STEAM: &str = r"C:\Steam\steam.exe";
const MIB: u64 = 1 << 20;

#[derive(Default)]
struct Fake {
    rules: Mutex<Vec<FwRuleRow>>,
    limits: Mutex<Vec<SpeedLimit>>,
    connections: Mutex<Vec<ConnectionRow>>,
    usage: Mutex<Vec<(i64, i64, u64)>>,
    network: Mutex<Option<i64>>,
    firewall: Mutex<Vec<bool>>,
    changes: Mutex<u32>,
    stopped: Mutex<bool>,
    extra_app: Mutex<Option<String>>,
}

impl Fake {
    fn change(&self) -> Result<(), String> {
        *lock(&self.changes) += 1;
        Ok(())
    }

    fn reply<'a, T: Send + 'a>(&self, value: T) -> BoxFuture<'a, Result<T, String>> {
        let result = if *lock(&self.stopped) { Err("Service not running".into()) } else { Ok(value) };
        Box::pin(async { result })
    }

    fn current(&self) -> SpeedLimitsResponse {
        SpeedLimitsResponse { limits: lock(&self.limits).clone(), available: true, error: None }
    }
}

impl Service for Fake {
    fn status(&self) -> BoxFuture<'_, Result<ServiceStatus, String>> {
        self.reply(ServiceStatus { version: "1.2.0".into(), uptime_secs: 60, capture_running: true, dropped_events: 0, db_size_bytes: 0 })
    }
    fn apps(&self) -> BoxFuture<'_, Result<Vec<AppSummary>, String>> {
        let app = |app_id, name: &str, exe_path: &str, down_bps| AppSummary {
            app_id, name: name.into(), exe_path: exe_path.into(), today_bytes_down: down_bps * 10, today_bytes_up: 5, down_bps, up_bps: down_bps / 10,
        };
        let extra = lock(&self.extra_app).as_deref().map(|path| app(3, "Extra", path, 0));
        self.reply([app(1, "Chrome", CHROME, 1000), app(2, "Steam", STEAM, 0)].into_iter().chain(extra).collect())
    }
    fn daily_usage(&self, from: i64, to: i64, app_id: Option<i64>) -> BoxFuture<'_, Result<UsageResponse, String>> {
        let rows = lock(&self.usage).clone();
        let series = [(1, "Chrome", CHROME), (2, "Steam", STEAM)].into_iter().filter(|a| app_id.is_none_or(|id| id == a.0)).map(|(app_id, name, path)| AppUsageSeries {
            app_id, name: name.into(), exe_path: path.into(),
            points: rows.iter().filter(|r| r.0 == app_id && (from..=to).contains(&r.1)).map(|r| UsagePoint { ts: r.1, bytes_down: r.2, bytes_up: 1 }).collect(),
        }).collect();
        self.reply(UsageResponse { resolution: "1d".into(), from, to, series })
    }
    fn connections(&self, app_id: i64) -> BoxFuture<'_, Result<Vec<ConnectionRow>, String>> {
        self.reply(lock(&self.connections).iter().filter(|c| c.app_id == app_id).cloned().collect())
    }
    fn rules(&self) -> BoxFuture<'_, Result<Vec<FwRuleRow>, String>> {
        self.reply(lock(&self.rules).clone())
    }
    fn block<'a>(&'a self, app_id: i64, direction: &'a str, seconds: Option<i64>) -> BoxFuture<'a, Result<FwRuleRow, String>> {
        let _ = self.change();
        let mut rules = lock(&self.rules);
        let rule = FwRuleRow {
            id: rules.len() as i64 + 1, app_id, app_name: "Chrome".into(), exe_path: CHROME.into(), direction: direction.into(), action: "block".into(), profiles: 7,
            created_at: 0, expires_at: seconds.map(|s| 1000 + s), source: "user".into(), win_rule_name: String::new(), enabled: true, exe_missing: false,
        };
        rules.push(rule.clone());
        self.reply(rule)
    }
    fn delete_rule(&self, id: i64) -> BoxFuture<'_, Result<(), String>> {
        lock(&self.rules).retain(|r| r.id != id);
        self.reply(())
    }
    fn delete_all_rules(&self) -> BoxFuture<'_, Result<usize, String>> {
        let _ = self.change();
        self.reply(std::mem::take(&mut *lock(&self.rules)).len())
    }
    fn limits(&self) -> BoxFuture<'_, Result<SpeedLimitsResponse, String>> {
        self.reply(self.current())
    }
    fn set_limit(&self, limit: SpeedLimit) -> BoxFuture<'_, Result<SpeedLimitsResponse, String>> {
        let _ = self.change();
        lock(&self.limits).retain(|l| l.app_id != limit.app_id);
        if limit.upload_bps.is_some() || limit.download_bps.is_some() {
            lock(&self.limits).push(limit);
        }
        self.reply(self.current())
    }
    fn delete_limit_group(&self, group_id: i64) -> BoxFuture<'_, Result<SpeedLimitsResponse, String>> {
        lock(&self.limits).retain(|l| l.group_id != Some(group_id));
        self.reply(self.current())
    }
    fn set_remote_access(&self, enabled: bool) -> BoxFuture<'_, Result<(), String>> {
        lock(&self.firewall).push(enabled);
        self.reply(())
    }
    fn network_types(&self) -> BoxFuture<'_, Option<i64>> {
        let types = *lock(&self.network);
        Box::pin(async move { types })
    }
}

async fn ask(service: &Fake, can_control: bool, request: Value) -> Result<Value, String> {
    answer(service, request.to_string().as_bytes(), Greeter { name: "PC", can_control }).await
}

fn changing_requests() -> [Value; 4] {
    [
        json!({ "cmd": "block", "app": CHROME, "directions": ["in", "out"], "seconds": null }),
        json!({ "cmd": "unblock", "app": CHROME }),
        json!({ "cmd": "limit", "app": CHROME, "down": MIB, "up": null, "off": false }),
        json!({ "cmd": "panic" }),
    ]
}

#[tokio::test]
async fn answers_as_the_protocol_says() {
    let fake = Fake::default();
    let hello = ask(&fake, false, json!({ "cmd": "hello" })).await.unwrap();
    assert_eq!(hello, json!({ "nettle_bridge": 1, "version": env!("CARGO_PKG_VERSION"), "os": "windows", "name": "PC", "can_control": false }));
    ask(&fake, true, changing_requests()[0].clone()).await.unwrap();
    assert_eq!(ask(&fake, true, json!({ "cmd": "status" })).await.unwrap(), json!({
        "version": "1.2.0", "uptime_secs": 60, "today_bytes_down": 10_000, "today_bytes_up": 10, "down_bps": 1000, "up_bps": 100, "blocked_apps": 1, "limited_apps": 0,
    }));
    let live = ask(&fake, true, json!({ "cmd": "live" })).await.unwrap();
    assert_eq!(live["apps"], json!([{ "exe_path": CHROME, "name": "Chrome", "down_bps": 1000, "up_bps": 100 }]));
    let rules = ask(&fake, true, json!({ "cmd": "rules" })).await.unwrap();
    assert_eq!(rules["rules"][0], json!({ "app_name": "Chrome", "exe_path": CHROME, "direction": "out", "action": "block", "expires_at": null, "enabled": true }));
    assert_eq!(ask(&fake, true, json!({ "cmd": "apps" })).await.unwrap()["apps"][1]["exe_path"], STEAM);
    for bad in [json!({}), json!({ "cmd": "format" }), json!({ "cmd": "block" }), json!([1])] {
        assert!(ask(&fake, true, bad).await.unwrap_err().contains("Unknown request"));
    }
    *lock(&fake.stopped) = true;
    assert!(ask(&fake, true, json!({ "cmd": "apps" })).await.unwrap_err().contains("service is not running"));
}

#[tokio::test]
async fn gives_icons_only_of_known_apps() {
    let fake = Fake::default();
    // Known, but there is no such file on the PC that runs this test.
    let known = ask(&fake, false, json!({ "cmd": "icon", "app": STEAM })).await.unwrap();
    assert!(known.as_object().unwrap().contains_key("png"));
    // This file exists, but Nettle has not seen it use the network.
    assert!(ask(&fake, true, json!({ "cmd": "icon", "app": r"C:\Windows\explorer.exe" })).await.is_err());
}

#[tokio::test]
async fn view_only_changes_nothing() {
    let fake = Fake::default();
    for request in changing_requests() {
        assert_eq!(ask(&fake, false, request).await.unwrap_err(), VIEW_ONLY);
    }
    let twice = br#"{"cmd":"status","cmd":"panic"}"#;
    assert!(answer(&fake, twice, Greeter { name: "PC", can_control: false }).await.is_err());
    assert_eq!(*lock(&fake.changes), 0);
}

#[tokio::test]
async fn blocks_and_limits_only_what_was_asked() {
    let fake = Fake::default();
    let blocked = ask(&fake, true, json!({ "cmd": "block", "app": CHROME.to_uppercase(), "directions": ["in"], "seconds": 60 })).await.unwrap();
    assert_eq!(blocked, json!({ "app": "Chrome", "exe_path": CHROME, "expires_at": 1060 }));
    assert_eq!(lock(&fake.rules).len(), 1);
    ask(&fake, true, json!({ "cmd": "unblock", "app": CHROME })).await.unwrap();
    assert_eq!(ask(&fake, true, json!({ "cmd": "unblock", "app": CHROME })).await.unwrap_err(), "Chrome is not blocked.");
    for bad in [json!({ "directions": [] }), json!({ "directions": ["up"] }), json!({ "directions": ["in"], "seconds": 0 }), json!({ "directions": ["in"], "app": "chrome.exe" })] {
        let mut request = json!({ "cmd": "block", "app": CHROME, "seconds": null });
        request.as_object_mut().unwrap().extend(bad.as_object().unwrap().clone());
        assert!(ask(&fake, true, request).await.is_err(), "{bad}");
    }

    let limit = |change: Value| {
        let mut request = json!({ "cmd": "limit", "app": CHROME, "down": null, "up": null, "off": false });
        request.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
        ask(&fake, true, request)
    };
    assert!(limit(json!({})).await.is_err() && limit(json!({ "off": true })).await.is_err());
    limit(json!({ "down": MIB })).await.unwrap();
    let both = limit(json!({ "up": 2 * MIB })).await.unwrap();
    assert_eq!(both, json!({ "app": "Chrome", "exe_path": CHROME, "download_bps": MIB, "upload_bps": 2 * MIB }));
    let listed = ask(&fake, true, json!({ "cmd": "limits" })).await.unwrap();
    assert_eq!(listed, json!({ "limits": [both], "error": null }));
    limit(json!({ "off": true })).await.unwrap();
    assert!(lock(&fake.limits).is_empty());

    let member = |app_id| SpeedLimit { app_id, group_id: Some(1), upload_bps: None, download_bps: Some(MIB) };
    lock(&fake.limits).extend([member(1), member(2)]);
    assert!(limit(json!({ "down": MIB })).await.unwrap_err().contains("shares its speed limit"));
    ask(&fake, true, changing_requests()[0].clone()).await.unwrap();
    assert_eq!(ask(&fake, true, json!({ "cmd": "panic" })).await.unwrap(), json!({ "blocks": 2, "limits": 2 }));
    assert!(lock(&fake.limits).is_empty() && lock(&fake.rules).is_empty());
}

#[tokio::test]
async fn adds_up_days_and_connections() {
    let fake = Fake::default();
    let now = now();
    let day = |ago: i64| now - ago * 86_400;
    lock(&fake.usage).extend([(1, now, 10), (2, now, 30), (1, day(1), 100), (1, day(6), 1000), (1, day(9), 9999)]);
    let week = ask(&fake, true, json!({ "cmd": "usage", "app": null, "days": 7 })).await.unwrap();
    assert_eq!(week["apps"], json!([
        { "name": "Chrome", "exe_path": CHROME, "bytes_down": 1110, "bytes_up": 3 }, { "name": "Steam", "exe_path": STEAM, "bytes_down": 30, "bytes_up": 1 },
    ]));
    let days: Vec<_> = week["by_day"].as_array().unwrap().iter().map(|d| d["bytes_down"].as_u64().unwrap()).collect();
    assert_eq!(days, [1000, 100, 40]);
    assert!(day(6) - week["from"].as_i64().unwrap() < 86_400 && week["from"].as_i64().unwrap() <= day(6));
    // More days than the service returns at once.
    let year = ask(&fake, true, json!({ "cmd": "usage", "app": null, "days": 3660 })).await.unwrap();
    assert_eq!(year["apps"][0]["bytes_down"], 11_109);
    let steam = ask(&fake, true, json!({ "cmd": "usage", "app": STEAM, "days": 1 })).await.unwrap();
    assert_eq!(steam["apps"].as_array().unwrap().len(), 1);
    assert!(ask(&fake, true, json!({ "cmd": "usage", "app": null, "days": 0 })).await.is_err());

    let row = |direction: &str, remote_port, last_seen, domain: Option<&str>| ConnectionRow {
        id: 1, app_id: 1, day_ts: 0, direction: direction.into(), proto: "tcp".into(), remote_addr: "203.0.113.1".into(), remote_port, first_seen: last_seen - 5, last_seen,
        bytes_down: 10, bytes_up: 1, domain: domain.map(Into::into), domain_source: None, domain_is_hint: false, country_code: Some("DE".into()), asn: None, asn_org: Some("Example".into()),
        service: None, likely_encrypted: true,
    };
    lock(&fake.connections).extend([row("out", 443, 100, None), row("in", 443, 200, Some("example.com")), row("out", 80, 300, None)]);
    let all = ask(&fake, true, json!({ "cmd": "connections", "app": null, "limit": 200 })).await.unwrap();
    assert_eq!(all["connections"][1], json!({
        "app": "Chrome", "proto": "tcp", "remote_addr": "203.0.113.1", "remote_port": 443, "domain": "example.com", "domain_source": null, "country": "DE",
        "organization": "Example", "service": null, "first_seen": 95, "last_seen": 200, "bytes_down": 20, "bytes_up": 2,
    }));
    let one = ask(&fake, true, json!({ "cmd": "connections", "app": CHROME, "limit": 1 })).await.unwrap();
    assert_eq!(one["connections"].as_array().unwrap().len(), 1);
}

struct Pc {
    remote: Arc<Remote>,
    service: Arc<Fake>,
    events: Arc<Mutex<Vec<(String, Value)>>>,
}

fn pc(dir: &Path, name: &str, code_time: Duration) -> Pc {
    let service = Arc::new(Fake::default());
    let remote = Remote::new(dir.join(name), name, Arc::clone(&service) as Arc<dyn Service>, Options { loopback: true, code_time });
    Pc { remote, service, events: Default::default() }
}

impl Pc {
    async fn start(&self) {
        let events = Arc::clone(&self.events);
        self.remote.start(Box::new(move |event, payload| lock(&events).push((event.into(), payload)))).await;
    }

    /// Makes this PC reachable, and tells the other one where, as discovery would.
    async fn show_to(&self, viewer: &Pc) -> String {
        self.remote.host_enable(true).await.unwrap();
        let (id, address) = {
            let net = self.remote.open_net().await.unwrap();
            (net.endpoint.id().to_string(), net.endpoint.bound_sockets())
        };
        let net = viewer.remote.open_net().await.unwrap();
        lock(&net.found).insert(id.clone(), (FoundPc { endpoint_id: id.clone(), name: "found".into() }, address));
        id
    }

    fn code(&self) -> String {
        self.remote.host_start_pairing().unwrap().pairing.unwrap().code
    }

    fn state(&self, id: &str) -> RemoteState {
        self.remote.list().into_iter().find(|d| d.id == id).unwrap().status
    }
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(start.elapsed() < Duration::from_secs(10), "{what} did not happen");
        sleep(Duration::from_millis(5)).await;
    }
}

/// Runs a whole pairing with the right code and the given answer of the host's user.
async fn pair(host: &Pc, viewer: &Pc, id: &str, access: Option<Access>) -> Result<RemoteDevice> {
    let code = host.code();
    let (remote, id) = (Arc::clone(&viewer.remote), id.to_string());
    let typed = tokio::spawn(async move { remote.pair(&id, "Desk", &code).await });
    eventually("the question", || host.remote.host_status().request.is_some()).await;
    let status = host.remote.host_status();
    assert!(status.pairing.is_none(), "a code works only once");
    assert!(status.controllers.is_empty() && viewer.remote.list().is_empty(), "nothing is saved before the answer");
    let request = status.request.unwrap();
    assert_eq!(request.name, "viewer");
    assert!(host.remote.host_answer("another", access).is_err() || host.remote.host_status().request.is_some());
    let status = host.remote.host_answer(&request.id, access)?;
    assert_eq!(status.controllers.len(), usize::from(access.is_some()));
    typed.await.unwrap()
}

/// Two paired PCs, connected.
async fn connected(dir: &Path, access: Access) -> (Pc, Pc, String) {
    let (host, viewer) = (pc(dir, "host", Duration::from_secs(60)), pc(dir, "viewer", Duration::from_secs(60)));
    host.start().await;
    viewer.start().await;
    let id = host.show_to(&viewer).await;
    let device = pair(&host, &viewer, &id, Some(access)).await.unwrap();
    assert_eq!((device.id.as_str(), device.name.as_str(), device.address.as_str()), (id.as_str(), "Desk", "host"));
    viewer.remote.connect(&id).unwrap();
    eventually("connecting", || matches!(viewer.state(&id), RemoteState::Connected { .. })).await;
    (host, viewer, id)
}

#[tokio::test]
async fn pairs_with_the_right_code_and_obeys_the_access_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let (host, viewer, id) = connected(dir.path(), Access::View).await;
    let RemoteState::Connected { hello } = viewer.state(&id) else { panic!() };
    assert_eq!((hello.name.as_str(), hello.os, hello.can_control), ("host", Os::Windows, false));
    assert!(viewer.remote.request(&id, &json!({ "cmd": "live" })).await.unwrap()["ts"].is_i64());
    for request in changing_requests() {
        assert_eq!(viewer.remote.request(&id, &request).await.unwrap_err(), other(VIEW_ONLY));
    }
    assert_eq!(*lock(&host.service.changes), 0);

    // The same connection, with another access.
    let controller = host.remote.host_status().controllers.remove(0);
    assert!(controller.connected && controller.last_seen.is_some());
    host.remote.host_set_access(&controller.id, Access::Control).unwrap();
    assert_eq!(viewer.remote.request(&id, &changing_requests()[0]).await.unwrap()["app"], "Chrome");
    host.remote.host_set_access(&controller.id, Access::View).unwrap();
    assert_eq!(viewer.remote.request(&id, &changing_requests()[3]).await.unwrap_err(), other(VIEW_ONLY));
    assert_eq!(lock(&host.service.rules).len(), 2);
    // The window of the controlled PC hears about the change, but not about looking or refusals.
    assert_eq!(lock(&host.events).iter().filter(|e| e.0 == "nettle:firewall-changed").count(), 1);

    host.remote.host_forget(&controller.id).unwrap();
    eventually("the end", || matches!(viewer.state(&id), RemoteState::Error { error } if error.code == Code::NotPaired)).await;
    assert!(host.remote.host_status().controllers.is_empty());
    viewer.remote.connect(&id).unwrap();
    eventually("the refusal", || matches!(viewer.state(&id), RemoteState::Error { error } if error.code == Code::NotPaired)).await;
    let states: Vec<_> = lock(&viewer.events).iter().filter(|e| e.0 == "nettle:remote-state").map(|e| e.1["status"]["state"].clone()).collect();
    assert_eq!(states, ["connecting", "connected", "error", "connecting", "error"]);
    assert!(lock(&host.events).iter().any(|e| e.0 == "nettle:remote-host" && e.1["request"]["name"] == "viewer"));
}

#[tokio::test]
async fn an_icon_is_sent_once_and_kept_until_the_pc_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (host, viewer, id) = connected(dir.path(), Access::View).await;
    let app = r"C:\Windows\explorer.exe";
    assert!(viewer.remote.icon(&id, app).await.is_err());
    *lock(&host.service.extra_app) = Some(app.into());
    let first = viewer.remote.icon(&id, app).await.unwrap();
    assert!(first["png"].as_str().is_some_and(|p| p.starts_with("iVBOR")));
    assert_eq!(viewer.remote.icon(&id, STEAM).await.unwrap(), json!({ "png": null }));
    // Now it comes from the disk.
    *lock(&host.service.extra_app) = None;
    assert_eq!(viewer.remote.icon(&id, app).await.unwrap(), first);
    let folder = dir.path().join("viewer").join("remote-icons");
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
    viewer.remote.remove(&id).await.unwrap();
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
}

#[tokio::test]
async fn a_saved_address_is_enough_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (host, viewer, id) = connected(dir.path(), Access::View).await;
    let port = host.remote.store.read(|d| d.port).unwrap();
    viewer.remote.disconnect(&id);
    eventually("letting go", || !host.remote.host_status().controllers[0].connected).await;
    viewer.remote.stop().await;
    host.remote.stop().await;

    // New programs from the same files. Nobody tells them where the other one is.
    let (host, viewer) = (pc(dir.path(), "host", Duration::ZERO), pc(dir.path(), "viewer", Duration::ZERO));
    host.start().await;
    viewer.start().await;
    assert!(lock(&viewer.remote.open_net().await.unwrap().found).is_empty());
    assert_eq!(host.remote.open_net().await.unwrap().endpoint.bound_sockets()[0].port(), port);
    viewer.remote.connect(&id).unwrap();
    eventually("connecting", || matches!(viewer.state(&id), RemoteState::Connected { .. })).await;
}

#[tokio::test]
async fn a_wrong_code_fails_and_five_end_the_pairing() {
    let dir = tempfile::tempdir().unwrap();
    let (host, viewer) = (pc(dir.path(), "host", Duration::from_secs(60)), pc(dir.path(), "viewer", Duration::from_secs(60)));
    let id = host.show_to(&viewer).await;
    let code = host.code();
    let wrong = if code == "00000000" { "00000001" } else { "00000000" };
    for tried in 1..=5 {
        let error = viewer.remote.pair(&id, "Desk", wrong).await.unwrap_err();
        assert!(error.message.contains("code is wrong"), "{}", error.message);
        eventually("counting", || host.remote.host_status().pairing.is_some() == (tried < 5)).await;
    }
    let error = viewer.remote.pair(&id, "Desk", &code).await.unwrap_err();
    assert!(error.message.contains("no code that still works"), "{}", error.message);
    assert!(viewer.remote.list().is_empty() && host.remote.host_status().controllers.is_empty());
    for bad in ["", "1234567", "abcdefgh"] {
        assert!(viewer.remote.pair(&id, "Desk", bad).await.unwrap_err().message.contains("8 digits"));
    }
}

#[tokio::test]
async fn an_expired_code_and_a_refusal_save_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (host, viewer) = (pc(dir.path(), "host", Duration::from_millis(1)), pc(dir.path(), "viewer", Duration::from_secs(60)));
    let id = host.show_to(&viewer).await;
    host.remote.host_start_pairing().unwrap();
    sleep(Duration::from_millis(5)).await;
    let error = viewer.remote.pair(&id, "Desk", "12345678").await.unwrap_err();
    assert!(error.message.contains("no code that still works"), "{}", error.message);
    assert!(host.remote.host_status().pairing.is_none());
    host.remote.stop().await;

    let host = pc(dir.path(), "host2", Duration::from_secs(60));
    let id = host.show_to(&viewer).await;
    let error = pair(&host, &viewer, &id, None).await.unwrap_err();
    assert!(error.message.contains("did not allow"), "{}", error.message);
    assert!(viewer.remote.list().is_empty() && host.remote.host_status().controllers.is_empty());
}

#[tokio::test]
async fn a_new_attempt_ends_the_one_that_waits() {
    let dir = tempfile::tempdir().unwrap();
    let (host, viewer) = (pc(dir.path(), "host", Duration::from_secs(60)), pc(dir.path(), "viewer", Duration::from_secs(60)));
    let id = host.show_to(&viewer).await;
    let code = host.code();
    let waiting = { let (remote, id) = (Arc::clone(&viewer.remote), id.clone()); tokio::spawn(async move { remote.pair(&id, "Desk", &code).await }) };
    eventually("the question", || host.remote.host_status().request.is_some()).await;
    viewer.remote.disconnect_all().await;
    assert!(waiting.await.unwrap().unwrap_err().message.contains("cancelled"));
    eventually("the end of the question", || host.remote.host_status().request.is_none()).await;
    assert!(host.remote.host_status().controllers.is_empty());
}

fn unknown_device(id: &str) -> Device {
    Device { id: id.into(), kind: Kind::Pc, name: "Desk".into(), pc_name: "host".into(), added_at: 0, server: None, addresses: Vec::new() }
}

#[tokio::test]
async fn turns_away_a_pc_that_was_never_paired() {
    let dir = tempfile::tempdir().unwrap();
    let (host, viewer) = (pc(dir.path(), "host", Duration::ZERO), pc(dir.path(), "viewer", Duration::ZERO));
    let id = host.show_to(&viewer).await;
    viewer.remote.store.update(|d| { d.devices.push(unknown_device(&id)); Ok(()) }).unwrap();
    viewer.remote.connect(&id).unwrap();
    eventually("the refusal", || matches!(viewer.state(&id), RemoteState::Error { error } if error.code == Code::NotPaired)).await;
}

#[tokio::test]
async fn limits_the_size_of_requests() {
    let dir = tempfile::tempdir().unwrap();
    let (host, viewer, id) = connected(dir.path(), Access::Control).await;
    let link = PcLink::new(viewer.remote.dial(&id, "Desk", REMOTE_ALPN).await.unwrap(), "Desk");
    let (mut tx, mut rx) = link.dialed.conn.open_bi().await.unwrap();
    // The host may stop reading before everything is sent.
    let _ = tx.write_all(&vec![b' '; MAX_REQUEST + 1]).await;
    let _ = tx.finish();
    let reply = rx.read_to_end(MAX_REPLY).await.unwrap();
    assert!(String::from_utf8_lossy(&reply).contains("too long"));
    // The connection that was opened last replaces the older one.
    eventually("the replacement", || matches!(viewer.state(&id), RemoteState::Error { error } if error.message.contains("took over"))).await;
    assert!(link.hello().await.is_ok() && host.remote.host_status().controllers[0].connected);
}

#[tokio::test]
async fn hosting_can_be_turned_off_and_leaves_nothing_open() {
    let dir = tempfile::tempdir().unwrap();
    let (host, viewer, id) = connected(dir.path(), Access::Control).await;
    let port = host.remote.store.read(|d| d.port).unwrap();
    assert!((20_000..49_152).contains(&port));
    let status = host.remote.host_enable(false).await.unwrap();
    assert!(!status.enabled && !status.controllers[0].connected);
    eventually("the end", || matches!(viewer.state(&id), RemoteState::Error { error } if error.message.contains("turned off"))).await;
    assert!(host.remote.net.lock().await.is_none());
    assert!(host.remote.host_start_pairing().is_err());
    // Opened before the socket, removed after it. The viewer still has a paired PC.
    assert_eq!(*lock(&host.service.firewall), [true, false]);
    viewer.remote.disconnect_all().await;
    assert_eq!(*lock(&viewer.service.firewall), [true]);
    viewer.remote.remove(&id).await.unwrap();
    assert_eq!(*lock(&viewer.service.firewall), [true, false]);
}

#[tokio::test]
async fn hides_on_public_networks_and_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    let (host, viewer, id) = connected(dir.path(), Access::View).await;
    *lock(&host.service.network) = Some(4);
    host.remote.check_network().await;
    let status = host.remote.host_status();
    assert!(status.enabled && status.error.unwrap().contains("treats this network as public"));
    assert!(host.remote.host_start_pairing().is_err());
    eventually("the end", || matches!(viewer.state(&id), RemoteState::Error { .. })).await;
    let refused = timeout(Duration::from_secs(5), viewer.remote.dial(&id, "Desk", REMOTE_ALPN)).await.unwrap();
    assert_eq!(refused.err().unwrap().code, Code::Unreachable);

    *lock(&host.service.network) = Some(2 | 4);
    host.remote.check_network().await;
    assert!(host.remote.host_status().error.is_none());
    viewer.remote.connect(&id).unwrap();
    eventually("connecting", || matches!(viewer.state(&id), RemoteState::Connected { .. })).await;
}

#[test]
fn names_from_other_computers_cannot_mislead() {
    assert_eq!(clean_name("  Anna's\n PC\u{202e}\u{200b}\0 ", "x"), "Anna's PC");
    assert_eq!(clean_name("\u{1b}\r\n", "Unnamed"), "Unnamed");
    assert_eq!(clean_name(&"long ".repeat(100), "x").chars().count(), 60);
}

#[tokio::test]
async fn manages_servers_and_reports_a_damaged_list_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("a")).unwrap();
    std::fs::write(dir.path().join("a").join("remote.json"), "oops").unwrap();
    let a = pc(dir.path(), "a", Duration::ZERO).remote;
    assert!(a.new_problem().is_some() && a.new_problem().is_none() && a.host_status().error.is_some());
    let input: ServerInput = serde_json::from_value(json!({ "name": "", "host": "web", "user": "anna", "port": null, "identity_file": null, "view_only": true })).unwrap();
    let device = a.add_server(input.clone()).unwrap();
    assert_eq!((device.name.as_str(), device.address.as_str(), &device.status), ("web", "anna@web", &RemoteState::Disconnected));
    assert_eq!(a.rename(&device.id, "Shop").unwrap().server.unwrap().name, "Shop");
    assert!(a.update_server(&device.id, ServerInput { host: "-x".into(), ..input.clone() }).is_err());
    assert_eq!(a.update_server(&device.id, ServerInput { host: "db".into(), ..input }).unwrap().address, "anna@db");
    assert_eq!(a.request(&device.id, &json!({ "cmd": "live" })).await.unwrap_err().code, Code::Unreachable);
    a.remove(&device.id).await.unwrap();
    assert!(a.list().is_empty() && a.connect(&device.id).is_err());
    // Servers need no socket and no firewall rule.
    assert!(a.net.lock().await.is_none());
}
