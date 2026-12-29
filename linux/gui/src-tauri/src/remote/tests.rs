// SPDX-License-Identifier: GPL-3.0-or-later

//! Two Nettles on this computer that talk to each other over loopback, without discovery.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use iroh::endpoint::{presets, Connection};
use iroh::{Endpoint, RelayMode};
use serde_json::{json, Value};
use tokio::time::{sleep, Instant};

use super::answers::{after, answer, After, Greeter, Service};
use super::lock_messages::{open, verify_command, Challenge, EphemeralPrivateKey};
use super::net::{PcLink, REMOTE_ALPN};
use super::store::Device;
use super::*;

const FIREFOX: &str = "/usr/lib/firefox/firefox";
const STEAM: &str = "/home/anna/.steam/steam";
/// Only a rule, an answer or an exception still names it.
const GONE: &str = "/opt/gone";
/// Too new for the list of apps.
const NEW: &str = "/opt/new";
const MIB: u64 = 1 << 20;

/// The service of a PC, as far as the lock matters.
#[derive(Default)]
struct Locking {
    /// The key of the PC that manages this one. Some means locked.
    owner: Option<String>,
    seed: [u8; 32],
    challenge: Option<(Challenge, EphemeralPrivateKey)>,
    passcode: Option<String>,
}

impl Locking {
    fn status(&self) -> Value {
        let owner = self.owner.as_ref().map(|id| json!({ "id": id, "name": "Desk" }));
        json!({
            "available": true, "locked": self.owner.is_some(), "open_until": null, "owner": owner, "has_passcode": self.passcode.is_some(),
            "wait_until": null, "admin_account": false, "uid": 1000,
        })
    }

    fn challenge(&mut self) -> Value {
        let (challenge, private) = Challenge::new(&self.seed).unwrap();
        self.challenge = Some((challenge.clone(), private));
        json!(challenge)
    }

    /// Checks a signed request and gives back its command.
    fn check(&mut self, request: &Value) -> Result<Value, String> {
        let owner = self.owner.clone().ok_or("No other PC manages this one.")?;
        let (challenge, private) = self.challenge.take().ok_or("This took too long. Try again.")?;
        let text = |field: &str| request[field].as_str().unwrap();
        verify_command(&owner, &challenge.service, text("nonce"), text("command"), text("signature")).map_err(|_| format!("{LOCKED} Only Desk can change it."))?;
        let command: Value = serde_json::from_str(text("command")).unwrap();
        match command["cmd"].as_str().unwrap() {
            "lock_passcode" => {
                let sealed = serde_json::from_value::<Option<_>>(command["sealed"].clone()).unwrap();
                self.passcode = sealed.map(|sealed| open(private, text("nonce"), &sealed).unwrap());
            }
            "lock_off" => self.owner = None,
            _ => {}
        }
        Ok(command)
    }
}

const CHANGES: [&str; 13] = [
    "block", "unblock", "limit", "panic", "computer_limit_set", "auto_rule_save", "auto_rule_delete",
    "countries_set", "ask_set", "ask_answer", "ask_forget", "vpn_guard_set", "sites_set",
];

fn night_rule() -> Value {
    json!({
        "id": 3, "name": "Night", "enabled": true, "target": { "kind": "apps", "apps": [STEAM] },
        "when": { "kind": "schedule", "days": [1, 2], "from": "22:00", "to": "07:00" }, "then": { "kind": "block" },
    })
}

fn websites_rule() -> Value {
    let mut rule = night_rule();
    rule["target"] = json!({ "kind": "websites", "sites": ["example.com"] });
    rule
}

/// Answers like `nettled`, with more fields than another PC may see.
#[derive(Default)]
struct Fake {
    asked: Mutex<Vec<Value>>,
    stopped: Mutex<bool>,
    locking: Mutex<Locking>,
}

impl Fake {
    fn run(&self, request: &Value) -> Result<Value, String> {
        if *lock(&self.stopped) {
            return Err("The Nettle service is not running on that PC.".into());
        }
        lock(&self.asked).push(request.clone());
        let mut locking = lock(&self.locking);
        let tick = json!({
            "ts": 100, "total_down_bps": 1000, "total_up_bps": 100, "dropped_events": 3,
            "apps": [{ "exe_path": FIREFOX, "name": "firefox", "down_bps": 1000, "up_bps": 100, "pid": 4 }],
        });
        let app = |id, name: &str, path: &str| json!({ "app_id": id, "name": name, "exe_path": path, "today_bytes_down": 10, "today_bytes_up": 5, "user": "anna" });
        Ok(match request["cmd"].as_str().unwrap() {
            "status" => json!({
                "version": "0.2.0", "uptime_secs": 60, "today_bytes_down": 20, "today_bytes_up": 10, "down_bps": 1000, "up_bps": 100,
                "blocked_apps": 1, "limited_apps": 0, "metrics_listen": "192.168.1.5:9100", "database_bytes": 5,
            }),
            "live" => tick,
            "recent" => json!({ "ticks": [tick, tick] }),
            "apps" => json!({ "apps": [app(1, "firefox", FIREFOX), app(2, "steam", STEAM)] }),
            "usage" => json!({
                "from": 1, "apps": [{ "name": "firefox", "exe_path": FIREFOX, "bytes_down": 7, "bytes_up": 1, "x": 1 }],
                "by_day": [{ "day": 1, "bytes_down": 7, "bytes_up": 1 }],
            }),
            "history" => json!({
                "from": 1, "to": 9, "resolution": "1m", "bucket_secs": 60, "x": 1,
                "series": [{ "name": "firefox", "exe_path": FIREFOX, "points": [[1, 2, 3]], "x": 1 }],
            }),
            "connections" => json!({ "connections": [{ "app": "firefox", "proto": "tcp", "incoming": false, "remote_addr": "203.0.113.1", "user": "anna" }] }),
            "rules" => json!({ "rules": [{ "app_name": "steam", "exe_path": STEAM, "direction": "in", "action": "block", "expires_at": null, "enabled": true, "id": 1 }] }),
            "limits" => json!({ "limits": [{ "app": "steam", "exe_path": STEAM, "download_bps": MIB, "upload_bps": null, "id": 1 }], "error": null }),
            "computer_limit" => json!({
                "download_bps": MIB, "upload_bps": null, "active_download_bps": MIB, "active_upload_bps": null, "source": "manual", "available": true, "error": null, "x": 1,
            }),
            "auto_rules" => {
                let mut rule = night_rule();
                rule["next_change"] = 9.into();
                rule["target"]["apps"] = json!([STEAM, GONE]);
                rule["x"] = 1.into();
                json!({ "rules": [rule], "error": null })
            }
            "countries" => json!({ "enabled": true, "codes": ["RU"], "except_apps": [GONE], "blocked_today": [], "x": 1 }),
            "ask" => json!({
                "mode": "ask", "waiting": [{ "id": 1, "path": NEW, "name": "new", "port": null, "user": "anna" }],
                "answers": [{ "path": GONE, "name": "gone", "allow": false, "user": "anna" }], "x": 1,
            }),
            "vpn_guard" => json!({
                "enabled": false, "adapter": null, "programs": [GONE], "adapters": [{ "id": "wg0", "name": "wg0", "program": NEW, "x": 1 }], "x": 1,
            }),
            "sites" => json!({
                "enabled": true, "blocked": ["example.com"], "lists": [{ "id": "ads", "on": true, "file": "/var/x" }],
                "recent": [{ "name": "ads.example", "count": 2, "user": "anna" }], "x": 1,
            }),
            "sites_check" => json!({ "name": request["name"], "blocked": true, "reason": "user", "entry": "example.com", "x": 1 }),
            "lock" => locking.status(),
            "lock_challenge" => locking.challenge(),
            "signed" => {
                let command = locking.check(request)?;
                lock(&self.asked).push(command);
                json!({ "app": "firefox" })
            }
            cmd if CHANGES.contains(&cmd) && locking.owner.is_some() => {
                lock(&self.asked).pop();
                return Err(LOCKED.into());
            }
            "block" | "unblock" | "limit" => json!({ "app": "firefox", "exe_path": request["app"] }),
            "panic" => json!({ "blocks": 1, "limits": 0 }),
            cmd if CHANGES.contains(&cmd) => json!({}),
            other => panic!("{other} must never reach the service"),
        })
    }

    fn changes(&self) -> Vec<Value> {
        let is_change = |r: &&Value| CHANGES.contains(&r["cmd"].as_str().unwrap());
        lock(&self.asked).iter().filter(is_change).cloned().collect()
    }

    fn set_owner(&self, id: Option<&str>) {
        lock(&self.locking).owner = id.map(String::from);
    }
}

impl Service for Fake {
    fn ask(&self, request: Value) -> BoxFuture<'_, Result<Value, String>> {
        let answer = self.run(&request);
        Box::pin(async { answer })
    }
}

async fn ask(service: &Fake, can_control: bool, request: Value) -> Result<Value, String> {
    answer(service, request.to_string().as_bytes(), Greeter { name: "PC", can_control }).await
}

fn changing_requests() -> [Value; 14] {
    [
        json!({ "cmd": "block", "app": FIREFOX, "directions": ["in", "out"], "seconds": null, "replace": false }),
        json!({ "cmd": "unblock", "app": FIREFOX }),
        json!({ "cmd": "limit", "app": FIREFOX, "down": MIB, "up": null, "off": false, "replace": false }),
        json!({ "cmd": "panic" }),
        json!({ "cmd": "computer_limit_set", "down": MIB, "up": null }),
        json!({ "cmd": "auto_rule_save", "rule": night_rule() }),
        json!({ "cmd": "auto_rule_delete", "id": 3 }),
        json!({ "cmd": "countries_set", "enabled": true, "codes": ["CN"], "except_apps": [FIREFOX, GONE] }),
        json!({ "cmd": "ask_set", "mode": "ask" }),
        json!({ "cmd": "ask_answer", "path": NEW, "allow": true, "for": "restart" }),
        json!({ "cmd": "ask_forget", "path": GONE }),
        json!({ "cmd": "vpn_guard_set", "enabled": true, "adapter": "wg0", "programs": [NEW, GONE], "allow_lan": false }),
        json!({ "cmd": "sites_set", "enabled": true, "blocked": ["example.com"], "allowed": [], "lists": ["ads"], "block_encrypted_dns": false }),
        json!({ "cmd": "auto_rule_save", "rule": websites_rule() }),
    ]
}

#[tokio::test]
async fn answers_as_the_protocol_says() {
    let fake = Fake::default();
    let hello = ask(&fake, false, json!({ "cmd": "hello" })).await.unwrap();
    assert_eq!(hello, json!({ "nettle_bridge": 1, "version": env!("CARGO_PKG_VERSION"), "os": "linux", "name": "PC", "can_control": false }));
    let tick = json!({
        "ts": 100, "total_down_bps": 1000, "total_up_bps": 100, "apps": [{ "exe_path": FIREFOX, "name": "firefox", "down_bps": 1000, "up_bps": 100 }],
    });
    for (request, expected) in [
        (json!({ "cmd": "status" }), json!({
            "version": "0.2.0", "uptime_secs": 60, "today_bytes_down": 20, "today_bytes_up": 10, "down_bps": 1000, "up_bps": 100, "blocked_apps": 1, "limited_apps": 0,
        })),
        (json!({ "cmd": "live" }), tick.clone()),
        (json!({ "cmd": "recent" }), json!({ "ticks": [tick, tick] })),
        (json!({ "cmd": "history", "from": 1, "to": 9, "resolution": "auto", "app": FIREFOX }), json!({
            "from": 1, "to": 9, "resolution": "1m", "bucket_secs": 60, "series": [{ "name": "firefox", "exe_path": FIREFOX, "points": [[1, 2, 3]] }],
        })),
        (json!({ "cmd": "usage", "app": null, "days": 7 }), json!({
            "from": 1, "apps": [{ "name": "firefox", "exe_path": FIREFOX, "bytes_down": 7, "bytes_up": 1 }], "by_day": [{ "day": 1, "bytes_down": 7, "bytes_up": 1 }],
        })),
        (json!({ "cmd": "limits" }), json!({ "limits": [{ "app": "steam", "exe_path": STEAM, "download_bps": MIB, "upload_bps": null }], "error": null })),
        (json!({ "cmd": "rules" }), json!({
            "rules": [{ "app_name": "steam", "exe_path": STEAM, "direction": "in", "action": "block", "expires_at": null, "enabled": true }],
        })),
    ] {
        assert_eq!(ask(&fake, false, request).await.unwrap(), expected);
    }
    let limit = ask(&fake, false, json!({ "cmd": "computer_limit" })).await.unwrap();
    assert!(limit["active_download_bps"] == MIB && limit["source"] == "manual" && limit["x"].is_null());
    let rules = ask(&fake, false, json!({ "cmd": "auto_rules" })).await.unwrap();
    assert!(rules["rules"][0]["when"] == night_rule()["when"] && rules["rules"][0]["next_change"] == 9 && rules["rules"][0]["x"].is_null());
    let asked = ask(&fake, false, json!({ "cmd": "ask" })).await.unwrap();
    assert!(asked["mode"] == "ask" && asked["waiting"][0]["path"] == NEW && asked["answers"][0]["allow"] == false && asked["x"].is_null());
    let countries = ask(&fake, false, json!({ "cmd": "countries" })).await.unwrap();
    assert!(countries["codes"] == json!(["RU"]) && countries["x"].is_null());
    let guard = ask(&fake, false, json!({ "cmd": "vpn_guard" })).await.unwrap();
    assert!(guard["adapters"][0]["program"] == NEW && guard["adapters"][0]["x"].is_null() && guard["x"].is_null());
    let sites = ask(&fake, false, json!({ "cmd": "sites" })).await.unwrap();
    assert!(sites["blocked"] == json!(["example.com"]) && sites["lists"][0]["on"] == true && sites["recent"][0]["count"] == 2);
    assert!(sites["x"].is_null() && sites["lists"][0]["file"].is_null());
    let checked = ask(&fake, false, json!({ "cmd": "sites_check", "name": "a.example.com" })).await.unwrap();
    assert_eq!(checked, json!({ "name": "a.example.com", "blocked": true, "reason": "user", "entry": "example.com" }));
    // Nothing that tells who uses this computer.
    for request in [json!({ "cmd": "apps" }), json!({ "cmd": "ask" }), json!({ "cmd": "sites" }), json!({ "cmd": "connections", "app": null, "limit": 200 })] {
        assert!(!ask(&fake, false, request).await.unwrap().to_string().contains("user"));
    }
    *lock(&fake.stopped) = true;
    assert!(ask(&fake, true, json!({ "cmd": "apps" })).await.unwrap_err().contains("service is not running"));
}

#[tokio::test]
async fn other_requests_of_the_service_stay_here() {
    let fake = Fake::default();
    for cmd in [
        "flows", "feed", "ports", "breakdown", "alerts", "plan", "devices", "log", "metrics", "alerts_read", "alerts_mute", "alerts_kind",
        "plan_set", "plan_off", "device_scan", "device_rename", "device_watch", "format", "", "lock_open", "lock_close", "lock_remove", "lock_off",
        "lock_set_passcode", "lock_passcode", "lock_on", "lock_grant",
    ] {
        let request = json!({ "cmd": cmd, "app": null, "days": 1, "by": "user", "limit": 1, "after": null, "on": true, "device": "x", "name": "x", "kind": "x" });
        assert!(ask(&fake, true, request).await.unwrap_err().contains("Unknown request"), "{cmd}");
    }
    for bad in [json!({}), json!([1]), json!({ "cmd": "block" }), json!({ "cmd": "usage", "days": -1 })] {
        assert!(ask(&fake, true, bad).await.unwrap_err().contains("Unknown request"));
    }
    assert!(lock(&fake.asked).is_empty());
}

#[tokio::test]
async fn only_whole_paths_of_known_apps_count() {
    let fake = Fake::default();
    for app in ["firefox", "/usr/lib/firefox", "/USR/lib/firefox/firefox", "/etc/passwd", ""] {
        for mut request in changing_requests().into_iter().take(3).chain([
            json!({ "cmd": "icon" }), json!({ "cmd": "usage", "days": 1 }), json!({ "cmd": "connections", "limit": 1 }),
            json!({ "cmd": "history", "from": 1, "to": 2, "resolution": "auto" }),
        ]) {
            request["app"] = app.into();
            assert!(ask(&fake, true, request).await.unwrap_err().contains("does not know the app"), "{app}");
        }
        let mut rule = night_rule();
        rule["target"]["apps"] = json!([STEAM, app]);
        assert!(ask(&fake, true, json!({ "cmd": "auto_rule_save", "rule": rule })).await.unwrap_err().contains("does not know the app"), "{app}");
        for request in [
            json!({ "cmd": "countries_set", "enabled": true, "codes": ["CN"], "except_apps": [FIREFOX, app] }),
            json!({ "cmd": "ask_answer", "path": app, "allow": true, "for": "always" }),
            json!({ "cmd": "ask_forget", "path": app }),
            json!({ "cmd": "vpn_guard_set", "enabled": true, "adapter": "wg0", "programs": [STEAM, app], "allow_lan": true }),
        ] {
            assert!(ask(&fake, true, request).await.unwrap_err().contains("does not know the app"), "{app}");
        }
    }
    assert!(fake.changes().is_empty());
    // Its rule can still be changed.
    let mut rule = night_rule();
    rule["target"]["apps"] = json!([STEAM, GONE]);
    ask(&fake, true, json!({ "cmd": "auto_rule_save", "rule": rule })).await.unwrap();
    assert_eq!(fake.changes().len(), 1);
    // Known, but this computer has no icon for it.
    assert_eq!(ask(&fake, false, json!({ "cmd": "icon", "app": STEAM })).await.unwrap(), json!({ "png": null }));
}

#[tokio::test]
async fn view_only_changes_nothing() {
    let fake = Fake::default();
    let lock_requests = ["lock_request", "lock_challenge", "signed"].map(|cmd| json!({ "cmd": cmd, "command": "", "nonce": "", "signature": "" }));
    for request in changing_requests().into_iter().chain(lock_requests) {
        assert_eq!(ask(&fake, false, request).await.unwrap_err(), VIEW_ONLY);
    }
    let twice = br#"{"cmd":"status","cmd":"panic"}"#;
    assert!(answer(&fake, twice, Greeter { name: "PC", can_control: false }).await.is_err());
    assert!(lock(&fake.asked).is_empty());
}

#[tokio::test]
async fn passes_changes_on_as_they_came() {
    let fake = Fake::default();
    for request in changing_requests() {
        ask(&fake, true, request).await.unwrap();
    }
    assert_eq!(fake.changes(), changing_requests());
    // Something extra does not get through.
    ask(&fake, true, json!({ "cmd": "unblock", "app": FIREFOX, "more": 1 })).await.unwrap();
    assert_eq!(fake.changes()[14], changing_requests()[1]);
}

#[tokio::test]
async fn everyone_sees_the_lock_and_no_one_changes_a_locked_pc() {
    let fake = Fake::default();
    fake.set_owner(Some("ab"));
    let status = ask(&fake, false, json!({ "cmd": "lock" })).await.unwrap();
    assert_eq!(status, json!({
        "available": true, "locked": true, "open_until": null, "owner": { "id": "ab", "name": "Desk" }, "has_passcode": false, "wait_until": null,
        "admin_account": false,
    }));
    for request in changing_requests() {
        // The other side signs the command when it reads exactly this.
        assert_eq!(ask(&fake, true, request).await.unwrap_err(), "Nettle is locked on this PC.");
    }
    let signed = json!({ "cmd": "signed", "command": "{\"cmd\":\"panic\"}", "nonce": "x", "signature": "y" });
    assert!(ask(&fake, true, signed.clone()).await.is_err());
    // The text of a command goes to the service as it came, with nothing added to the request.
    let mut more = signed.clone();
    more["passcode"] = "secret1".into();
    assert!(ask(&fake, true, more).await.is_err());
    assert_eq!(*lock(&fake.asked).last().unwrap(), signed);
    assert!(fake.changes().is_empty());
}

#[test]
fn knows_what_follows_a_request() {
    let after = |request: Value| after(request.to_string().as_bytes());
    for request in changing_requests() {
        assert_eq!(after(request), After::Refresh);
    }
    assert_eq!(after(json!({ "cmd": "signed", "command": "", "nonce": "", "signature": "" })), After::RefreshLock);
    assert_eq!(after(json!({ "cmd": "lock_request" })), After::AskForLock);
    for cmd in ["lock", "auto_rules", "computer_limit", "countries", "ask", "vpn_guard", "sites", "sites_check"] {
        assert_eq!(after(json!({ "cmd": cmd })), After::Nothing);
    }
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
    assert_eq!((hello.name.as_str(), hello.os, hello.can_control), ("host", Os::Linux, false));
    assert!(viewer.remote.request(&id, &json!({ "cmd": "live" })).await.unwrap()["ts"].is_i64());
    for request in changing_requests() {
        assert_eq!(viewer.remote.request(&id, &request).await.unwrap_err(), other(VIEW_ONLY));
    }
    assert!(host.service.changes().is_empty());

    // The same connection, with another access.
    let controller = host.remote.host_status().controllers.remove(0);
    assert!(controller.connected && controller.last_seen.is_some());
    host.remote.host_set_access(&controller.id, Access::Control).unwrap();
    assert_eq!(viewer.remote.request(&id, &changing_requests()[0]).await.unwrap()["app"], "firefox");
    host.remote.host_set_access(&controller.id, Access::View).unwrap();
    assert_eq!(viewer.remote.request(&id, &changing_requests()[3]).await.unwrap_err(), other(VIEW_ONLY));
    assert_eq!(host.service.changes().len(), 1);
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
    Device { id: id.into(), kind: Kind::Pc, name: "Desk".into(), pc_name: "host".into(), added_at: 0, server: None, addresses: Vec::new(), lock_service: None }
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
    assert!((20_000..32_000).contains(&port));
    let status = host.remote.host_enable(false).await.unwrap();
    assert!(!status.enabled && !status.controllers[0].connected);
    eventually("the end", || matches!(viewer.state(&id), RemoteState::Error { error } if error.message.contains("turned off"))).await;
    assert!(host.remote.net.lock().await.is_none());
    assert!(host.remote.host_start_pairing().is_err());
    viewer.remote.disconnect_all().await;
    assert!(viewer.remote.net.lock().await.is_none());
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
    private::write(&dir.path().join("a").join("remote.json"), b"oops").unwrap();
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
    // Servers need no socket.
    assert!(a.net.lock().await.is_none());
}

/// Plays the app and the service of a Windows PC, as far as the lock and icons matter.
#[derive(Default)]
struct Windows {
    locking: Locking,
    asked_for_lock: bool,
    commands: Vec<Value>,
    icon: Option<Vec<u8>>,
}

const CHROME: &str = r"C:\Program Files\Chrome\chrome.exe";

impl Windows {
    fn answer(&mut self, request: &Value) -> Result<Value, String> {
        match request["cmd"].as_str().unwrap() {
            "hello" => Ok(json!({ "nettle_bridge": 1, "version": "1.2.0", "os": "windows", "name": "office", "can_control": true })),
            "icon" => {
                use base64::prelude::{Engine, BASE64_STANDARD};
                self.icon.as_ref().map(|png| json!({ "png": BASE64_STANDARD.encode(png) })).ok_or_else(|| "Unknown app.".into())
            }
            "lock" => Ok(self.locking.status()),
            "lock_request" => {
                self.asked_for_lock = true;
                Ok(json!({}))
            }
            "lock_challenge" => Ok(self.locking.challenge()),
            "signed" => {
                self.commands.push(self.locking.check(request)?);
                Ok(json!({ "app": "Chrome" }))
            }
            _ if self.locking.owner.is_some() => Err(LOCKED.into()),
            _ => {
                self.commands.push(request.clone());
                Ok(json!({ "app": "Chrome" }))
            }
        }
    }

    async fn serve(this: Arc<Mutex<Self>>, conn: Connection) {
        while let Ok((mut tx, mut rx)) = conn.accept_bi().await {
            let request = serde_json::from_slice(&rx.read_to_end(MAX_REQUEST).await.unwrap()).unwrap();
            let reply = match lock(&this).answer(&request) {
                Ok(ok) => json!({ "ok": ok }),
                Err(error) => json!({ "error": error }),
            };
            tx.write_all(reply.to_string().as_bytes()).await.unwrap();
            tx.finish().unwrap();
        }
    }
}

/// A Windows PC that this one is paired with and connected to.
async fn windows_pc(dir: &Path) -> (Arc<Mutex<Windows>>, Endpoint, Pc, String) {
    let endpoint = Endpoint::builder(presets::Minimal).alpns(vec![REMOTE_ALPN.to_vec()]).relay_mode(RelayMode::Disabled);
    let endpoint = endpoint.clear_ip_transports().bind_addr("127.0.0.1:0").unwrap().bind().await.unwrap();
    let windows = Arc::new(Mutex::new(Windows::default()));
    let (serving, accepting) = (Arc::clone(&windows), endpoint.clone());
    tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            if let Ok(conn) = incoming.await {
                tokio::spawn(Windows::serve(Arc::clone(&serving), conn));
            }
        }
    });
    let viewer = pc(dir, "viewer", Duration::ZERO);
    let id = endpoint.id().to_string();
    let device = Device { addresses: endpoint.bound_sockets(), ..unknown_device(&id) };
    viewer.remote.store.update(|d| { d.devices.push(device); Ok(()) }).unwrap();
    viewer.remote.connect(&id).unwrap();
    eventually("connecting", || matches!(viewer.state(&id), RemoteState::Connected { .. })).await;
    let RemoteState::Connected { hello } = viewer.state(&id) else { panic!() };
    assert_eq!((hello.name.as_str(), hello.os), ("office", Os::Windows));
    (windows, endpoint, viewer, id)
}

#[tokio::test]
async fn manages_a_locked_pc_with_signed_commands() {
    let dir = tempfile::tempdir().unwrap();
    let (windows, _endpoint, viewer, id) = windows_pc(dir.path()).await;
    let us = viewer.remote.store.secret_key().unwrap().public().to_string();
    let block = json!({ "cmd": "block", "app": CHROME, "directions": ["in", "out"], "seconds": null });

    viewer.remote.lock_request(&id).await.unwrap();
    assert!(lock(&windows).asked_for_lock);
    assert_eq!(viewer.remote.lock_status(&id).await.unwrap()["mine"], false);

    lock(&windows).locking.owner = Some(us.clone());
    assert_eq!(viewer.remote.lock_status(&id).await.unwrap()["mine"], true);
    viewer.remote.request(&id, &block).await.unwrap();
    assert_eq!(lock(&windows).commands.pop().unwrap(), block);
    // The longest list of websites still fits, also as text inside a signed command.
    let names = |start: usize| (start..start + 500).map(|n| format!("{n:063}.{0}.{0}.{1}.com", "a".repeat(63), "b".repeat(57))).collect::<Vec<_>>();
    let sites = json!({ "cmd": "sites_set", "enabled": true, "blocked": names(0), "allowed": names(500), "lists": [], "block_encrypted_dns": false });
    assert!(sites.to_string().len() > 250_000);
    viewer.remote.request(&id, &sites).await.unwrap();
    assert_eq!(lock(&windows).commands.pop().unwrap(), sites);

    assert!(viewer.remote.lock_passcode(&id, Some("short")).await.unwrap_err().message.contains("at least 6"));
    viewer.remote.lock_passcode(&id, Some("secret1")).await.unwrap();
    assert_eq!(lock(&windows).locking.passcode.as_deref(), Some("secret1"));
    assert!(!lock(&windows).commands.pop().unwrap().to_string().contains("secret1"));
    viewer.remote.lock_passcode(&id, None).await.unwrap();
    assert!(lock(&windows).locking.passcode.is_none());

    // Something else answers in the name of the service: nothing is sent to it, above all no passcode.
    let before = lock(&windows).commands.len();
    lock(&windows).locking.seed = [9; 32];
    assert!(viewer.remote.lock_passcode(&id, Some("secret2")).await.unwrap_err().message.contains("could not be trusted"));
    assert!(viewer.remote.request(&id, &block).await.is_err());
    assert_eq!(lock(&windows).commands.len(), before);
    lock(&windows).locking.seed = [0; 32];

    viewer.remote.lock_off(&id).await.unwrap();
    assert!(lock(&windows).locking.owner.is_none());
}

#[tokio::test]
async fn a_linux_pc_is_locked_and_managed_from_another_one() {
    let dir = tempfile::tempdir().unwrap();
    let (host, viewer, id) = connected(dir.path(), Access::Control).await;
    let us = viewer.remote.store.secret_key().unwrap().public().to_string();
    let block = &changing_requests()[0];
    let count = |event: &str| lock(&host.events).iter().filter(|e| e.0 == event).count();

    // The other user sees who asks. Nothing is locked before an administrator agreed.
    viewer.remote.lock_request(&id).await.unwrap();
    eventually("the question", || host.remote.host_status().lock_request.is_some()).await;
    assert!(lock(&host.events).iter().any(|e| e.0 == "nettle:remote-host" && e.1["lock_request"] == json!({ "id": us, "name": "viewer" })));
    assert!(host.remote.host_take_lock_request("another").is_none());
    assert_eq!(host.remote.host_take_lock_request(&us).unwrap().name, "viewer");
    assert!(host.remote.host_status().lock_request.is_none());
    assert_eq!(viewer.remote.lock_status(&id).await.unwrap()["mine"], false);
    host.remote.host_check_lock(None).await.unwrap();

    host.service.set_owner(Some(&us));
    let status = viewer.remote.lock_status(&id).await.unwrap();
    assert!(status["mine"] == true && status["available"] == true && status["admin_account"].is_boolean() && status["uid"].is_null());
    viewer.remote.request(&id, block).await.unwrap();
    assert_eq!(host.service.changes(), std::slice::from_ref(block));
    assert!(count("nettle:lock-changed") == 1 && count("nettle:firewall-changed") >= 1);

    viewer.remote.lock_passcode(&id, Some("secret1")).await.unwrap();
    assert_eq!(lock(&host.service.locking).passcode.as_deref(), Some("secret1"));
    assert!(!json!(*lock(&host.service.asked)).to_string().contains("secret1"));

    // The buttons that would let go of the managing PC do not work. Those for other PCs do.
    for refused in [host.remote.host_check_lock(None).await, host.remote.host_check_lock(Some(&us)).await] {
        assert_eq!(refused.unwrap_err().message, LOCKED);
    }
    assert_eq!(count("nettle:locked"), 2);
    host.remote.host_check_lock(Some("another")).await.unwrap();

    // A PC that may only look manages nothing any more, and one that is forgotten does not ask any more.
    host.remote.host_set_access(&us, Access::View).unwrap();
    assert_eq!(viewer.remote.lock_off(&id).await.unwrap_err(), other(VIEW_ONLY));
    host.remote.host_set_access(&us, Access::Control).unwrap();
    viewer.remote.lock_off(&id).await.unwrap();
    assert!(lock(&host.service.locking).owner.is_none());
    host.remote.host_check_lock(None).await.unwrap();
    viewer.remote.lock_request(&id).await.unwrap();
    eventually("the question", || host.remote.host_status().lock_request.is_some()).await;
    assert!(host.remote.host_forget(&us).unwrap().lock_request.is_none());
}

#[tokio::test]
async fn changes_nothing_on_a_pc_that_another_one_manages() {
    let dir = tempfile::tempdir().unwrap();
    let (windows, _endpoint, viewer, id) = windows_pc(dir.path()).await;
    lock(&windows).locking.owner = Some("ab".repeat(32));
    assert_eq!(viewer.remote.lock_status(&id).await.unwrap()["mine"], false);
    for request in changing_requests() {
        assert!(viewer.remote.request(&id, &request).await.unwrap_err().message.contains("Only Desk"));
    }
    assert!(viewer.remote.lock_off(&id).await.is_err() && viewer.remote.lock_passcode(&id, None).await.is_err());
    assert!(lock(&windows).commands.is_empty());
}

#[tokio::test]
async fn an_icon_is_sent_once_and_kept_until_the_pc_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (windows, _endpoint, viewer, id) = windows_pc(dir.path()).await;
    assert!(viewer.remote.icon(&id, CHROME).await.is_err());
    lock(&windows).icon = Some(include_bytes!("../../icons/32x32.png").to_vec());
    let first = viewer.remote.icon(&id, CHROME).await.unwrap();
    assert!(first["png"].as_str().is_some_and(|p| p.starts_with("iVBOR")));
    // Now it comes from the disk.
    lock(&windows).icon = None;
    assert_eq!(viewer.remote.icon(&id, CHROME).await.unwrap(), first);
    let folder = dir.path().join("viewer").join("remote-icons");
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
    viewer.remote.remove(&id).await.unwrap();
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
}
