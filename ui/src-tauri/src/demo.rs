// SPDX-License-Identifier: GPL-3.0-or-later

//! Development-only fake data generator activated by `NETTLE_UI_DEMO=1` in debug builds.

use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::service_client::{
    AlertRow, AlertSettings, AlertsResponse, AppAlertPrefRow, AppDomainRow, AppSummary,
    AppUsageSeries, AwaySummary, AwayTopApp, ConnectionRow, EnrichmentStatus, FirewallStatus,
    FwLogRow, FwRuleRow, GeoIpStatus, GroupRow, LiveAppRate, LiveTick, ServiceStatus, UsagePoint,
    UsageResponse,
};

pub fn is_demo_mode() -> bool {
    cfg!(debug_assertions) && std::env::var_os("NETTLE_UI_DEMO").is_some_and(|v| v == "1")
}

struct DemoApp {
    id: i64,
    name: &'static str,
    exe_path: &'static str,
    base_down: u64,
    base_up: u64,
}

const DEMO_APPS: [DemoApp; 5] = [
    DemoApp {
        id: 1,
        name: "Mozilla Firefox",
        exe_path: r"C:\Program Files\Mozilla Firefox\firefox.exe",
        base_down: 1_850_000,
        base_up: 140_000,
    },
    DemoApp {
        id: 2,
        name: "Spotify",
        exe_path: r"C:\Users\Demo\AppData\Roaming\Spotify\Spotify.exe",
        base_down: 420_000,
        base_up: 35_000,
    },
    DemoApp {
        id: 3,
        name: "Docker Desktop",
        exe_path: r"C:\Program Files\Docker\Docker\Docker Desktop.exe",
        base_down: 310_000,
        base_up: 95_000,
    },
    DemoApp {
        id: 4,
        name: "Slack",
        exe_path: r"C:\Users\Demo\AppData\Local\slack\slack.exe",
        base_down: 95_000,
        base_up: 28_000,
    },
    DemoApp {
        id: 5,
        name: "Visual Studio Code",
        exe_path: r"C:\Users\Demo\AppData\Local\Programs\Microsoft VS Code\Code.exe",
        base_down: 64_000,
        base_up: 18_000,
    },
];

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_796_100_000)
}

pub fn demo_status() -> ServiceStatus {
    ServiceStatus {
        version: "0.1.0-demo".to_string(),
        uptime_secs: 4_320,
        capture_running: true,
        dropped_events: 0,
        db_size_bytes: 1_245_184,
    }
}

pub fn demo_apps() -> Vec<AppSummary> {
    DEMO_APPS
        .iter()
        .map(|app| AppSummary {
            app_id: app.id,
            name: app.name.to_string(),
            exe_path: app.exe_path.to_string(),
            today_bytes_down: app.base_down * 180,
            today_bytes_up: app.base_up * 180,
            down_bps: app.base_down,
            up_bps: app.base_up,
        })
        .collect()
}

pub fn demo_tick(step: u64) -> LiveTick {
    let ts = now_secs();
    let mut total_down = 0u64;
    let mut total_up = 0u64;
    let mut apps = Vec::with_capacity(DEMO_APPS.len());

    for (idx, app) in DEMO_APPS.iter().enumerate() {
        let wave = ((step as f64 * 0.45 + idx as f64 * 1.3).sin() + 1.2) * 0.65;
        let down = (app.base_down as f64 * wave) as u64;
        let up = (app.base_up as f64 * wave) as u64;
        total_down += down;
        total_up += up;
        apps.push(LiveAppRate {
            exe_path: app.exe_path.to_string(),
            name: app.name.to_string(),
            down_bps: down,
            up_bps: up,
        });
    }

    LiveTick {
        ts,
        total_down_bps: total_down,
        total_up_bps: total_up,
        dropped_events: 0,
        apps,
    }
}

pub fn demo_usage(from: i64, to: i64, resolution: Option<String>, app_id: Option<i64>) -> UsageResponse {
    let span = (to - from).max(60);
    let res = resolution.unwrap_or_else(|| {
        if span <= 3 * 3600 {
            "1m".to_string()
        } else if span <= 14 * 86400 {
            "1h".to_string()
        } else {
            "1d".to_string()
        }
    });

    let step = match res.as_str() {
        "1d" => 86400,
        "1h" => 3600,
        _ => 60,
    };

    let series = DEMO_APPS
        .iter()
        .filter(|a| app_id.is_none_or(|id| id == a.id))
        .map(|app| {
            let mut points = Vec::new();
            let mut t = (from / step) * step;
            let mut i = 0usize;
            while t <= to && points.len() < 400 {
                let factor = ((i as f64 * 0.35 + app.id as f64).sin() + 1.4) * 0.5;
                points.push(UsagePoint {
                    ts: t,
                    bytes_down: ((app.base_down * step as u64 / 4) as f64 * factor) as u64,
                    bytes_up: ((app.base_up * step as u64 / 4) as f64 * factor) as u64,
                });
                t += step;
                i += 1;
            }
            AppUsageSeries {
                app_id: app.id,
                name: app.name.to_string(),
                exe_path: app.exe_path.to_string(),
                points,
            }
        })
        .collect();

    UsageResponse {
        resolution: res,
        from,
        to,
        series,
    }
}

pub fn demo_connections(app_id: Option<i64>) -> Vec<ConnectionRow> {
    let ts = now_secs();
    let day_ts = (ts / 86400) * 86400;
    let endpoints = [
        (1, "out", "tcp", "104.16.132.229", 443, 8_420_000, 320_000, Some("cdn.cloudflare.net"), Some("dns-query"), false, Some("US"), Some(13335), Some("Cloudflare, Inc."), Some("https"), true),
        (1, "out", "udp", "172.217.16.206", 443, 3_150_000, 410_000, Some("www.google.com"), Some("dns-query"), false, Some("US"), Some(15169), Some("Google LLC"), Some("https"), true),
        (2, "out", "tcp", "35.186.224.25", 4070, 5_210_000, 180_000, Some("ap-gew1.spotify.com"), Some("reverse-dns"), true, Some("DE"), Some(15169), Some("Google Cloud"), None, false),
        (3, "out", "tcp", "52.22.14.91", 443, 2_890_000, 640_000, Some("registry-1.docker.io"), Some("dns-query"), false, Some("US"), Some(14618), Some("Amazon.com, Inc."), Some("https"), true),
        (4, "out", "tcp", "54.192.151.12", 443, 980_000, 210_000, Some("slack.com"), Some("dns-query"), false, Some("US"), Some(16509), Some("Amazon CloudFront"), Some("https"), true),
        (5, "out", "tcp", "140.82.121.4", 443, 740_000, 115_000, Some("github.com"), Some("dns-query"), false, Some("GB"), Some(36459), Some("GitHub, Inc."), Some("https"), true),
    ];

    endpoints
        .iter()
        .enumerate()
        .filter(|(_, (aid, ..))| app_id.is_none_or(|id| id == *aid))
        .map(
            |(idx, (aid, dir, proto, addr, port, down, up, dom, src, hint, cc, asn, org, svc, enc))| {
                ConnectionRow {
                    id: (idx + 1) as i64,
                    app_id: *aid,
                    day_ts,
                    direction: (*dir).to_string(),
                    proto: (*proto).to_string(),
                    remote_addr: (*addr).to_string(),
                    remote_port: *port,
                    first_seen: ts - 1800,
                    last_seen: ts - (idx as i64 * 12),
                    bytes_down: *down,
                    bytes_up: *up,
                    domain: dom.map(str::to_string),
                    domain_source: src.map(str::to_string),
                    domain_is_hint: *hint,
                    country_code: cc.map(str::to_string),
                    asn: *asn,
                    asn_org: org.map(str::to_string),
                    service: svc.map(str::to_string),
                    likely_encrypted: *enc,
                }
            },
        )
        .collect()
}

pub fn demo_app_domains(app_id: i64) -> Vec<AppDomainRow> {
    demo_connections(Some(app_id))
        .into_iter()
        .filter_map(|c| {
            let domain = c.domain?;
            Some(AppDomainRow {
                domain,
                domain_source: c.domain_source.unwrap_or_else(|| "dns-query".to_string()),
                country_code: c.country_code,
                first_seen: c.first_seen,
                last_seen: c.last_seen,
                bytes_down: c.bytes_down,
                bytes_up: c.bytes_up,
            })
        })
        .collect()
}

pub fn demo_groups(by: &str) -> Vec<GroupRow> {
    match by {
        "country" => vec![
            GroupRow {
                key: "US".to_string(),
                label: "US".to_string(),
                country_code: Some("US".to_string()),
                bytes_down: 15_440_000,
                bytes_up: 1_580_000,
                connection_count: 4,
            },
            GroupRow {
                key: "DE".to_string(),
                label: "DE".to_string(),
                country_code: Some("DE".to_string()),
                bytes_down: 5_210_000,
                bytes_up: 180_000,
                connection_count: 1,
            },
            GroupRow {
                key: "GB".to_string(),
                label: "GB".to_string(),
                country_code: Some("GB".to_string()),
                bytes_down: 740_000,
                bytes_up: 115_000,
                connection_count: 1,
            },
        ],
        "asn" => vec![
            GroupRow {
                key: "13335".to_string(),
                label: "Cloudflare, Inc.".to_string(),
                country_code: Some("US".to_string()),
                bytes_down: 8_420_000,
                bytes_up: 320_000,
                connection_count: 1,
            },
            GroupRow {
                key: "15169".to_string(),
                label: "Google LLC".to_string(),
                country_code: Some("US".to_string()),
                bytes_down: 8_360_000,
                bytes_up: 590_000,
                connection_count: 2,
            },
        ],
        "port" => vec![
            GroupRow {
                key: "443".to_string(),
                label: "443 (https)".to_string(),
                country_code: None,
                bytes_down: 16_180_000,
                bytes_up: 1_695_000,
                connection_count: 5,
            },
            GroupRow {
                key: "4070".to_string(),
                label: "4070".to_string(),
                country_code: None,
                bytes_down: 5_210_000,
                bytes_up: 180_000,
                connection_count: 1,
            },
        ],
        "protocol" => vec![
            GroupRow {
                key: "tcp".to_string(),
                label: "TCP".to_string(),
                country_code: None,
                bytes_down: 18_240_000,
                bytes_up: 1_465_000,
                connection_count: 5,
            },
            GroupRow {
                key: "udp".to_string(),
                label: "UDP".to_string(),
                country_code: None,
                bytes_down: 3_150_000,
                bytes_up: 410_000,
                connection_count: 1,
            },
        ],
        _ => vec![GroupRow {
            key: "cdn.cloudflare.net".to_string(),
            label: "cdn.cloudflare.net".to_string(),
            country_code: Some("US".to_string()),
            bytes_down: 8_420_000,
            bytes_up: 320_000,
            connection_count: 1,
        }],
    }
}

pub fn demo_enrichment_status() -> EnrichmentStatus {
    EnrichmentStatus {
        geoip: GeoIpStatus {
            city_db_date: Some(now_secs() as u64 - 86400),
            asn_db_date: Some(now_secs() as u64 - 86400),
            source: "DB-IP Lite (CC BY 4.0) — https://db-ip.com".to_string(),
        },
        rdns_queue_depth: 0,
        rdns_cache_size: 42,
        dns_cache_size: 128,
        dropped_lookups: 0,
    }
}

fn demo_alerts_store() -> &'static Mutex<Vec<AlertRow>> {
    static STORE: OnceLock<Mutex<Vec<AlertRow>>> = OnceLock::new();
    STORE.get_or_init(|| {
        let now = now_secs();
        Mutex::new(vec![
            AlertRow {
                id: 1,
                kind: "spike".to_string(),
                severity: "high".to_string(),
                app_id: Some(3),
                app_name: Some("Docker Desktop".to_string()),
                exe_path: Some(r"C:\Program Files\Docker\Docker\Docker Desktop.exe".to_string()),
                title: "Docker Desktop upload spike (84.2 MB)".to_string(),
                body: "Docker Desktop transferred 84.2 MB upload in the last 10 minutes (typical 95th percentile: 6.4 MB).".to_string(),
                data_json: serde_json::json!({
                    "exe_path": r"C:\Program Files\Docker\Docker\Docker Desktop.exe",
                    "direction": "up",
                    "bytes_10m": 88_290_099u64,
                    "p95_10m": 6_710_886u64,
                    "floor_bytes": 52_428_800u64,
                    "multiplier": 5.0,
                    "peak_at": now - 900,
                }).to_string(),
                dedupe_key: "spike:3:up:demo".to_string(),
                created_at: now - 900,
                read_at: None,
                dismissed_at: None,
            },
            AlertRow {
                id: 2,
                kind: "first-app".to_string(),
                severity: "warning".to_string(),
                app_id: Some(5),
                app_name: Some("Visual Studio Code".to_string()),
                exe_path: Some(r"C:\Users\Demo\AppData\Local\Programs\Microsoft VS Code\Code.exe".to_string()),
                title: "First network activity: Visual Studio Code".to_string(),
                body: "Visual Studio Code sent 148 KB and received 1.4 MB on its first observed activity. First destinations: update.code.visualstudio.com (US), marketplace.visualstudio.com (US).".to_string(),
                data_json: serde_json::json!({
                    "exe_path": r"C:\Users\Demo\AppData\Local\Programs\Microsoft VS Code\Code.exe",
                    "sha256": "9c2e8a4f1b7d3c6e2f5a8b0c1d4e7f9a2b5c8d1e4f7a0b3c6d9e2f5a8b1c4d7e",
                    "bytes_down": 1_468_006u64,
                    "bytes_up": 151_552u64,
                    "hosts": [
                        { "host": "update.code.visualstudio.com", "country_code": "US", "bytes": 1_100_000u64 },
                        { "host": "marketplace.visualstudio.com", "country_code": "US", "bytes": 519_558u64 }
                    ]
                }).to_string(),
                dedupe_key: "first-app:5".to_string(),
                created_at: now - 3_600,
                read_at: None,
                dismissed_at: None,
            },
            AlertRow {
                id: 3,
                kind: "new-hosts".to_string(),
                severity: "info".to_string(),
                app_id: Some(1),
                app_name: Some("Mozilla Firefox".to_string()),
                exe_path: Some(r"C:\Program Files\Mozilla Firefox\firefox.exe".to_string()),
                title: "Mozilla Firefox contacted 3 new hosts today".to_string(),
                body: "Mozilla Firefox contacted 3 new destination(s) not seen in the last 30 days: docs.rs, crates.io, static.crates.io.".to_string(),
                data_json: serde_json::json!({
                    "exe_path": r"C:\Program Files\Mozilla Firefox\firefox.exe",
                    "domains": ["docs.rs", "crates.io", "static.crates.io"]
                }).to_string(),
                dedupe_key: "new-hosts:1:demo".to_string(),
                created_at: now - 14_400,
                read_at: Some(now - 10_000),
                dismissed_at: None,
            },
        ])
    })
}

fn demo_alert_settings_store() -> &'static Mutex<AlertSettings> {
    static SETTINGS: OnceLock<Mutex<AlertSettings>> = OnceLock::new();
    SETTINGS.get_or_init(|| Mutex::new(AlertSettings::default()))
}

fn demo_muted_store() -> &'static Mutex<Vec<i64>> {
    static MUTED: OnceLock<Mutex<Vec<i64>>> = OnceLock::new();
    MUTED.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn demo_alerts(unread: bool, kind: Option<&str>) -> AlertsResponse {
    let now = now_secs();
    let store = demo_alerts_store().lock().unwrap();
    let unread_count = store
        .iter()
        .filter(|a| a.dismissed_at.is_none() && a.read_at.is_none())
        .count();
    let alerts = store
        .iter()
        .filter(|a| a.dismissed_at.is_none())
        .filter(|a| !unread || a.read_at.is_none())
        .filter(|a| kind.is_none_or(|k| k.is_empty() || a.kind == k))
        .cloned()
        .collect();
    let baseline_started_at = now - 2 * 86_400;
    AlertsResponse {
        alerts,
        unread_count,
        baseline_started_at,
        baseline_ends_at: baseline_started_at + 7 * 86_400,
    }
}

pub fn demo_mark_read(id: i64) {
    let now = now_secs();
    if let Some(a) = demo_alerts_store().lock().unwrap().iter_mut().find(|a| a.id == id) {
        a.read_at.get_or_insert(now);
    }
}

pub fn demo_dismiss_alert(id: i64) {
    let now = now_secs();
    if let Some(a) = demo_alerts_store().lock().unwrap().iter_mut().find(|a| a.id == id) {
        a.dismissed_at.get_or_insert(now);
        a.read_at.get_or_insert(now);
    }
}

pub fn demo_set_muted(app_id: i64, muted: bool) {
    let mut store = demo_muted_store().lock().unwrap();
    store.retain(|&id| id != app_id);
    if muted {
        store.push(app_id);
    }
}

pub fn demo_muted_apps() -> Vec<AppAlertPrefRow> {
    let now = now_secs();
    let store = demo_muted_store().lock().unwrap();
    store
        .iter()
        .filter_map(|&id| {
            DEMO_APPS.iter().find(|a| a.id == id).map(|a| AppAlertPrefRow {
                app_id: a.id,
                app_name: a.name.to_string(),
                exe_path: a.exe_path.to_string(),
                muted: true,
                updated_at: now,
            })
        })
        .collect()
}

pub fn demo_alert_settings() -> AlertSettings {
    demo_alert_settings_store().lock().unwrap().clone()
}

pub fn demo_save_alert_settings(s: AlertSettings) {
    *demo_alert_settings_store().lock().unwrap() = s;
}

fn demo_data_plan_store() -> &'static Mutex<crate::service_client::DataPlanConfig> {
    static STORE: OnceLock<Mutex<crate::service_client::DataPlanConfig>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(crate::service_client::DataPlanConfig::default()))
}

pub fn demo_data_plan() -> crate::service_client::DataPlanStatus {
    let cfg = demo_data_plan_store().lock().unwrap().clone();
    let now = now_secs();
    let used = 42_500_000_000u64.saturating_add(cfg.offset_bytes);
    let rem = cfg.limit_bytes.saturating_sub(used);
    let over = used.saturating_sub(cfg.limit_bytes);
    let pct = if cfg.limit_bytes > 0 {
        (used as f64 / cfg.limit_bytes as f64) * 100.0
    } else {
        0.0
    };
    crate::service_client::DataPlanStatus {
        config: cfg,
        cycle_start_ts: now - 10 * 86400,
        cycle_end_ts: Some(now + 20 * 86400),
        bytes_down: 38_000_000_000,
        bytes_up: 4_500_000_000,
        used_bytes: used,
        remaining_bytes: rem,
        overage_bytes: over,
        used_pct: pct,
    }
}

pub fn demo_save_data_plan(
    cfg: crate::service_client::DataPlanConfig,
) -> crate::service_client::DataPlanStatus {
    *demo_data_plan_store().lock().unwrap() = cfg;
    demo_data_plan()
}

pub fn demo_reset_data_plan() -> crate::service_client::DataPlanStatus {
    let mut g = demo_data_plan_store().lock().unwrap();
    g.custom_start_ts = now_secs();
    g.offset_bytes = 0;
    drop(g);
    demo_data_plan()
}

pub fn demo_away_summary() -> AwaySummary {
    let now = now_secs();
    AwaySummary {
        since_ts: now - 5 * 3600,
        until_ts: now,
        total_down: 1_280_000_000,
        total_up: 142_000_000,
        top_apps: vec![
            AwayTopApp {
                app_id: 1,
                name: "Mozilla Firefox".to_string(),
                bytes_down: 740_000_000,
                bytes_up: 42_000_000,
            },
            AwayTopApp {
                app_id: 3,
                name: "Docker Desktop".to_string(),
                bytes_down: 340_000_000,
                bytes_up: 88_000_000,
            },
            AwayTopApp {
                app_id: 2,
                name: "Spotify".to_string(),
                bytes_down: 200_000_000,
                bytes_up: 12_000_000,
            },
        ],
        new_apps_count: 1,
        alerts_info: 1,
        alerts_warning: 1,
        alerts_high: 1,
    }
}

fn demo_fw_rules_store() -> &'static Mutex<Vec<FwRuleRow>> {
    static RULES: OnceLock<Mutex<Vec<FwRuleRow>>> = OnceLock::new();
    RULES.get_or_init(|| {
        let now = now_secs();
        Mutex::new(vec![FwRuleRow {
            id: 1,
            app_id: 4,
            app_name: "Slack".to_string(),
            exe_path: r"C:\Users\Demo\AppData\Local\slack\slack.exe".to_string(),
            direction: "out".to_string(),
            action: "block".to_string(),
            profiles: 2_147_483_647,
            created_at: now - 1800,
            expires_at: Some(now + 1800),
            source: "user".to_string(),
            win_rule_name: "Nettle: Slack out block #1".to_string(),
            enabled: true,
            exe_missing: false,
        }])
    })
}

pub fn demo_firewall_status() -> FirewallStatus {
    FirewallStatus {
        backend_ok: true,
        active_profile_enabled: true,
        domain_enabled: true,
        private_enabled: true,
        public_enabled: true,
        gp_override: false,
        third_party_firewalls: Vec::new(),
        drift: Vec::new(),
        last_error: None,
        lockdown_active: false,
    }
}

pub fn demo_firewall_rules() -> Vec<FwRuleRow> {
    demo_fw_rules_store().lock().unwrap().clone()
}

pub fn demo_create_firewall_rule(app_id: i64, direction: &str, action: &str) -> FwRuleRow {
    let now = now_secs();
    let app = DEMO_APPS.iter().find(|a| a.id == app_id);
    let name = app.map(|a| a.name).unwrap_or("App").to_string();
    let exe_path = app
        .map(|a| a.exe_path)
        .unwrap_or(r"C:\Program Files\App\app.exe")
        .to_string();
    let mut store = demo_fw_rules_store().lock().unwrap();
    if let Some(existing) = store
        .iter_mut()
        .find(|r| r.app_id == app_id && r.direction == direction && r.action == action)
    {
        existing.enabled = true;
        return existing.clone();
    }
    let id = store.iter().map(|r| r.id).max().unwrap_or(0) + 1;
    let row = FwRuleRow {
        id,
        app_id,
        app_name: name.clone(),
        exe_path,
        direction: direction.to_string(),
        action: action.to_string(),
        profiles: 2_147_483_647,
        created_at: now,
        expires_at: None,
        source: "user".to_string(),
        win_rule_name: format!("Nettle: {name} {direction} {action} #{id}"),
        enabled: true,
        exe_missing: false,
    };
    store.push(row.clone());
    row
}

pub fn demo_set_rule_enabled(id: i64, enabled: bool) -> FwRuleRow {
    let mut store = demo_fw_rules_store().lock().unwrap();
    if let Some(r) = store.iter_mut().find(|r| r.id == id) {
        r.enabled = enabled;
        return r.clone();
    }
    store[0].clone()
}

pub fn demo_delete_rule(id: i64) {
    demo_fw_rules_store().lock().unwrap().retain(|r| r.id != id);
}

pub fn demo_panic_firewall() -> usize {
    let mut store = demo_fw_rules_store().lock().unwrap();
    let n = store.len();
    store.clear();
    n
}

pub fn demo_firewall_log() -> Vec<FwLogRow> {
    let now = now_secs();
    vec![FwLogRow {
        id: 1,
        ts: now - 1800,
        action: "create".to_string(),
        rule_id: Some(1),
        detail: r"Slack (C:\Users\Demo\AppData\Local\slack\slack.exe) created out block rule"
            .to_string(),
        actor: "ui".to_string(),
    }]
}

/// Ids of the presets switched on in demo mode.
fn demo_presets_on() -> &'static Mutex<Vec<String>> {
    static ON: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    ON.get_or_init(Default::default)
}

pub fn demo_firewall_presets() -> serde_json::Value {
    let on = demo_presets_on().lock().unwrap();
    [("windows-tools", &["mshta.exe", "certutil.exe", "bitsadmin.exe"][..]), ("script-hosts", &["wscript.exe"][..])]
        .iter()
        .map(|(id, names)| {
            let active = on.iter().any(|x| x == id);
            let programs: Vec<_> = names.iter().map(|name| serde_json::json!({
                "path": format!(r"C:\Windows\System32\{name}"),
                "status": if active { "blocked" } else { "open" },
            })).collect();
            serde_json::json!({ "id": id, "state": if active { "on" } else { "off" }, "programs": programs })
        })
        .collect()
}

pub fn demo_set_preset(id: &str, enabled: bool) {
    let mut on = demo_presets_on().lock().unwrap();
    on.retain(|x| x != id);
    if enabled {
        on.push(id.to_string());
    }
}

fn demo_list(id: &str, name: &str, author: &str, domains: u64) -> serde_json::Value {
    let url = if author == "HaGeZi" { "https://github.com/hagezi/dns-blocklists" } else { "https://github.com/AdguardTeam/AdGuardSDNSFilter" };
    let on = id == "ads";
    serde_json::json!({ "id": id, "name": name, "author": author, "url": url, "licence": "GPL-3.0", "on": on, "state": if on { "ready" } else { "off" },
        "domains": domains, "skipped": 0, "updated": now_secs() - 50_000, "error": null })
}

fn demo_protection_store() -> std::sync::MutexGuard<'static, serde_json::Value> {
    static STORE: OnceLock<Mutex<serde_json::Value>> = OnceLock::new();
    let store = STORE.get_or_init(|| {
        let now = now_secs();
        let vpn = r"C:\Program Files\Example VPN\vpn.exe";
        Mutex::new(serde_json::json!({
            "countries": { "enabled": true, "codes": ["CN", "KP", "RU"], "except_apps": [], "available": true, "error": null, "data_date": now - 864_000, "ranges": 9120,
                "blocked_today": [{ "code": "RU", "count": 214, "last_app": "firefox.exe", "last_time": now - 400 }] },
            "ask": { "mode": "ask", "available": true, "error": null,
                "waiting": [{ "id": 1, "path": r"C:\Program Files\Example Notes\notes.exe", "name": "Example Notes", "publisher": "Example Software Ltd", "remote_ip": "203.0.113.9",
                    "host": "sync.notes.example.com", "country": "DE", "port": 443, "protocol": "tcp", "first": now - 90, "last": now - 20, "tries": 3 }],
                "answers": demo_apps().iter().map(|a| serde_json::json!({
                    "path": a.exe_path, "name": a.name, "allow": true, "until_restart": false, "time": now - 90_000, "known_before": true,
                })).collect::<Vec<_>>() },
            "vpn-guard": { "enabled": false, "adapter": "{demo}", "adapter_name": "Example VPN", "programs": [vpn], "allow_lan": true, "available": true, "error": null,
                "adapter_up": true, "blocking": false, "adapters": [
                    { "id": "{demo}", "name": "Example VPN", "up": true, "likely_vpn": true, "program": vpn },
                    { "id": "{lan}", "name": "Ethernet", "up": true, "likely_vpn": false, "program": null },
                ] },
            "sites": { "enabled": true, "blocked": ["tiktok.com"], "allowed": ["news.example.org"], "block_encrypted_dns": false, "available": true, "error": null, "note": null,
                "lists": [
                    demo_list("ads", "Ads and trackers", "HaGeZi", 100_899),
                    demo_list("ads-strict", "Ads and trackers, strict (may break some pages)", "HaGeZi", 239_274),
                    demo_list("malware", "Malware and scams", "HaGeZi", 263_991),
                    demo_list("adguard", "Ads and trackers, by AdGuard", "AdGuard", 148_210),
                ],
                "scheduled": [], "blocked_today": 412, "recent": [
                    { "name": "metrics.ads.example", "count": 212, "reason": "list", "entry": "ads", "last": now - 30 },
                    { "name": "www.tiktok.com", "count": 7, "reason": "user", "entry": "tiktok.com", "last": now - 200 },
                ] },
        }))
    });
    store.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn demo_protection(part: &str) -> serde_json::Value {
    demo_protection_store()[part].clone()
}

pub fn demo_set_protection(part: &str, body: serde_json::Value) -> serde_json::Value {
    let state = &mut demo_protection_store()[part];
    for (key, value) in body.as_object().into_iter().flatten() {
        // Block lists are chosen by their ids.
        if let ("lists", Some(ids), Some(lists)) = (key.as_str(), value.as_array(), state["lists"].as_array_mut()) {
            for list in lists {
                let on = ids.contains(&list["id"]);
                list["on"] = on.into();
                list["state"] = if on { "ready" } else { "off" }.into();
            }
            continue;
        }
        state[key] = value.clone();
    }
    state.clone()
}

pub fn demo_check_site(name: &str) -> serde_json::Value {
    let sites = demo_protection("sites");
    let entry = |side: &str| {
        let own = sites[side].as_array()?.iter().filter_map(|e| e.as_str());
        own.filter(|e| name == *e || name.strip_suffix(e).is_some_and(|front| front.ends_with('.'))).max_by_key(|e| e.len()).map(str::to_owned)
    };
    let (blocked, allowed) = (entry("blocked"), entry("allowed"));
    let blocked = blocked.filter(|b| sites["enabled"] == true && allowed.is_none_or(|a| b.len() > a.len()));
    serde_json::json!({ "name": name, "blocked": blocked.is_some(), "reason": blocked.as_ref().map(|_| "user"), "entry": blocked })
}

pub fn demo_ask_action(action: &str, body: serde_json::Value) -> serde_json::Value {
    let ask = &mut demo_protection_store()["ask"];
    let mut found = None;
    for list in ["waiting", "answers"] {
        if let Some(rows) = ask[list].as_array_mut() {
            rows.retain(|row| {
                let is_it = row["path"] == body["path"];
                if is_it { found.get_or_insert(row["name"].clone()); }
                !is_it
            });
        }
    }
    if let (Some(name), "answer", Some(answers)) = (found, action, ask["answers"].as_array_mut()) {
        answers.insert(0, serde_json::json!({
            "path": body["path"], "name": name, "allow": body["allow"], "until_restart": body["for"] == "restart", "time": now_secs(), "known_before": false,
        }));
    }
    ask.clone()
}

pub fn demo_policy_check() -> serde_json::Value {
    serde_json::json!({
        "standard": "Microsoft Windows Defender Firewall with Advanced Security STIG, Version 2 Release 2",
        "items": [
            { "id": "WNFWA-000002", "profile": "private", "title": "Windows Firewall is on",
              "status": "pass", "current": "On", "expected": "On", "note": null, "fix": null },
            { "id": "WNFWA-000028", "profile": "public", "title": "Blocked connections are written to the firewall log",
              "status": "fail", "current": "Off", "expected": "On", "note": null,
              "fix": { "command": "Set-NetFirewallProfile -Profile Public -LogBlocked True",
                       "effect": "Writes every blocked connection to the firewall log file on this PC." } },
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_generator_produces_five_apps_and_varying_ticks() {
        let apps = demo_apps();
        assert_eq!(apps.len(), 5);

        let t0 = demo_tick(0);
        let t1 = demo_tick(5);
        assert_eq!(t0.apps.len(), 5);
        assert!(t0.total_down_bps > 0);
        assert_ne!(t0.total_down_bps, t1.total_down_bps);

        let usage = demo_usage(1_796_083_200, 1_796_086_800, None, None);
        assert_eq!(usage.resolution, "1m");
        assert_eq!(usage.series.len(), 5);
        assert!(!usage.series[0].points.is_empty());
    }

    #[test]
    fn demo_websites_can_be_changed() {
        let sites = demo_set_protection("sites", serde_json::json!({ "enabled": true, "blocked": ["example.com"], "allowed": ["news.example.com"], "lists": ["malware"] }));
        let on: Vec<_> = sites["lists"].as_array().unwrap().iter().filter(|l| l["on"] == true).map(|l| &l["id"]).collect();
        assert_eq!(on, ["malware"]);
        for (name, blocked) in [("example.com", true), ("a.example.com", true), ("notexample.com", false), ("news.example.com", false)] {
            assert_eq!(demo_check_site(name)["blocked"], blocked, "{name}");
        }
    }

    #[test]
    fn demo_question_can_be_answered() {
        let path = demo_protection("ask")["waiting"][0]["path"].clone();
        let ask = demo_ask_action("answer", serde_json::json!({ "path": path, "allow": true, "for": "restart" }));
        assert_eq!(ask["waiting"], serde_json::json!([]));
        assert_eq!((&ask["answers"][0]["name"], &ask["answers"][0]["until_restart"]), (&"Example Notes".into(), &true.into()));
    }
}
