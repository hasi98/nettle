// SPDX-License-Identifier: GPL-3.0-or-later

//! Tauri-side HTTP + WebSocket client for the local Nettle service.
//! Reads `%ProgramData%\Nettle\api.token` in Rust and never exposes it to the webview.

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use reqwest::header::{AUTHORIZATION, HOST};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

use crate::demo;

const DEFAULT_PORT: u16 = 47821;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedLimit {
    pub app_id: i64,
    #[serde(default)]
    pub group_id: Option<i64>,
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedLimitsResponse {
    pub limits: Vec<SpeedLimit>,
    pub available: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConnectionStateEvent {
    Connected,
    ServiceNotRunning { message: String },
    TokenPermissionError { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub version: String,
    pub uptime_secs: u64,
    pub capture_running: bool,
    pub dropped_events: u64,
    pub db_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSummary {
    pub app_id: i64,
    pub name: String,
    pub exe_path: String,
    pub today_bytes_down: u64,
    pub today_bytes_up: u64,
    pub down_bps: u64,
    pub up_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsagePoint {
    pub ts: i64,
    pub bytes_down: u64,
    pub bytes_up: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUsageSeries {
    pub app_id: i64,
    pub name: String,
    pub exe_path: String,
    pub points: Vec<UsagePoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageResponse {
    pub resolution: String,
    pub from: i64,
    pub to: i64,
    pub series: Vec<AppUsageSeries>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveAppRate {
    pub exe_path: String,
    pub name: String,
    pub down_bps: u64,
    pub up_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveTick {
    pub ts: i64,
    pub total_down_bps: u64,
    pub total_up_bps: u64,
    pub dropped_events: u64,
    pub apps: Vec<LiveAppRate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRow {
    pub id: i64,
    pub app_id: i64,
    pub day_ts: i64,
    pub direction: String,
    pub proto: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub first_seen: i64,
    pub last_seen: i64,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub domain: Option<String>,
    pub domain_source: Option<String>,
    pub domain_is_hint: bool,
    pub country_code: Option<String>,
    pub asn: Option<u32>,
    pub asn_org: Option<String>,
    pub service: Option<String>,
    pub likely_encrypted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppDomainRow {
    pub domain: String,
    pub domain_source: String,
    pub country_code: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub bytes_down: u64,
    pub bytes_up: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupRow {
    pub key: String,
    pub label: String,
    pub country_code: Option<String>,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub connection_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoIpStatus {
    pub city_db_date: Option<u64>,
    pub asn_db_date: Option<u64>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichmentStatus {
    pub geoip: GeoIpStatus,
    pub rdns_queue_depth: usize,
    pub rdns_cache_size: usize,
    pub dns_cache_size: usize,
    pub dropped_lookups: usize,
}

#[derive(Debug)]
pub enum TokenError {
    PermissionDenied(String),
    NotFound(String),
    Other(String),
}

impl TokenError {
    pub fn into_user_message(self) -> String {
        match self {
            TokenError::PermissionDenied(m)
            | TokenError::NotFound(m)
            | TokenError::Other(m) => m,
        }
    }
}

pub fn token_file_path() -> PathBuf {
    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    program_data.join("Nettle").join("api.token")
}

pub fn read_api_token() -> Result<String, TokenError> {
    let path = token_file_path();
    match std::fs::read_to_string(&path) {
        Ok(contents) => {
            let trimmed = contents.trim().to_string();
            if trimmed.is_empty() {
                Err(TokenError::NotFound(format!(
                    "Token file {} is empty. Is the Nettle service running?",
                    path.display()
                )))
            } else {
                Ok(trimmed)
            }
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => Err(TokenError::PermissionDenied(
            format!(
                "Cannot read {}: permission denied. Run 'nettle-service install' as Administrator to grant read access to your user account.",
                path.display()
            ),
        )),
        Err(err) if err.kind() == ErrorKind::NotFound => Err(TokenError::NotFound(format!(
            "Service not running ({} not found).",
            path.display()
        ))),
        Err(err) => Err(TokenError::Other(format!(
            "Failed to read {}: {err}",
            path.display()
        ))),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelatedAppExe {
    pub app_id: Option<i64>,
    pub name: String,
    pub exe_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloseConnectionsReport {
    pub matched_pids: usize,
    pub attempted: usize,
    pub closed: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRuleResult {
    pub rule: FwRuleRow,
    pub closed_connections: Option<CloseConnectionsReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataPlanConfig {
    pub enabled: bool,
    pub limit_bytes: u64,
    pub cycle: String,
    pub reset_day: u32,
    pub custom_start_ts: i64,
    pub offset_bytes: u64,
    pub warn_pct_1: u8,
    pub warn_pct_2: u8,
    pub warn_at_100: bool,
    #[serde(default = "default_true")]
    pub exclude_lan: bool,
    pub updated_at: i64,
}

impl Default for DataPlanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            limit_bytes: 100 * 1024 * 1024 * 1024,
            cycle: "monthly".to_string(),
            reset_day: 1,
            custom_start_ts: 0,
            offset_bytes: 0,
            warn_pct_1: 75,
            warn_pct_2: 90,
            warn_at_100: true,
            exclude_lan: true,
            updated_at: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataPlanStatus {
    pub config: DataPlanConfig,
    pub cycle_start_ts: i64,
    pub cycle_end_ts: Option<i64>,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub used_bytes: u64,
    pub remaining_bytes: u64,
    pub overage_bytes: u64,
    pub used_pct: f64,
}

const NOT_IN_DEMO: &str = "Limits and schedules are unavailable in preview mode.";

pub struct NettleClient {
    http: reqwest::Client,
    port: u16,
    /// Called when the service refused a change of this window because Nettle is locked.
    pub on_locked: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl NettleClient {
    pub async fn lock_status(&self) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() { return Ok(serde_json::json!({ "available": false, "locked": false })); }
        self.get_json("/v1/lock").await
    }

    pub async fn lock_action(&self, action: &str, body: serde_json::Value) -> Result<serde_json::Value, String> {
        self.send_json(reqwest::Method::POST, &format!("/v1/lock/{action}"), Some(&body)).await
    }

    pub async fn save_enrichment(&self, wanted: &crate::settings::EnrichmentConfig) -> Result<(), String> {
        self.send(reqwest::Method::PUT, "/v1/enrichment/settings", Some(wanted)).await.map(|_| ())
    }

    /// Runs a command of the remote protocol. `signed` proves that it comes from the PC that manages this one.
    pub async fn run_command(&self, command: String, signed: Option<(String, String)>) -> Result<serde_json::Value, String> {
        let signed = signed.map(|(nonce, signature)| serde_json::json!({ "nonce": nonce, "signature": signature }));
        let body = serde_json::json!({ "command": command, "signed": signed });
        self.send_json(reqwest::Method::POST, "/v1/commands", Some(&body)).await
    }

    pub async fn get_speed_limits(&self) -> Result<SpeedLimitsResponse, String> {
        if demo::is_demo_mode() {
            return Ok(SpeedLimitsResponse { limits: vec![], available: false, error: Some("Speed limits are unavailable in preview mode.".into()) });
        }
        self.get_json("/v1/speed-limits").await
    }

    pub async fn set_speed_limit(&self, limit: SpeedLimit) -> Result<SpeedLimitsResponse, String> {
        if demo::is_demo_mode() {
            return Err("Speed limits are unavailable in preview mode.".into());
        }
        let body = serde_json::to_value(limit).map_err(|e| e.to_string())?;
        self.send_json(reqwest::Method::PUT, "/v1/speed-limits", Some(&body)).await
    }

    pub async fn get_speed_group_related(&self, id: i64) -> Result<Vec<RelatedAppExe>, String> {
        if demo::is_demo_mode() { return Err("Speed limits are unavailable in preview mode.".into()); }
        #[derive(Deserialize)]
        struct Response { related: Vec<RelatedAppExe> }
        let response: Response = self.get_json(&format!("/v1/speed-limit-groups/{id}/related")).await?;
        Ok(response.related)
    }

    pub async fn set_speed_group(&self, root_id: i64, helper_paths: Vec<String>, upload_bps: Option<u64>, download_bps: Option<u64>) -> Result<SpeedLimitsResponse, String> {
        if demo::is_demo_mode() { return Err("Speed limits are unavailable in preview mode.".into()); }
        let body = serde_json::json!({ "root_id": root_id, "helper_paths": helper_paths, "upload_bps": upload_bps, "download_bps": download_bps });
        self.send_json(reqwest::Method::PUT, "/v1/speed-limit-groups", Some(&body)).await
    }

    /// The limit of the whole computer. The window reads this and the automatic rules itself, so that they are described in one place.
    pub async fn get_computer_limit(&self) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() { return Ok(serde_json::json!({ "available": false, "error": NOT_IN_DEMO })); }
        self.get_json("/v1/computer-limit").await
    }

    pub async fn set_computer_limit(&self, download_bps: Option<u64>, upload_bps: Option<u64>) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() { return Err(NOT_IN_DEMO.into()); }
        let body = serde_json::json!({ "download_bps": download_bps, "upload_bps": upload_bps });
        self.send_json(reqwest::Method::PUT, "/v1/computer-limit", Some(&body)).await
    }

    pub async fn get_auto_rules(&self) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() { return Ok(serde_json::json!({ "rules": [], "error": null })); }
        self.get_json("/v1/auto-rules").await
    }

    /// Adds the rule when it has no id yet.
    pub async fn save_auto_rule(&self, rule: &serde_json::Value) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() { return Err(NOT_IN_DEMO.into()); }
        match rule["id"].as_i64() {
            None | Some(0) => self.send_json(reqwest::Method::POST, "/v1/auto-rules", Some(rule)).await,
            Some(id) => self.send_json(reqwest::Method::PUT, &format!("/v1/auto-rules/{id}"), Some(rule)).await,
        }
    }

    pub async fn delete_auto_rule(&self, id: i64) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() { return Err(NOT_IN_DEMO.into()); }
        self.send_json::<(), _>(reqwest::Method::DELETE, &format!("/v1/auto-rules/{id}"), None).await
    }

    /// A part of Protection: `countries`, `ask`, `vpn-guard` or `sites`. The window reads the answer itself.
    pub async fn get_protection(&self, part: &str) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() { return Ok(demo::demo_protection(part)); }
        self.get_json(&format!("/v1/{part}")).await
    }

    /// Changes a part of Protection. Answers with its new state.
    pub async fn set_protection(&self, part: &str, body: serde_json::Value) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() { return Ok(demo::demo_set_protection(part, body)); }
        self.send_json(reqwest::Method::PUT, &format!("/v1/{part}"), Some(&body)).await
    }

    /// Whether a website is blocked, and by what. The name can come from another PC.
    pub async fn check_site(&self, name: &str) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() { return Ok(demo::demo_check_site(name)); }
        self.send_json::<(), _>(reqwest::Method::GET, &check_site_path(name), None).await
    }

    pub async fn mode_action(&self, action: &str, body: serde_json::Value) -> Result<serde_json::Value, String> {
        self.send_json(reqwest::Method::POST, &format!("/v1/modes/{action}"), Some(&body)).await
    }

    async fn quiet_mode(&self) -> bool {
        self.get_protection("modes").await.is_ok_and(|state| mode_is_quiet(&state))
    }

    /// `action`: answer or forget.
    pub async fn ask_action(&self, action: &str, body: serde_json::Value) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() { return Ok(demo::demo_ask_action(action, body)); }
        self.send_json(reqwest::Method::POST, &format!("/v1/ask/{action}"), Some(&body)).await
    }

    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .expect("failed to build reqwest client");
        Self {
            http,
            port: DEFAULT_PORT,
            on_locked: Default::default(),
        }
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let token = read_api_token().map_err(TokenError::into_user_message)?;
        let url = format!("http://127.0.0.1:{}{}", self.port, path);
        let resp = self
            .http
            .get(&url)
            .header(HOST, format!("127.0.0.1:{}", self.port))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .send()
            .await
            .map_err(|_| "Service not running".to_string())?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("Service returned {status}: {body}"));
        }

        resp.json::<T>()
            .await
            .map_err(|e| format!("Invalid response from service: {e}"))
    }

    pub async fn get_status(&self) -> Result<ServiceStatus, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_status());
        }
        self.get_json("/v1/status").await
    }

    pub async fn get_apps(&self) -> Result<Vec<AppSummary>, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_apps());
        }
        self.get_json("/v1/apps").await
    }

    pub async fn get_usage(
        &self,
        from: i64,
        to: i64,
        resolution: Option<String>,
        app_id: Option<i64>,
    ) -> Result<UsageResponse, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_usage(from, to, resolution, app_id));
        }
        let mut query = format!("/v1/usage?from={from}&to={to}");
        if let Some(res) = resolution {
            query.push_str(&format!("&resolution={res}"));
        }
        if let Some(aid) = app_id {
            query.push_str(&format!("&app_id={aid}"));
        }
        self.get_json(&query).await
    }

    pub async fn get_connections(
        &self,
        app_id: i64,
        day: Option<i64>,
    ) -> Result<Vec<ConnectionRow>, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_connections(Some(app_id)));
        }
        let mut query = format!("/v1/connections?app_id={app_id}");
        if let Some(d) = day {
            query.push_str(&format!("&day={d}"));
        }
        self.get_json(&query).await
    }

    pub async fn get_app_domains(
        &self,
        app_id: i64,
        day: Option<i64>,
    ) -> Result<Vec<AppDomainRow>, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_app_domains(app_id));
        }
        let mut query = format!("/v1/apps/{app_id}/domains");
        if let Some(d) = day {
            query.push_str(&format!("?day={d}"));
        }
        self.get_json(&query).await
    }

    pub async fn get_groups(
        &self,
        by: &str,
        from: Option<i64>,
        to: Option<i64>,
        app_id: Option<i64>,
    ) -> Result<Vec<GroupRow>, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_groups(by));
        }
        let mut query = format!("/v1/groups?by={by}");
        if let Some(f) = from {
            query.push_str(&format!("&from={f}"));
        }
        if let Some(t) = to {
            query.push_str(&format!("&to={t}"));
        }
        if let Some(aid) = app_id {
            query.push_str(&format!("&app_id={aid}"));
        }
        self.get_json(&query).await
    }

    pub async fn get_enrichment_status(&self) -> Result<EnrichmentStatus, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_enrichment_status());
        }
        self.get_json("/v1/enrichment/status").await
    }

    async fn send_json<B: Serialize, T: serde::de::DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T, String> {
        self.send(method, path, body)
            .await?
            .json::<T>()
            .await
            .map_err(|e| format!("Invalid response from service: {e}"))
    }

    async fn send<B: Serialize>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<reqwest::Response, String> {
        let token = read_api_token().map_err(TokenError::into_user_message)?;
        let url = format!("http://127.0.0.1:{}{}", self.port, path);
        let mut req = self
            .http
            .request(method, &url)
            .header(HOST, format!("127.0.0.1:{}", self.port))
            .header(AUTHORIZATION, format!("Bearer {token}"));
        if let Some(b) = body {
            req = req.json(b);
        }
        // A preset can add many firewall rules, and countries many addresses, which takes longer than other requests.
        if path.starts_with("/v1/firewall/presets/") || path == "/v1/countries" {
            req = req.timeout(Duration::from_secs(60));
        } else if path == "/v1/commands" {
            // The other PC waits 15 seconds.
            req = req.timeout(Duration::from_secs(14));
        }
        let resp = req
            .send()
            .await
            .map_err(|_| "Service not running".to_string())?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            // A refused command of another PC is that PC's business.
            if status == reqwest::StatusCode::LOCKED && path != "/v1/commands"
                && let Some(tell) = self.on_locked.get()
            {
                tell();
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
                && let Some(msg) = v.get("error").and_then(|e| e.as_str())
            {
                return Err(msg.to_string());
            }
            return Err(format!("Service returned {status}: {text}"));
        }
        Ok(resp)
    }

    /// Lets this app receive connections through Windows Firewall. Services before 1.2 cannot do this.
    pub async fn set_remote_access(&self, enabled: bool) -> Result<(), String> {
        if demo::is_demo_mode() { return Ok(()); }
        let body = serde_json::json!({ "enabled": enabled });
        self.send(reqwest::Method::PUT, "/v1/remote-access", Some(&body)).await.map(|_| ())
    }

    /// Bits of the active Windows network types: 1 domain, 2 private, 4 public.
    pub async fn get_network_types(&self) -> Option<i64> {
        if demo::is_demo_mode() { return None; }
        let status: serde_json::Value = self.get_json("/v1/firewall/status").await.ok()?;
        status["current_profiles"].as_i64()
    }

    pub async fn get_alerts(
        &self,
        since: Option<i64>,
        unread: Option<bool>,
        kind: Option<String>,
        limit: Option<usize>,
    ) -> Result<AlertsResponse, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_alerts(unread.unwrap_or(false), kind.as_deref()));
        }
        let mut parts = Vec::new();
        if let Some(s) = since {
            parts.push(format!("since={s}"));
        }
        if let Some(u) = unread {
            parts.push(format!("unread={u}"));
        }
        if let Some(k) = kind.filter(|s| !s.is_empty()) {
            parts.push(format!("kind={k}"));
        }
        if let Some(l) = limit {
            parts.push(format!("limit={l}"));
        }
        let query = if parts.is_empty() {
            "/v1/alerts".to_string()
        } else {
            format!("/v1/alerts?{}", parts.join("&"))
        };
        self.get_json(&query).await
    }

    pub async fn mark_alert_read(&self, id: i64) -> Result<(), String> {
        if demo::is_demo_mode() {
            demo::demo_mark_read(id);
            return Ok(());
        }
        let _: serde_json::Value = self
            .send_json::<serde_json::Value, _>(
                reqwest::Method::POST,
                &format!("/v1/alerts/{id}/read"),
                None,
            )
            .await?;
        Ok(())
    }

    pub async fn dismiss_alert(&self, id: i64) -> Result<(), String> {
        if demo::is_demo_mode() {
            demo::demo_dismiss_alert(id);
            return Ok(());
        }
        let _: serde_json::Value = self
            .send_json::<serde_json::Value, _>(
                reqwest::Method::POST,
                &format!("/v1/alerts/{id}/dismiss"),
                None,
            )
            .await?;
        Ok(())
    }

    pub async fn set_app_muted(&self, app_id: i64, muted: bool) -> Result<(), String> {
        if demo::is_demo_mode() {
            demo::demo_set_muted(app_id, muted);
            return Ok(());
        }
        let body = serde_json::json!({ "muted": muted });
        let _: serde_json::Value = self
            .send_json(
                reqwest::Method::POST,
                &format!("/v1/alerts/apps/{app_id}/mute"),
                Some(&body),
            )
            .await?;
        Ok(())
    }

    pub async fn get_muted_apps(&self) -> Result<Vec<AppAlertPrefRow>, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_muted_apps());
        }
        #[derive(Deserialize)]
        struct MutedResp {
            muted_apps: Vec<AppAlertPrefRow>,
        }
        let r: MutedResp = self.get_json("/v1/alerts/muted").await?;
        Ok(r.muted_apps)
    }

    #[cfg(not(feature = "devices-preview"))]
    pub async fn device_request(&self, action: &str, body: serde_json::Value) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() { return Err("Device discovery is unavailable in demo mode.".into()); }
        let (method, path) = match action {
            "snapshot" => return self.get_json("/v1/devices").await,
            "select" => (reqwest::Method::POST, "/v1/devices/select"),
            "scan" => (reqwest::Method::POST, "/v1/devices/scan"),
            "preferences" => (reqwest::Method::PUT, "/v1/devices/preferences"),
            "rename" => (reqwest::Method::POST, "/v1/devices/rename"),
            _ => return Err("Unknown device action.".into()),
        };
        self.send_json(method, path, Some(&body)).await
    }

    pub async fn get_alert_settings(&self) -> Result<AlertSettings, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_alert_settings());
        }
        self.get_json("/v1/alerts/settings").await
    }

    pub async fn save_alert_settings(&self, s: &AlertSettings) -> Result<AlertSettings, String> {
        if demo::is_demo_mode() {
            demo::demo_save_alert_settings(s.clone());
            return Ok(s.clone());
        }
        self.send_json(reqwest::Method::PUT, "/v1/alerts/settings", Some(s))
            .await
    }

    pub async fn get_data_plan(&self) -> Result<DataPlanStatus, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_data_plan());
        }
        self.get_json("/v1/data-plan").await
    }

    pub async fn save_data_plan(&self, cfg: &DataPlanConfig) -> Result<DataPlanStatus, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_save_data_plan(cfg.clone()));
        }
        self.send_json(reqwest::Method::PUT, "/v1/data-plan", Some(cfg))
            .await
    }

    pub async fn reset_data_plan(&self) -> Result<DataPlanStatus, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_reset_data_plan());
        }
        self.send_json::<serde_json::Value, DataPlanStatus>(
            reqwest::Method::POST,
            "/v1/data-plan/reset",
            None,
        )
        .await
    }

    pub async fn reset_learning(&self) -> Result<(), String> {
        if demo::is_demo_mode() {
            return Ok(());
        }
        let _: serde_json::Value = self
            .send_json::<serde_json::Value, _>(
                reqwest::Method::POST,
                "/v1/alerts/learning/reset",
                None,
            )
            .await?;
        Ok(())
    }

    pub async fn record_ui_seen(&self, record_only: bool) -> Result<Option<AwaySummary>, String> {
        if demo::is_demo_mode() {
            return Ok(if record_only {
                None
            } else {
                Some(demo::demo_away_summary())
            });
        }
        #[derive(Deserialize)]
        struct SeenResp {
            away_summary: Option<AwaySummary>,
        }
        let body = serde_json::json!({ "record_only": record_only });
        let r: SeenResp = self
            .send_json(reqwest::Method::POST, "/v1/ui/seen", Some(&body))
            .await?;
        Ok(r.away_summary)
    }

    pub async fn get_firewall_status(&self) -> Result<FirewallStatus, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_firewall_status());
        }
        self.get_json("/v1/firewall/status").await
    }

    pub async fn get_firewall_rules(&self) -> Result<Vec<FwRuleRow>, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_firewall_rules());
        }
        #[derive(Deserialize)]
        struct RulesResp {
            rules: Vec<FwRuleRow>,
        }
        let r: RulesResp = self.get_json("/v1/firewall/rules").await?;
        Ok(r.rules)
    }

    pub async fn get_related_apps(&self, app_id: i64) -> Result<Vec<RelatedAppExe>, String> {
        if demo::is_demo_mode() {
            return Ok(Vec::new());
        }
        #[derive(Deserialize)]
        struct Resp {
            related: Vec<RelatedAppExe>,
        }
        let r: Resp = self.get_json(&format!("/v1/apps/{app_id}/related")).await?;
        Ok(r.related)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_firewall_rule(
        &self,
        app_id: i64,
        exe_path: Option<&str>,
        app_name: Option<&str>,
        direction: &str,
        action: &str,
        duration: serde_json::Value,
        source: &str,
    ) -> Result<CreateRuleResult, String> {
        if demo::is_demo_mode() {
            return Ok(CreateRuleResult {
                rule: demo::demo_create_firewall_rule(app_id, direction, action),
                closed_connections: None,
            });
        }
        let body = serde_json::json!({
            "app_id": app_id,
            "exe_path": exe_path,
            "app_name": app_name,
            "direction": direction,
            "action": action,
            "duration": duration,
            "source": source,
        });
        let r: CreateRuleResult = self
            .send_json(reqwest::Method::POST, "/v1/firewall/rules", Some(&body))
            .await?;
        Ok(r)
    }

    pub async fn set_firewall_rule_enabled(
        &self,
        id: i64,
        enabled: bool,
    ) -> Result<FwRuleRow, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_set_rule_enabled(id, enabled));
        }
        #[derive(Deserialize)]
        struct RuleResp {
            rule: FwRuleRow,
        }
        let body = serde_json::json!({ "enabled": enabled });
        let r: RuleResp = self
            .send_json(
                reqwest::Method::PATCH,
                &format!("/v1/firewall/rules/{id}"),
                Some(&body),
            )
            .await?;
        Ok(r.rule)
    }

    pub async fn delete_firewall_rule(&self, id: i64) -> Result<(), String> {
        if demo::is_demo_mode() {
            demo::demo_delete_rule(id);
            return Ok(());
        }
        let _: serde_json::Value = self
            .send_json::<serde_json::Value, _>(
                reqwest::Method::DELETE,
                &format!("/v1/firewall/rules/{id}"),
                None,
            )
            .await?;
        Ok(())
    }

    pub async fn adopt_drift_rule(&self, win_rule_name: &str) -> Result<(), String> {
        if demo::is_demo_mode() {
            return Ok(());
        }
        let body = serde_json::json!({ "win_rule_name": win_rule_name });
        let _: serde_json::Value = self
            .send_json(
                reqwest::Method::POST,
                "/v1/firewall/drift/adopt",
                Some(&body),
            )
            .await?;
        Ok(())
    }

    pub async fn remove_drift_rule(&self, win_rule_name: &str) -> Result<(), String> {
        if demo::is_demo_mode() {
            return Ok(());
        }
        let body = serde_json::json!({ "win_rule_name": win_rule_name });
        let _: serde_json::Value = self
            .send_json(
                reqwest::Method::POST,
                "/v1/firewall/drift/remove",
                Some(&body),
            )
            .await?;
        Ok(())
    }

    pub async fn panic_firewall(&self) -> Result<usize, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_panic_firewall());
        }
        #[derive(Deserialize)]
        struct PanicResp {
            removed: usize,
        }
        let r: PanicResp = self
            .send_json::<serde_json::Value, _>(reqwest::Method::POST, "/v1/firewall/panic", None)
            .await?;
        Ok(r.removed)
    }

    pub async fn get_firewall_log(&self) -> Result<Vec<FwLogRow>, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_firewall_log());
        }
        #[derive(Deserialize)]
        struct LogResp {
            logs: Vec<FwLogRow>,
        }
        let r: LogResp = self.get_json("/v1/firewall/log").await?;
        Ok(r.logs)
    }

    pub async fn get_firewall_presets(&self) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_firewall_presets());
        }
        let mut r: serde_json::Value = self.get_json("/v1/firewall/presets").await?;
        Ok(r["presets"].take())
    }

    pub async fn set_firewall_preset(&self, id: &str, enabled: bool) -> Result<(), String> {
        if demo::is_demo_mode() {
            demo::demo_set_preset(id, enabled);
            return Ok(());
        }
        let body = serde_json::json!({ "enabled": enabled });
        let _: serde_json::Value = self
            .send_json(reqwest::Method::POST, &format!("/v1/firewall/presets/{id}"), Some(&body))
            .await?;
        Ok(())
    }

    pub async fn get_firewall_policy_check(&self) -> Result<serde_json::Value, String> {
        if demo::is_demo_mode() {
            return Ok(demo::demo_policy_check());
        }
        self.get_json("/v1/firewall/policy-check").await
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftRule {
    pub win_rule_name: String,
    pub app_path: String,
    pub direction: String,
    pub action: String,
    pub profiles: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallStatus {
    pub backend_ok: bool,
    pub active_profile_enabled: bool,
    pub domain_enabled: bool,
    pub private_enabled: bool,
    pub public_enabled: bool,
    pub gp_override: bool,
    pub third_party_firewalls: Vec<String>,
    pub drift: Vec<DriftRule>,
    pub last_error: Option<String>,
    pub lockdown_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FwRuleRow {
    pub id: i64,
    pub app_id: i64,
    pub app_name: String,
    pub exe_path: String,
    pub direction: String,
    pub action: String,
    pub profiles: i32,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub source: String,
    pub win_rule_name: String,
    pub enabled: bool,
    pub exe_missing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FwLogRow {
    pub id: i64,
    pub ts: i64,
    pub action: String,
    pub rule_id: Option<i64>,
    pub detail: String,
    pub actor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRow {
    pub id: i64,
    pub kind: String,
    pub severity: String,
    pub app_id: Option<i64>,
    pub app_name: Option<String>,
    pub exe_path: Option<String>,
    pub title: String,
    pub body: String,
    pub data_json: String,
    pub dedupe_key: String,
    pub created_at: i64,
    pub read_at: Option<i64>,
    pub dismissed_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertsResponse {
    pub alerts: Vec<AlertRow>,
    pub unread_count: usize,
    pub baseline_started_at: i64,
    pub baseline_ends_at: i64,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertSettings {
    pub history_first_app: bool,
    pub history_new_hosts: bool,
    pub history_spike: bool,
    #[serde(default = "default_true")]
    pub history_data_plan: bool,
    #[serde(default = "default_true")]
    pub history_device: bool,
    pub toast_first_app: bool,
    pub toast_new_hosts: bool,
    pub toast_spike: bool,
    #[serde(default = "default_true")]
    pub toast_data_plan: bool,
    #[serde(default = "default_true")]
    pub toast_device: bool,
    pub first_app_min_bytes: u64,
    pub first_app_debounce_secs: i64,
    pub new_host_baseline_days: i64,
    pub new_host_seen_window_days: i64,
    pub spike_multiplier: f64,
    pub spike_min_down_bytes: u64,
    pub spike_min_up_bytes: u64,
    pub spike_min_history_days: i64,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            history_first_app: true,
            history_new_hosts: true,
            history_spike: true,
            history_data_plan: true,
            history_device: true,
            toast_first_app: true,
            toast_new_hosts: false,
            toast_spike: true,
            toast_data_plan: true,
            toast_device: true,
            first_app_min_bytes: 10 * 1024,
            first_app_debounce_secs: 60,
            new_host_baseline_days: 7,
            new_host_seen_window_days: 30,
            spike_multiplier: 5.0,
            spike_min_down_bytes: 200 * 1024 * 1024,
            spike_min_up_bytes: 50 * 1024 * 1024,
            spike_min_history_days: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppAlertPrefRow {
    pub app_id: i64,
    pub app_name: String,
    pub exe_path: String,
    pub muted: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwayTopApp {
    pub app_id: i64,
    pub name: String,
    pub bytes_down: u64,
    pub bytes_up: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwaySummary {
    pub since_ts: i64,
    pub until_ts: i64,
    pub total_down: u64,
    pub total_up: u64,
    pub top_apps: Vec<AwayTopApp>,
    pub new_apps_count: usize,
    pub alerts_info: usize,
    pub alerts_warning: usize,
    pub alerts_high: usize,
}

fn should_emit_live(paused_live: &AtomicBool, window_active: &AtomicBool) -> bool {
    if paused_live.load(Ordering::Relaxed) {
        return false;
    }
    window_active.load(Ordering::Relaxed)
}

const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
// The service broadcasts a tick every second even when traffic is zero.
// Alerts, on the other hand, can legitimately stay silent indefinitely.
const LIVE_TIMEOUT: Duration = Duration::from_secs(10);

// Cancel the entire connection loop on resume, including a pending handshake
// or retry delay. Each new run rereads the token and starts with fresh backoff.
async fn reconnect_on_wake<F: Future<Output = ()>>(
    mut wake: tokio::sync::watch::Receiver<u64>,
    mut run: impl FnMut() -> F,
) {
    loop {
        tokio::select! {
            biased;
            Ok(()) = wake.changed() => continue,
            () = run() => return,
        }
    }
}

type ServiceSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect_ws(path: &str, token: &str) -> Option<ServiceSocket> {
    let mut req = format!("ws://127.0.0.1:{DEFAULT_PORT}{path}")
        .into_client_request()
        .ok()?;
    req.headers_mut()
        .insert("Authorization", format!("Bearer {token}").parse().ok()?);
    let (stream, _) =
        tokio::time::timeout(WS_CONNECT_TIMEOUT, tokio_tungstenite::connect_async(req))
            .await
            .ok()?
            .ok()?;
    Some(stream)
}

async fn next_live_message<S: futures_util::Stream + Unpin>(stream: &mut S) -> Option<S::Item> {
    tokio::time::timeout(LIVE_TIMEOUT, stream.next())
        .await
        .ok()
        .flatten()
}

pub fn spawn_live_ws_loop(
    app: AppHandle,
    paused_live: Arc<AtomicBool>,
    window_active: Arc<AtomicBool>,
) {
    tauri::async_runtime::spawn(async move {
        if demo::is_demo_mode() {
            let _ = app.emit("nettle:connection-state", ConnectionStateEvent::Connected);
            let mut step = 0u64;
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                step = step.wrapping_add(1);
                if should_emit_live(&paused_live, &window_active) {
                    let _ = app.emit("nettle:live-tick", demo::demo_tick(step));
                }
            }
        }

        reconnect_on_wake(crate::wake::subscribe(), || async {
            let mut backoff_secs = 1u64;
            loop {
                let token = match read_api_token() {
                    Ok(t) => t,
                    Err(TokenError::PermissionDenied(msg)) => {
                        let _ = app.emit(
                            "nettle:connection-state",
                            ConnectionStateEvent::TokenPermissionError { message: msg },
                        );
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                    Err(err) => {
                        let _ = app.emit(
                            "nettle:connection-state",
                            ConnectionStateEvent::ServiceNotRunning {
                                message: err.into_user_message(),
                            },
                        );
                        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                        backoff_secs = (backoff_secs * 2).min(15);
                        continue;
                    }
                };

                if let Some(mut ws_stream) = connect_ws("/v1/live", &token).await {
                    backoff_secs = 1;
                    let _ = app.emit("nettle:connection-state", ConnectionStateEvent::Connected);

                    while let Some(msg) = next_live_message(&mut ws_stream).await {
                        match msg {
                            Ok(Message::Text(text)) => {
                                if should_emit_live(&paused_live, &window_active)
                                    && let Ok(tick) = serde_json::from_str::<LiveTick>(&text)
                                {
                                    let _ = app.emit("nettle:live-tick", tick);
                                }
                            }
                            Ok(Message::Close(_)) | Err(_) => break,
                            _ => {}
                        }
                    }
                }
                let _ = app.emit(
                    "nettle:connection-state",
                    ConnectionStateEvent::ServiceNotRunning {
                        message: "Service not running".to_string(),
                    },
                );

                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                backoff_secs = (backoff_secs * 2).min(15);
            }
        })
        .await;
    });
}

struct ToastRateLimiter {
    sent_times: VecDeque<Instant>,
    folded_count: usize,
}

impl ToastRateLimiter {
    fn new() -> Self {
        Self {
            sent_times: VecDeque::new(),
            folded_count: 0,
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&front) = self.sent_times.front() {
            if now.duration_since(front) >= Duration::from_secs(60) {
                self.sent_times.pop_front();
            } else {
                break;
            }
        }
    }

    /// Returns `true` if a toast can be shown immediately, or `false` if folded.
    fn record_or_fold(&mut self, now: Instant) -> bool {
        self.prune(now);
        if self.sent_times.len() < 3 {
            self.sent_times.push_back(now);
            true
        } else {
            self.folded_count += 1;
            false
        }
    }

    fn take_folded(&mut self, now: Instant) -> Option<usize> {
        self.prune(now);
        if self.folded_count > 0 && self.sent_times.len() < 3 {
            let n = self.folded_count;
            self.folded_count = 0;
            self.sent_times.push_back(now);
            Some(n)
        } else {
            None
        }
    }
}

fn mode_is_quiet(state: &serde_json::Value) -> bool {
    let Some(active) = state["active"]["id"].as_str() else { return false };
    state["modes"].as_array().is_some_and(|modes| {
        modes.iter().any(|mode| mode["id"] == active && mode["quiet"] == true)
    })
}

#[test]
fn only_the_active_mode_can_silence_alerts() {
    let mut state = serde_json::json!({"active":null,"modes":[{"id":"gaming","quiet":true},{"id":"work","quiet":false}]});
    assert!(!mode_is_quiet(&state));
    state["active"] = serde_json::json!({"id":"work"});
    assert!(!mode_is_quiet(&state));
    state["active"]["id"] = "gaming".into();
    assert!(mode_is_quiet(&state));
}

fn should_toast(kind: &str, settings: &AlertSettings) -> bool {
    match kind {
        "first-app" => settings.toast_first_app,
        "new-hosts" => settings.toast_new_hosts,
        "spike" => settings.toast_spike,
        "data-plan" => settings.toast_data_plan,
        "new-device" => settings.toast_device,
        _ => false,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToastPayload {
    pub alert_id: Option<i64>,
    pub kind: String,
    pub severity: String,
    pub app_name: Option<String>,
    pub exe_path: Option<String>,
    pub title: String,
    pub body: String,
    pub data_json: String,
}

fn check_site_path(name: &str) -> String {
    let url = reqwest::Url::parse_with_params("http://localhost", [("name", name)]).expect("a fixed address is valid");
    format!("/v1/sites/check?{}", url.query().unwrap_or_default())
}

pub const TOAST_SIZE: (f64, f64) = (360.0, 96.0);

/// Puts a popup into the corner next to the clock, `above` other popups.
pub fn place_popup(win: &tauri::WebviewWindow, size: (f64, f64), above: f64) {
    if let Ok(Some(monitor)) = win.primary_monitor() {
        let scale = monitor.scale_factor();
        let area = monitor.work_area();
        let toast_w = (size.0 * scale).round() as i32;
        let toast_h = ((size.1 + above) * scale).round() as i32;
        let margin = (16.0 * scale).round() as i32;
        let x = area.position.x + area.size.width as i32 - toast_w - margin;
        let y = area.position.y + area.size.height as i32 - toast_h - margin;
        let _ = win.set_position(tauri::PhysicalPosition::new(x, y));
    }
}

pub(crate) fn show_desktop_toast(app: &AppHandle, payload: &ToastPayload) {
    if let Some(win) = app.get_webview_window("alert-toast") {
        place_popup(&win, TOAST_SIZE, crate::ask_popup::height(app));
        let _ = win.show();
        let _ = app.emit("nettle:show-toast", payload);
        return;
    }

    if let Ok(win) = tauri::WebviewWindowBuilder::new(
        app,
        "alert-toast",
        tauri::WebviewUrl::App("index.html?view=toast".into()),
    )
    .title("Nettle Alert")
    .inner_size(TOAST_SIZE.0, TOAST_SIZE.1)
    .resizable(false)
    .decorations(false)
    .transparent(true)
    .skip_taskbar(true)
    .always_on_top(true)
    .focused(false)
    .shadow(false)
    .build()
    {
        place_popup(&win, TOAST_SIZE, crate::ask_popup::height(app));
        let handle = app.clone();
        let p = payload.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(450)).await;
            let _ = handle.emit("nettle:show-toast", &p);
        });
    }
}

pub fn spawn_alerts_ws_loop(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        if demo::is_demo_mode() {
            return;
        }

        let client = NettleClient::new();
        reconnect_on_wake(crate::wake::subscribe(), || async {
            let mut limiter = ToastRateLimiter::new();
            let mut backoff_secs = 1u64;

            loop {
                let Ok(token) = read_api_token() else {
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(15);
                    continue;
                };

                if let Some(mut ws_stream) = connect_ws("/v1/alerts/live", &token).await {
                    backoff_secs = 1;
                    crate::ask_popup::check(&app).await;
                    let mut flush_tick = tokio::time::interval(Duration::from_secs(15));
                    loop {
                        tokio::select! {
                            msg = ws_stream.next() => {
                                match msg {
                                    Some(Ok(Message::Text(text))) => {
                                        let Ok(message) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
                                        // A question about a new program. It has a window of its own and is not an alert in the list.
                                        if let Some(path) = crate::ask_popup::asked_path(&message) {
                                            crate::ask_popup::asked(&app, path);
                                            continue;
                                        }
                                        if let Ok(alert) = serde_json::from_value::<AlertRow>(message) {
                                            let _ = app.emit("nettle:alert-created", &alert);
                                            let ui_settings = crate::settings::load_settings();
                                            if !ui_settings.desktop_notifications_enabled {
                                                continue;
                                            }
                                            let settings = client.get_alert_settings().await.unwrap_or_default();
                                            if should_toast(&alert.kind, &settings)
                                                && !client.quiet_mode().await
                                                && limiter.record_or_fold(Instant::now())
                                            {
                                                show_desktop_toast(
                                                    &app,
                                                    &ToastPayload {
                                                        alert_id: Some(alert.id),
                                                        kind: alert.kind.clone(),
                                                        severity: alert.severity.clone(),
                                                        app_name: alert.app_name.clone(),
                                                        exe_path: alert.exe_path.clone(),
                                                        title: alert.title.clone(),
                                                        body: alert.body.clone(),
                                                        data_json: alert.data_json.clone(),
                                                    },
                                                );
                                            }
                                        }
                                    }
                                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                                    _ => {}
                                }
                            }
                            _ = flush_tick.tick() => {
                                let ui_settings = crate::settings::load_settings();
                                if ui_settings.desktop_notifications_enabled
                                    && let Some(n) = limiter.take_folded(Instant::now())
                                    && !client.quiet_mode().await
                                {
                                    show_desktop_toast(
                                        &app,
                                        &ToastPayload {
                                            alert_id: None,
                                            kind: "digest".to_string(),
                                            severity: "info".to_string(),
                                            app_name: Some("Nettle".to_string()),
                                            exe_path: None,
                                            title: format!("{n} more network alerts"),
                                            body: "Click to open Nettle and review recent alerts.".to_string(),
                                            data_json: "{}".to_string(),
                                        },
                                    );
                                }
                            }
                        }
                    }
                }

                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                backoff_secs = (backoff_secs * 2).min(15);
            }
        })
        .await;
    });
}

#[cfg(test)]
mod tests {
    use super::{LIVE_TIMEOUT, check_site_path, next_live_message, reconnect_on_wake};

    #[tokio::test(start_paused = true)]
    async fn a_silent_live_stream_expires_after_the_last_message() {
        use futures_util::{StreamExt, stream};
        let mut live = stream::iter([1]).chain(stream::pending());
        assert_eq!(next_live_message(&mut live).await, Some(1));
        let start = tokio::time::Instant::now();
        assert_eq!(next_live_message(&mut live).await, None);
        assert_eq!(start.elapsed(), LIVE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_alerts_stay_connected_until_resume() {
        let (tx, wake) = tokio::sync::watch::channel(0);
        let starts = std::cell::Cell::new(0);
        let mut worker = Box::pin(reconnect_on_wake(wake, || async {
            starts.set(starts.get() + 1);
            if starts.get() == 1 {
                std::future::pending::<()>().await;
            }
        }));
        assert!(futures_util::poll!(&mut worker).is_pending());
        tokio::time::advance(LIVE_TIMEOUT * 360).await;
        assert!(futures_util::poll!(&mut worker).is_pending());
        tx.send(1).unwrap();
        assert!(futures_util::poll!(&mut worker).is_ready());
        drop(worker);
        assert_eq!(starts.get(), 2);
    }

    #[test]
    fn a_checked_name_stays_one_value() {
        assert_eq!(check_site_path("example.com"), "/v1/sites/check?name=example.com");
        assert_eq!(check_site_path("a&name=b#c/../\r\n%20"), "/v1/sites/check?name=a%26name%3Db%23c%2F..%2F%0D%0A%2520");
    }
}
