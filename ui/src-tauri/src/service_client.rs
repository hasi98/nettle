// SPDX-License-Identifier: GPL-3.0-or-later

//! Tauri-side HTTP + WebSocket client for the local Nettle service.
//! Reads `%ProgramData%\Nettle\api.token` in Rust and never exposes it to the webview.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::header::{AUTHORIZATION, HOST};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

use crate::demo;

const DEFAULT_PORT: u16 = 47821;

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

pub struct NettleClient {
    http: reqwest::Client,
    port: u16,
}

impl NettleClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .expect("failed to build reqwest client");
        Self {
            http,
            port: DEFAULT_PORT,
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
}

fn should_emit_live(
    app: &AppHandle,
    paused_live: &AtomicBool,
    window_active: &AtomicBool,
) -> bool {
    if paused_live.load(Ordering::Relaxed) {
        return false;
    }
    if window_active.load(Ordering::Relaxed) {
        return true;
    }
    app.get_webview_window("tray-popup")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false)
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
                if should_emit_live(&app, &paused_live, &window_active) {
                    let _ = app.emit("nettle:live-tick", demo::demo_tick(step));
                }
            }
        }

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

            let ws_url = format!("ws://127.0.0.1:{DEFAULT_PORT}/v1/live");
            let mut req = match ws_url.into_client_request() {
                Ok(r) => r,
                Err(_) => {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };
            req.headers_mut().insert(
                "Host",
                format!("127.0.0.1:{DEFAULT_PORT}").parse().unwrap(),
            );
            req.headers_mut().insert(
                "Authorization",
                format!("Bearer {token}").parse().unwrap(),
            );

            match tokio_tungstenite::connect_async(req).await {
                Ok((mut ws_stream, _)) => {
                    backoff_secs = 1;
                    let _ = app.emit("nettle:connection-state", ConnectionStateEvent::Connected);

                    while let Some(msg) = ws_stream.next().await {
                        match msg {
                            Ok(Message::Text(text)) => {
                                if should_emit_live(&app, &paused_live, &window_active)
                                    && let Ok(tick) = serde_json::from_str::<LiveTick>(&text)
                                {
                                    let _ = app.emit("nettle:live-tick", tick);
                                }
                            }
                            Ok(Message::Close(_)) | Err(_) => break,
                            _ => {}
                        }
                    }

                    let _ = app.emit(
                        "nettle:connection-state",
                        ConnectionStateEvent::ServiceNotRunning {
                            message: "Service not running".to_string(),
                        },
                    );
                }
                Err(_) => {
                    let _ = app.emit(
                        "nettle:connection-state",
                        ConnectionStateEvent::ServiceNotRunning {
                            message: "Service not running".to_string(),
                        },
                    );
                }
            }

            tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
            backoff_secs = (backoff_secs * 2).min(15);
        }
    });
}
