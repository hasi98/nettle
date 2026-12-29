// SPDX-License-Identifier: GPL-3.0-or-later

//! Local-only HTTP + WebSocket API (`127.0.0.1`) with bearer token, Host, and Origin guards.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path as AxumPath, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use nettle_core::app_id::AppIdentifier;
use nettle_core::dns::DnsMap;
use nettle_core::firewall::{
    close_connections_for_exe, find_related_exes, testing_rule_ttl_secs, validate_blockable_app,
    CloseConnectionsReport, FirewallManager, FwRuleSpec, RelatedAppExe, AUTO_RULE_PREFIX,
    NETTLE_RULE_GROUP,
};
use nettle_core::geoip::{GeoIpReader, GeoIpStatus};
use nettle_core::rdns::ReverseDnsWorker;
use nettle_core::ring_buffer::{LiveRingBuffer, LiveTick};
use nettle_core::storage::{
    local_midnight_utc, local_tz_offset_secs, AlertQuery, AlertRow, AlertSettings, AppDomainRow,
    AppUsageSeries, AwaySummary, ConnectionRow, DataPlanConfig, Database, FwRuleRow, GroupBy,
    GroupRow, UsageQueryError, UsageResolution,
};
use nettle_rules::AutoRule;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;

use crate::auto_rules::AutoRules;
use crate::computer_limit::{ComputerLimit, Rates};
use crate::lock::Lock;
use crate::presets;
use crate::protection::{AnswerDuration, CountrySettings, Mode, Protection};
use crate::runner::now_utc_secs;
use crate::service_scm::grant_interactive_read_acl;
use crate::sites::{Sites, SitesSettings};
use crate::speed_limits::{SpeedLimit, SpeedManager, SpeedStatus};

pub const MAX_USAGE_POINTS: usize = 5000;
pub const FW_WRITE_RATE_LIMIT_PER_MIN: usize = 20;

pub trait ClientProcessVerifier: Send + Sync {
    fn verify_peer(&self, peer: Option<SocketAddr>, api_port: u16) -> Result<String, String>;
}

pub struct WindowsClientProcessVerifier(pub Option<u32>);

impl ClientProcessVerifier for WindowsClientProcessVerifier {
    fn verify_peer(&self, peer: Option<SocketAddr>, api_port: u16) -> Result<String, String> {
        let Some(peer_addr) = peer else {
            return Err("Missing TCP peer address for firewall write request".to_string());
        };
        let pid = lookup_loopback_peer_pid(peer_addr, api_port)
            .ok_or_else(|| "Could not identify client PID via GetExtendedTcpTable".to_string())?;
        if self.0.is_some_and(|expected| expected != pid) {
            return Err("Portable mode accepts firewall changes only from its launching UI".into());
        }
        let exe_path = AppIdentifier::new().resolve(pid).exe_path;
        let install_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let dev_override = std::env::var("NETTLE_DEV_ALLOW_UI_PATH").ok();

        if !is_allowed_ui_exe(&exe_path, install_dir.as_deref(), dev_override.as_deref()) {
            let expected_dir = install_dir
                .as_deref()
                .map(|d| d.display().to_string())
                .unwrap_or_else(|| r"C:\Program Files\Nettle".to_string());
            return Err(format!(
                "Firewall change refused: caller '{}' (PID {}) is not the installed Nettle UI in '{}'.",
                exe_path, pid, expected_dir
            ));
        }
        Ok(exe_path)
    }
}

pub fn is_allowed_ui_exe(
    caller_exe: &str,
    service_install_dir: Option<&Path>,
    dev_override: Option<&str>,
) -> bool {
    #[cfg(debug_assertions)]
    if let Some(override_path) = dev_override.map(str::trim).filter(|s| !s.is_empty()) {
        if caller_exe.eq_ignore_ascii_case(override_path) {
            return true;
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = dev_override;

    let caller = Path::new(caller_exe);
    let file_name = caller
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let valid_name = matches!(file_name.as_str(), "nettle.exe" | "nettle-ui.exe" | "ui.exe");
    if !valid_name {
        return false;
    }

    match (caller.parent(), service_install_dir) {
        (Some(parent), Some(dir)) => {
            let p_str = parent.to_string_lossy().trim_end_matches(['\\', '/']).to_ascii_lowercase();
            let d_str = dir.to_string_lossy().trim_end_matches(['\\', '/']).to_ascii_lowercase();
            !d_str.is_empty() && p_str == d_str
        }
        _ => false,
    }
}

fn lookup_loopback_peer_pid(peer: SocketAddr, api_port: u16) -> Option<u32> {
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    let SocketAddr::V4(v4) = peer else {
        return None;
    };
    let peer_port_net = v4.port().to_be() as u32;
    let api_port_net = api_port.to_be() as u32;
    let loopback_net = u32::from(Ipv4Addr::LOCALHOST).to_be();

    let mut size = 0u32;
    let res = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res != ERROR_INSUFFICIENT_BUFFER.0 && res != 0 {
        return None;
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let res2 = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res2 != 0 {
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let num = table.dwNumEntries as usize;
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), num) };
    for row in rows {
        if row.dwLocalAddr == loopback_net
            && (row.dwLocalPort & 0xFFFF) == peer_port_net
            && (row.dwRemotePort & 0xFFFF) == api_port_net
        {
            return Some(row.dwOwningPid);
        }
    }
    None
}

#[derive(Clone)]
pub struct ApiState {
    pub devices: Arc<crate::devices::DeviceManager>,
    pub token: Arc<String>,
    pub port: u16,
    pub started_at: Instant,
    pub db_path: PathBuf,
    pub read_db: Arc<Mutex<Database>>,
    pub write_db: Arc<Mutex<Database>>,
    pub ring_buffer: Arc<Mutex<LiveRingBuffer>>,
    pub capture_running: Arc<AtomicBool>,
    pub dropped_events: Arc<AtomicU64>,
    pub live_tx: broadcast::Sender<LiveTick>,
    pub alert_tx: broadcast::Sender<AlertRow>,
    pub dns_map: Arc<Mutex<DnsMap>>,
    pub rdns: Arc<ReverseDnsWorker>,
    pub geoip: Arc<Mutex<GeoIpReader>>,
    pub fw: Arc<FirewallManager>,
    pub client_verifier: Arc<dyn ClientProcessVerifier>,
    pub fw_rate_limiter: Arc<Mutex<VecDeque<Instant>>>,
    pub speed_limits: Arc<SpeedManager>,
    pub priorities: Arc<crate::priorities::Priorities>,
    pub computer_limit: Arc<ComputerLimit>,
    pub modes: Arc<crate::modes::Modes>,
    pub auto_rules: Arc<AutoRules>,
    pub protection: Arc<Protection>,
    pub sites: Arc<Sites>,
    pub lock: Arc<Lock>,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

pub(crate) fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

pub fn default_token_path() -> PathBuf {
    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    program_data.join("Nettle").join("api.token")
}

pub fn load_or_create_token(path: &Path) -> Result<String, String> {
    if path.exists() {
        let existing = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read token file {}: {e}", path.display()))?;
        let trimmed = existing.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create {}: {e}", parent.display()))?;
        }
    }

    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();

    std::fs::write(path, &token)
        .map_err(|e| format!("Failed to write token file {}: {e}", path.display()))?;

    // Best-effort grant read access to Interactive Users (may fail in unprivileged test runs).
    let _ = grant_interactive_read_acl(path);

    Ok(token)
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len() != b_bytes.len() {
        return false;
    }
    bool::from(a_bytes.ct_eq(b_bytes))
}

async fn security_middleware(
    State(state): State<ApiState>,
    req: Request,
    next: Next,
) -> Response {
    if req.headers().contains_key(header::ORIGIN) {
        return json_error(StatusCode::FORBIDDEN, "Origin header is not allowed");
    }

    let expected_ip = format!("127.0.0.1:{}", state.port);
    let expected_localhost = format!("localhost:{}", state.port);
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| h == expected_ip || h == expected_localhost);

    if !host_ok {
        return json_error(StatusCode::FORBIDDEN, "Invalid Host header");
    }

    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let Some(auth) = auth_header.and_then(|v| v.strip_prefix("Bearer ")) else {
        return json_error(StatusCode::UNAUTHORIZED, "Missing or invalid Bearer token");
    };

    if !constant_time_eq_str(auth, state.token.as_str()) {
        return json_error(StatusCode::UNAUTHORIZED, "Unauthorized");
    }

    next.run(req).await
}

/// What is still possible while Nettle is locked, besides looking. Everything else that is not a GET
/// counts as a change, so a new request is refused until it is added here.
fn works_while_locked(path: &str) -> bool {
    // These check for themselves who asks.
    path == "/v1/commands"
        || path.starts_with("/v1/lock/")
        // The app on this PC needs it for the managing PC to reach it.
        || path == "/v1/remote-access"
        || matches!(path, "/v1/ui/seen" | "/v1/devices/scan")
        || (path.starts_with("/v1/alerts/") && (path.ends_with("/read") || path.ends_with("/dismiss")))
}

async fn lock_middleware(State(state): State<ApiState>, req: Request, next: Next) -> Response {
    let only_looks = matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD);
    if !only_looks && !works_while_locked(req.uri().path()) && state.lock.is_closed() {
        return locked_error();
    }
    next.run(req).await
}

pub(crate) fn locked_error() -> Response {
    json_error_code(StatusCode::LOCKED, "locked", nettle_lock::LOCKED)
}

pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/v1/devices", get(get_devices))
        .route("/v1/devices/select", post(device_select))
        .route("/v1/devices/scan", post(device_scan))
        .route("/v1/devices/preferences", axum::routing::put(device_preferences))
        .route("/v1/devices/rename", post(device_rename))
        .route("/v1/status", get(get_status))
        .route("/v1/apps", get(get_apps))
        .route("/v1/apps/{id}/domains", get(get_app_domains))
        .route("/v1/apps/{id}/related", get(get_app_related))
        .route("/v1/usage", get(get_usage))
        .route("/v1/connections", get(get_connections))
        .route("/v1/groups", get(get_groups))
        .route("/v1/enrichment/status", get(get_enrichment_status))
        .route("/v1/enrichment/settings", axum::routing::put(put_enrichment_settings))
        .route("/v1/live", get(ws_live))
        .route("/v1/alerts", get(get_alerts))
        .route("/v1/alerts/live", get(ws_alerts_live))
        .route("/v1/alerts/{id}/read", post(post_alert_read))
        .route("/v1/alerts/{id}/dismiss", post(post_alert_dismiss))
        .route("/v1/alerts/apps/{app_id}/mute", post(post_alert_app_mute))
        .route("/v1/alerts/muted", get(get_alert_muted_apps))
        .route(
            "/v1/alerts/settings",
            get(get_alert_settings).put(put_alert_settings),
        )
        .route("/v1/data-plan", get(get_data_plan).put(put_data_plan))
        .route("/v1/data-plan/reset", post(post_data_plan_reset))
        .route("/v1/alerts/learning/reset", post(post_reset_learning))
        .route("/v1/ui/seen", post(post_ui_seen))
        .route("/v1/firewall/status", get(get_firewall_status))
        .route(
            "/v1/firewall/rules",
            get(get_firewall_rules).post(post_firewall_rule),
        )
        .route(
            "/v1/firewall/rules/{id}",
            patch(patch_firewall_rule).delete(delete_firewall_rule),
        )
        .route("/v1/firewall/drift/adopt", post(post_firewall_drift_adopt))
        .route("/v1/firewall/drift/remove", post(post_firewall_drift_remove))
        .route("/v1/firewall/panic", post(post_firewall_panic))
        .route("/v1/firewall/presets", get(get_firewall_presets))
        .route("/v1/firewall/presets/{id}", post(post_firewall_preset))
        .route("/v1/firewall/policy-check", get(get_firewall_policy_check))
        .route("/v1/firewall/log", get(get_firewall_log))
        .route("/v1/remote-access", axum::routing::put(put_remote_access))
        .route("/v1/speed-limits", get(get_speed_limits).put(put_speed_limit))
        .route("/v1/speed-limit-groups", axum::routing::put(put_speed_limit_group))
        .route("/v1/speed-limit-groups/{id}/related", get(get_speed_group_related))
        .route("/v1/computer-limit", get(get_computer_limit).put(put_computer_limit))
        .route("/v1/modes", get(get_modes).put(save_mode))
        .route("/v1/modes/start", post(start_mode))
        .route("/v1/modes/stop", post(stop_mode))
        .route("/v1/modes/normal", post(normal_mode))
        .route("/v1/priorities", get(get_priorities).put(set_priorities))
        .route("/v1/auto-rules", get(get_auto_rules).post(post_auto_rule))
        .route("/v1/auto-rules/{id}", axum::routing::put(put_auto_rule).delete(delete_auto_rule))
        .route("/v1/countries", get(get_countries).put(put_countries))
        .route("/v1/ask", get(get_ask).put(put_ask))
        .route("/v1/ask/answer", post(post_ask_answer))
        .route("/v1/ask/forget", post(post_ask_forget))
        .route("/v1/vpn-guard", get(get_vpn_guard).put(put_vpn_guard))
        .route("/v1/sites", get(get_sites).put(put_sites))
        .route("/v1/sites/check", get(get_site_check))
        .merge(crate::remote_commands::routes())
        .layer(middleware::from_fn_with_state(state.clone(), lock_middleware))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state)
}

pub async fn bind_api(port: u16) -> Result<tokio::net::TcpListener, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Failed to bind API server on {addr}: {e}"))
}

pub async fn serve_api(
    listener: tokio::net::TcpListener,
    state: ApiState,
    shutdown: Arc<AtomicBool>,
) -> Result<(), String> {
    tracing::info!(port = state.port, "Local HTTP/WS API listening");
    let devices = state.devices.clone();
    let scheduler_shutdown = shutdown.clone();
    let scheduler = tokio::spawn(async move {
        while !scheduler_shutdown.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let devices = devices.clone();
            let _ = tokio::task::spawn_blocking(move || devices.tick()).await;
        }
    });
    let router = build_router(state);
    let result = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        while !shutdown.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|e| format!("API server error: {e}"));
    scheduler.abort();
    result
}

#[derive(Serialize)]
struct StatusResponse {
    version: &'static str,
    uptime_secs: u64,
    capture_running: bool,
    dropped_events: u64,
    db_size_bytes: u64,
}

async fn get_status(State(state): State<ApiState>) -> Response {
    let db_size_bytes = std::fs::metadata(&state.db_path)
        .map(|m| m.len())
        .unwrap_or(0);
    Json(StatusResponse {
        version: env!("CARGO_PKG_VERSION"),
        uptime_secs: state.started_at.elapsed().as_secs(),
        capture_running: state.capture_running.load(Ordering::Relaxed),
        dropped_events: state.dropped_events.load(Ordering::Relaxed),
        db_size_bytes,
    })
    .into_response()
}

#[derive(Serialize)]
struct AppApiRow {
    app_id: i64,
    name: String,
    exe_path: String,
    today_bytes_down: u64,
    today_bytes_up: u64,
    down_bps: u64,
    up_bps: u64,
}

async fn get_apps(State(state): State<ApiState>) -> Response {
    let now = now_utc_secs();
    let tz = local_tz_offset_secs();

    let db_rows = match state.read_db.lock().unwrap().read_apps_with_today_totals(now, tz) {
        Ok(r) => r,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };

    let live = state
        .ring_buffer
        .lock()
        .unwrap()
        .snapshot_second(now.saturating_sub(1), 0);

    let mut rates_by_exe = std::collections::HashMap::new();
    for app in live.apps {
        rates_by_exe.insert(app.exe_path, (app.down_bps, app.up_bps));
    }

    let mut out: Vec<AppApiRow> = db_rows
        .into_iter()
        .map(|row| {
            let (down_bps, up_bps) = rates_by_exe.get(&row.exe_path).copied().unwrap_or((0, 0));
            AppApiRow {
                app_id: row.app_id,
                name: row.name,
                exe_path: row.exe_path,
                today_bytes_down: row.today_bytes_down,
                today_bytes_up: row.today_bytes_up,
                down_bps,
                up_bps,
            }
        })
        .collect();

    out.sort_by(|a, b| {
        (b.down_bps + b.up_bps)
            .cmp(&(a.down_bps + a.up_bps))
            .then_with(|| (b.today_bytes_down + b.today_bytes_up).cmp(&(a.today_bytes_down + a.today_bytes_up)))
    });

    Json(out).into_response()
}

#[derive(Deserialize)]
struct UsageQuery {
    from: Option<i64>,
    to: Option<i64>,
    resolution: Option<String>,
    app_id: Option<i64>,
}

#[derive(Serialize)]
struct UsageResponse {
    resolution: UsageResolution,
    from: i64,
    to: i64,
    series: Vec<AppUsageSeries>,
}

async fn get_usage(State(state): State<ApiState>, Query(q): Query<UsageQuery>) -> Response {
    let now = now_utc_secs();
    let to = q.to.unwrap_or(now);
    let from = q.from.unwrap_or_else(|| to - 3600);

    if from >= to {
        return json_error(StatusCode::BAD_REQUEST, "'from' must be less than 'to'");
    }

    let resolution = match &q.resolution {
        Some(raw) => match UsageResolution::parse(raw) {
            Some(r) => r,
            None => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "Invalid resolution; expected 1m, 1h, or 1d",
                )
            }
        },
        None => UsageResolution::pick_auto(from, to),
    };

    let res = state.read_db.lock().unwrap().read_usage_with_live(
        from,
        to,
        resolution,
        q.app_id,
        MAX_USAGE_POINTS,
        now,
        local_tz_offset_secs(),
    );

    match res {
        Ok(series) => Json(UsageResponse {
            resolution,
            from,
            to,
            series,
        })
        .into_response(),
        Err(UsageQueryError::TooManyPoints) => json_error(
            StatusCode::BAD_REQUEST,
            format!("Query exceeds {MAX_USAGE_POINTS} points; use a coarser resolution or narrower time range"),
        ),
        Err(UsageQueryError::Storage(err)) => {
            json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
        }
    }
}

#[derive(Deserialize)]
struct ConnectionsQuery {
    app_id: i64,
    day: Option<i64>,
}

async fn get_connections(
    State(state): State<ApiState>,
    Query(q): Query<ConnectionsQuery>,
) -> Response {
    let day_ts = q
        .day
        .or_else(|| Some(local_midnight_utc(now_utc_secs(), local_tz_offset_secs())));
    let res = state
        .read_db
        .lock()
        .unwrap()
        .read_connections(q.app_id, day_ts, 500);

    match res {
        Ok(rows) => Json::<Vec<ConnectionRow>>(rows).into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[derive(Deserialize)]
struct AppDomainsQuery {
    day: Option<i64>,
}

async fn get_app_domains(
    State(state): State<ApiState>,
    AxumPath(app_id): AxumPath<i64>,
    Query(q): Query<AppDomainsQuery>,
) -> Response {
    let res = state
        .read_db
        .lock()
        .unwrap()
        .read_app_domains(app_id, q.day, 200);
    match res {
        Ok(rows) => Json::<Vec<AppDomainRow>>(rows).into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[derive(Deserialize)]
struct GroupsQuery {
    by: String,
    from: Option<i64>,
    to: Option<i64>,
    app_id: Option<i64>,
}

async fn get_groups(State(state): State<ApiState>, Query(q): Query<GroupsQuery>) -> Response {
    let Some(by) = GroupBy::parse(&q.by) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Invalid 'by'; expected host, country, asn, port, or protocol",
        );
    };
    let now = now_utc_secs();
    let to = q.to.unwrap_or(now);
    let from = q.from.unwrap_or_else(|| local_midnight_utc(now, local_tz_offset_secs()));
    if from > to {
        return json_error(StatusCode::BAD_REQUEST, "'from' must be <= 'to'");
    }

    let res = state
        .read_db
        .lock()
        .unwrap()
        .read_groups(by, from, to, q.app_id, 200);
    match res {
        Ok(rows) => Json::<Vec<GroupRow>>(rows).into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[derive(Serialize)]
struct EnrichmentStatusResponse {
    geoip: GeoIpStatus,
    rdns_queue_depth: usize,
    rdns_cache_size: usize,
    dns_cache_size: usize,
    dropped_lookups: usize,
}

async fn get_enrichment_status(State(state): State<ApiState>) -> Response {
    let geoip = state.geoip.lock().unwrap().status();
    let dns_cache_size = state.dns_map.lock().unwrap().len();
    Json(EnrichmentStatusResponse {
        geoip,
        rdns_queue_depth: state.rdns.queue_depth(),
        rdns_cache_size: state.rdns.cache_len(),
        dns_cache_size,
        dropped_lookups: state.rdns.dropped_lookups(),
    })
    .into_response()
}

/// The app cannot write this file itself: it is in a folder that belongs to the service.
async fn put_enrichment_settings(Json(body): Json<crate::runner::EnrichmentConfigFile>) -> Response {
    match crate::runner::save_enrichment_config(&crate::runner::enrichment_config_path(), &body) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, format!("The privacy settings could not be saved: {e}")),
    }
}

async fn ws_live(ws: WebSocketUpgrade, State(state): State<ApiState>) -> Response {
    ws.on_upgrade(move |socket| handle_ws_live(socket, state))
}

async fn handle_ws_live(mut socket: WebSocket, state: ApiState) {
    let mut rx = state.live_tx.subscribe();
    while let Ok(tick) = rx.recv().await {
        let Ok(payload) = serde_json::to_string(&tick) else {
            continue;
        };
        if socket.send(Message::Text(payload.into())).await.is_err() {
            break;
        }
    }
}

#[derive(Deserialize)]
struct AlertsQueryParams {
    since: Option<i64>,
    unread: Option<bool>,
    kind: Option<String>,
    limit: Option<usize>,
}

#[derive(Serialize)]
struct AlertsResponse {
    alerts: Vec<AlertRow>,
    unread_count: usize,
    baseline_started_at: i64,
    baseline_ends_at: i64,
}

async fn get_alerts(
    State(state): State<ApiState>,
    Query(q): Query<AlertsQueryParams>,
) -> Response {
    let db = state.read_db.lock().unwrap();
    let query = AlertQuery {
        since: q.since,
        unread_only: q.unread.unwrap_or(false),
        kind: q.kind.filter(|k| !k.is_empty()),
        limit: q.limit.unwrap_or(100),
    };
    let alerts = match db.read_alerts(&query) {
        Ok(rows) => rows,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let unread_count = db.unread_alert_count().unwrap_or(0);
    let settings = db.read_alert_settings().unwrap_or_default();
    let baseline_started_at = db
        .get_meta("baseline_started_at")
        .ok()
        .flatten()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or_else(now_utc_secs);
    let baseline_ends_at = baseline_started_at + settings.new_host_baseline_days * 86400;

    Json(AlertsResponse {
        alerts,
        unread_count,
        baseline_started_at,
        baseline_ends_at,
    })
    .into_response()
}

async fn ws_alerts_live(State(state): State<ApiState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| handle_ws_alerts(socket, state.alert_tx.subscribe()))
}

async fn handle_ws_alerts(mut socket: WebSocket, mut rx: broadcast::Receiver<AlertRow>) {
    loop {
        match rx.recv().await {
            Ok(alert) => {
                let Ok(mut alert) = serde_json::to_value(&alert) else {
                    continue;
                };
                // A question about a new program, which is not saved.
                if alert["kind"] == "ask" {
                    (alert["path"], alert["name"]) = (alert["exe_path"].clone(), alert["app_name"].clone());
                }
                let json = alert.to_string();
                if socket.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

async fn post_alert_read(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let db = state.write_db.lock().unwrap();
    match db.mark_alert_read(id, now_utc_secs()) {
        Ok(true) => Json(serde_json::json!({ "ok": true })).into_response(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Alert not found"),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn post_alert_dismiss(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    let db = state.write_db.lock().unwrap();
    match db.dismiss_alert(id, now_utc_secs()) {
        Ok(true) => Json(serde_json::json!({ "ok": true })).into_response(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Alert not found"),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct MuteBody {
    muted: bool,
}

async fn post_alert_app_mute(
    State(state): State<ApiState>,
    AxumPath(app_id): AxumPath<i64>,
    Json(body): Json<MuteBody>,
) -> Response {
    let db = state.write_db.lock().unwrap();
    match db.set_app_muted(app_id, body.muted, now_utc_secs()) {
        Ok(true) => Json(serde_json::json!({ "ok": true, "muted": body.muted })).into_response(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "App not found"),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_alert_muted_apps(State(state): State<ApiState>) -> Response {
    let db = state.read_db.lock().unwrap();
    match db.read_app_alert_prefs() {
        Ok(rows) => Json(serde_json::json!({ "muted_apps": rows })).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_alert_settings(State(state): State<ApiState>) -> Response {
    let db = state.read_db.lock().unwrap();
    match db.read_alert_settings() {
        Ok(settings) => Json(settings).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn put_alert_settings(
    State(state): State<ApiState>,
    Json(settings): Json<AlertSettings>,
) -> Response {
    let mut db = state.write_db.lock().unwrap();
    match db.write_alert_settings(&settings, now_utc_secs()) {
        Ok(()) => Json(settings).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn post_reset_learning(State(state): State<ApiState>) -> Response {
    let db = state.write_db.lock().unwrap();
    let now = now_utc_secs();
    match db.reset_learning_period(now) {
        Ok(()) => Json(serde_json::json!({ "ok": true, "baseline_started_at": now })).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize, Default)]
struct UiSeenBody {
    #[serde(default)]
    record_only: bool,
}

#[derive(Serialize)]
struct UiSeenResponse {
    away_summary: Option<AwaySummary>,
}

async fn post_ui_seen(
    State(state): State<ApiState>,
    body: Option<Json<UiSeenBody>>,
) -> Response {
    let now = now_utc_secs();
    let record_only = body.map(|b| b.record_only).unwrap_or(false);
    let db = state.write_db.lock().unwrap();
    let prev = db
        .get_meta("last_ui_seen_at")
        .ok()
        .flatten()
        .and_then(|s| s.parse::<i64>().ok());

    let away_summary = if !record_only {
        if let Some(prev_ts) = prev {
            if now.saturating_sub(prev_ts) > 3600 {
                db.read_away_summary(prev_ts, now).ok()
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    if let Err(e) = db.set_meta("last_ui_seen_at", &now.to_string(), now) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    Json(UiSeenResponse { away_summary }).into_response()
}

pub(crate) fn json_error_code(status: StatusCode, code: &str, msg: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": msg.into(), "code": code })),
    )
        .into_response()
}

/// Returns the path of the calling program, which was checked.
pub(crate) fn check_fw_write_guard(
    state: &ApiState,
    peer: Option<SocketAddr>,
) -> Result<String, Response> {
    let caller = state.client_verifier.verify_peer(peer, state.port).map_err(|reason| {
        tracing::warn!(reason = %reason, "Firewall write rejected by client process check");
        let db = state.write_db.lock().unwrap();
        let _ = db.append_fw_log(
            now_utc_secs(),
            "reconcile",
            None,
            &format!("Rejected firewall write: {reason}"),
            "service",
        );
        json_error_code(StatusCode::FORBIDDEN, "client_not_authorized", reason)
    })?;

    let mut rl = state.fw_rate_limiter.lock().unwrap();
    let now = Instant::now();
    while let Some(&front) = rl.front() {
        if now.duration_since(front) >= Duration::from_secs(60) {
            rl.pop_front();
        } else {
            break;
        }
    }
    if rl.len() >= FW_WRITE_RATE_LIMIT_PER_MIN {
        tracing::warn!("Firewall write rate limit exceeded");
        let db = state.write_db.lock().unwrap();
        let _ = db.append_fw_log(
            now_utc_secs(),
            "reconcile",
            None,
            "Rejected firewall write: rate limit exceeded",
            "service",
        );
        return Err(json_error_code(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many firewall changes; please wait a minute.",
        ));
    }
    rl.push_back(now);
    Ok(caller)
}

async fn get_speed_limits(State(state): State<ApiState>) -> Json<SpeedStatus> {
    let manager = Arc::clone(&state.speed_limits);
    // File verification is intentionally outside the async executor.
    Json(tokio::task::spawn_blocking(move || manager.status()).await.unwrap_or_else(|_| SpeedStatus {
        limits: Vec::new(), available: false, error: Some("Speed limiter status unavailable.".into()),
    }))
}

async fn put_speed_limit(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(limit): Json<SpeedLimit>,
) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    let app = {
        let db = state.read_db.lock().unwrap_or_else(|e| e.into_inner());
        match db.read_app_by_id(limit.app_id) {
            Ok(app) => app,
            Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    };
    let manager = Arc::clone(&state.speed_limits);
    match tokio::task::spawn_blocking(move || manager.set(limit, app)).await {
        Ok(Ok(status)) => Json(status).into_response(),
        Ok(Err(error)) => json_error(StatusCode::BAD_REQUEST, error),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "Speed limiter task failed."),
    }
}

/// For work that waits for the driver, the firewall or the disk.
async fn in_background<T: Serialize + Send + 'static>(work: impl FnOnce() -> Result<T, String> + Send + 'static) -> Response {
    match tokio::task::spawn_blocking(work).await {
        Ok(Ok(answer)) => Json(answer).into_response(),
        Ok(Err(error)) => json_error(StatusCode::BAD_REQUEST, error),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "The change failed."),
    }
}

async fn get_computer_limit(State(state): State<ApiState>) -> Response {
    in_background(move || Ok(state.computer_limit.status())).await
}

async fn put_computer_limit(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(rates): Json<Rates>,
) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    in_background(move || state.computer_limit.set(rates)).await
}

type Peer = Option<axum::Extension<ConnectInfo<SocketAddr>>>;

/// A change of who may connect.
async fn change_protection<T: Serialize + Send + 'static>(
    state: ApiState,
    peer: Peer,
    change: impl FnOnce(&Protection) -> Result<T, String> + Send + 'static,
) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    in_background(move || change(&state.protection)).await
}

async fn get_countries(State(state): State<ApiState>) -> Response {
    in_background(move || Ok(state.protection.countries())).await
}

async fn put_countries(State(state): State<ApiState>, peer: Peer, Json(body): Json<CountrySettings>) -> Response {
    change_protection(state, peer, move |p| p.set_countries(body)).await
}

async fn get_ask(State(state): State<ApiState>) -> Response {
    in_background(move || Ok(state.protection.ask())).await
}

#[derive(Deserialize)]
struct AskBody {
    mode: Mode,
}

async fn put_ask(State(state): State<ApiState>, peer: Peer, Json(body): Json<AskBody>) -> Response {
    change_protection(state, peer, move |p| p.set_ask(body.mode)).await
}

#[derive(Deserialize)]
struct AnswerBody {
    path: String,
    allow: bool,
    r#for: AnswerDuration,
}

async fn post_ask_answer(State(state): State<ApiState>, peer: Peer, Json(body): Json<AnswerBody>) -> Response {
    change_protection(state, peer, move |p| p.answer(&body.path, body.allow, body.r#for)).await
}

#[derive(Deserialize)]
struct ForgetBody {
    path: String,
}

async fn post_ask_forget(State(state): State<ApiState>, peer: Peer, Json(body): Json<ForgetBody>) -> Response {
    change_protection(state, peer, move |p| p.forget(&body.path)).await
}

async fn get_vpn_guard(State(state): State<ApiState>) -> Response {
    in_background(move || Ok(state.protection.guard())).await
}

#[derive(Deserialize)]
struct GuardBody {
    enabled: bool,
    adapter: Option<String>,
    #[serde(default)]
    programs: Vec<String>,
    #[serde(default = "yes")]
    allow_lan: bool,
}

pub(crate) fn yes() -> bool {
    true
}

async fn put_vpn_guard(State(state): State<ApiState>, peer: Peer, Json(body): Json<GuardBody>) -> Response {
    change_protection(state, peer, move |p| p.set_guard(body.enabled, body.adapter.as_deref(), body.programs, body.allow_lan)).await
}

async fn get_sites(State(state): State<ApiState>) -> Response {
    in_background(move || Ok(state.sites.status())).await
}

async fn put_sites(State(state): State<ApiState>, peer: Peer, Json(body): Json<SitesSettings>) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    in_background(move || state.sites.set(body)).await
}

#[derive(Deserialize)]
struct SiteQuery {
    name: String,
}

async fn get_site_check(State(state): State<ApiState>, Query(query): Query<SiteQuery>) -> Response {
    in_background(move || state.sites.check(&query.name)).await
}

async fn get_modes(State(state): State<ApiState>) -> Response {
    in_background(move || Ok(state.modes.status())).await
}

async fn get_priorities(State(state): State<ApiState>) -> Response {
    in_background(move || Ok(state.priorities.status())).await
}

async fn save_mode(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(mode): Json<crate::modes::Mode>,
) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    in_background(move || state.modes.save(mode)).await
}

async fn start_mode(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(start): Json<crate::modes::Start>,
) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    in_background(move || state.modes.start(start)).await
}

async fn normal_mode(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    in_background(move || state.modes.normal()).await
}

async fn stop_mode(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    in_background(move || state.modes.stop()).await
}

async fn set_priorities(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(config): Json<crate::priorities::Config>,
) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    in_background(move || state.priorities.set(config)).await
}

async fn get_auto_rules(State(state): State<ApiState>) -> Response {
    in_background(move || Ok(state.auto_rules.list())).await
}

async fn post_auto_rule(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(rule): Json<AutoRule>,
) -> Response {
    save_auto_rule(state, peer, AutoRule { id: 0, ..rule }).await
}

async fn put_auto_rule(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(id): AxumPath<i64>,
    Json(rule): Json<AutoRule>,
) -> Response {
    if id == 0 {
        return json_error(StatusCode::BAD_REQUEST, "This automatic rule does not exist.");
    }
    save_auto_rule(state, peer, AutoRule { id, ..rule }).await
}

async fn save_auto_rule(state: ApiState, peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>, rule: AutoRule) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    in_background(move || state.auto_rules.save(rule)).await
}

async fn delete_auto_rule(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    in_background(move || state.auto_rules.delete(id).map(|()| serde_json::json!({}))).await
}

/// What to say when a block made by hand ends, but an automatic rule goes on blocking the app.
pub(crate) fn still_blocked_note(state: &ApiState, exe_path: &str) -> Option<String> {
    let rule = state.auto_rules.blocked_by(exe_path)?;
    Some(format!("An automatic rule still blocks this app now: {rule}."))
}

#[derive(Deserialize)]
struct SpeedGroupRequest {
    root_id: i64,
    #[serde(default)]
    helper_paths: Vec<String>,
    upload_bps: Option<u64>,
    download_bps: Option<u64>,
}

fn speed_group_candidates(state: &ApiState, root: &nettle_core::storage::AppInfoRow, known: &[nettle_core::storage::AppInfoRow]) -> Vec<RelatedAppExe> {
    let rows: Vec<_> = known.iter().map(|a| (a.id, a.name.clone(), a.exe_path.clone())).collect();
    let mut related = find_related_exes(&root.exe_path, &rows, state.fw.install_dir.as_deref());
    // Steam can launch games as descendants. Keep library games out of the
    // default helper selection, including libraries inside the Steam folder.
    if std::path::Path::new(&root.exe_path).file_name().is_some_and(|n| n.eq_ignore_ascii_case("steam.exe")) {
        if let Some(parent) = std::path::Path::new(&root.exe_path).parent() {
            let prefix = format!("{}\\", parent.display().to_string().trim_end_matches(['\\', '/']).replace('/', "\\").to_lowercase());
            related.retain(|r| {
                let path = r.exe_path.replace('/', "\\").to_lowercase();
                path.starts_with(&prefix) && !path[prefix.len()..].starts_with("steamapps\\") && !path[prefix.len()..].starts_with("userdata\\")
            });
        }
    }
    // Keep previously selected helpers editable even after their processes exit.
    let saved = state.speed_limits.group_members(root.id);
    for app in known.iter().filter(|a| saved.contains(&a.id)) {
        if !related.iter().any(|r| r.app_id == Some(app.id)) {
            related.push(RelatedAppExe { app_id: Some(app.id), name: app.name.clone(), exe_path: app.exe_path.clone(), reason: "saved_group".into() });
        }
    }
    related
}

async fn get_speed_group_related(State(state): State<ApiState>, AxumPath(id): AxumPath<i64>) -> Response {
    let result = tokio::task::spawn_blocking(move || -> Result<Vec<RelatedAppExe>, String> {
        let (root, known) = {
            let db = state.read_db.lock().unwrap_or_else(|e| e.into_inner());
            let root = db.read_app_by_id(id).map_err(|e| e.to_string())?.ok_or("Application not found.")?;
            let known = db.read_all_app_infos().map_err(|e| e.to_string())?;
            (root, known)
        };
        Ok(speed_group_candidates(&state, &root, &known).into_iter().filter(|r| {
            crate::speed_limits::validate_app(&nettle_core::storage::AppInfoRow {
                id: r.app_id.unwrap_or(1), name: r.name.clone(), exe_path: r.exe_path.clone(),
            }).is_ok()
        }).collect())
    }).await;
    match result {
        Ok(Ok(related)) => Json(serde_json::json!({ "related": related })).into_response(),
        Ok(Err(error)) => json_error(StatusCode::BAD_REQUEST, error),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "Speed group discovery failed."),
    }
}

async fn put_speed_limit_group(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<SpeedGroupRequest>,
) -> Response {
    if let Err(response) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return response;
    }
    if body.root_id <= 0 || body.helper_paths.len() >= 64 {
        return json_error(StatusCode::BAD_REQUEST, "Invalid speed limit group.");
    }
    let result = tokio::task::spawn_blocking(move || -> Result<SpeedStatus, String> {
        let (root, known) = {
            let db = state.read_db.lock().unwrap_or_else(|e| e.into_inner());
            let root = db.read_app_by_id(body.root_id).map_err(|e| e.to_string())?.ok_or("Application not found.")?;
            let known = db.read_all_app_infos().map_err(|e| e.to_string())?;
            (root, known)
        };
        let mut apps = vec![root.clone()];
        if (body.upload_bps.is_some() || body.download_bps.is_some()) && !body.helper_paths.is_empty() {
            let related = speed_group_candidates(&state, &root, &known);
            let normalize = |p: &str| p.replace('/', "\\").to_lowercase();
            let mut selected = std::collections::HashSet::new();
            for path in body.helper_paths {
                let key = normalize(&path);
                if !selected.insert(key.clone()) { continue; }
                let helper = related.iter().find(|r| normalize(&r.exe_path) == key)
                    .ok_or("A selected helper is no longer detected. Refresh the selection and try again.")?;
                let candidate = nettle_core::storage::AppInfoRow { id: helper.app_id.unwrap_or(1), name: helper.name.clone(), exe_path: helper.exe_path.clone() };
                crate::speed_limits::validate_app(&candidate)?;
                if helper.app_id.is_some() {
                    apps.push(candidate);
                } else {
                    let mut db = state.write_db.lock().unwrap_or_else(|e| e.into_inner());
                    apps.push(db.ensure_app_for_exe(&helper.exe_path, &helper.name, now_utc_secs()).map_err(|e| e.to_string())?);
                }
            }
        }
        state.speed_limits.set_group(body.root_id, apps, body.upload_bps, body.download_bps)
    }).await;
    match result {
        Ok(Ok(status)) => Json(status).into_response(),
        Ok(Err(error)) => json_error(StatusCode::BAD_REQUEST, error),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "Speed group task failed."),
    }
}

#[derive(Serialize)]
struct FirewallStatusResponse {
    backend_ok: bool,
    active_profile_enabled: bool,
    domain_enabled: bool,
    private_enabled: bool,
    public_enabled: bool,
    gp_override: bool,
    third_party_firewalls: Vec<String>,
    drift: Vec<nettle_core::firewall::DriftRule>,
    last_error: Option<String>,
    lockdown_active: bool,
}

async fn get_firewall_status(State(state): State<ApiState>) -> Response {
    let report = state.fw.last_report.lock().unwrap().clone();
    match state.fw.backend.status() {
        Ok(st) => Json(FirewallStatusResponse {
            backend_ok: report.last_error.is_none(),
            active_profile_enabled: st.active_profile_enabled(),
            domain_enabled: st.domain_enabled,
            private_enabled: st.private_enabled,
            public_enabled: st.public_enabled,
            gp_override: st.gp_override,
            third_party_firewalls: st.third_party_firewalls,
            drift: report.drift,
            last_error: report.last_error,
            lockdown_active: false,
        })
        .into_response(),
        Err(err) => Json(FirewallStatusResponse {
            backend_ok: false,
            active_profile_enabled: false,
            domain_enabled: false,
            private_enabled: false,
            public_enabled: false,
            gp_override: false,
            third_party_firewalls: Vec::new(),
            drift: report.drift,
            last_error: Some(err.0),
            lockdown_active: false,
        })
        .into_response(),
    }
}

async fn get_data_plan(State(state): State<ApiState>) -> Response {
    let now = now_utc_secs();
    let tz = local_tz_offset_secs();
    let db = state.read_db.lock().unwrap();
    match db.read_data_plan_status(now, tz) {
        Ok(status) => Json(status).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn put_data_plan(
    State(state): State<ApiState>,
    Json(mut cfg): Json<DataPlanConfig>,
) -> Response {
    if !matches!(cfg.cycle.as_str(), "daily" | "weekly" | "monthly" | "custom") {
        cfg.cycle = "monthly".to_string();
    }
    cfg.reset_day = if cfg.cycle == "weekly" {
        cfg.reset_day % 7
    } else {
        cfg.reset_day.clamp(1, 31)
    };
    cfg.warn_pct_1 = cfg.warn_pct_1.min(99);
    cfg.warn_pct_2 = cfg.warn_pct_2.min(99);
    let now = now_utc_secs();
    let tz = local_tz_offset_secs();
    let mut wdb = state.write_db.lock().unwrap();
    if let Err(e) = wdb.write_data_plan_config(&cfg, now) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    match wdb.read_data_plan_status(now, tz) {
        Ok(status) => Json(status).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn post_data_plan_reset(State(state): State<ApiState>) -> Response {
    let now = now_utc_secs();
    let tz = local_tz_offset_secs();
    let mut wdb = state.write_db.lock().unwrap();
    let mut cfg = match wdb.read_data_plan_config() {
        Ok(c) => c,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    cfg.custom_start_ts = now;
    cfg.offset_bytes = 0;
    if let Err(e) = wdb.write_data_plan_config(&cfg, now) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    match wdb.read_data_plan_status(now, tz) {
        Ok(status) => Json(status).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_app_related(
    State(state): State<ApiState>,
    AxumPath(app_id): AxumPath<i64>,
) -> Response {
    let (target, all_apps) = {
        let db = state.read_db.lock().unwrap();
        let target = match db.read_app_by_id(app_id) {
            Ok(Some(a)) => a,
            Ok(None) => return json_error_code(StatusCode::NOT_FOUND, "app_not_found", "App not found"),
            Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        let all = match db.read_all_app_infos() {
            Ok(list) => list,
            Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        };
        (target, all)
    };
    let known: Vec<(i64, String, String)> = all_apps
        .into_iter()
        .map(|a| (a.id, a.name, a.exe_path))
        .collect();
    let related: Vec<RelatedAppExe> = find_related_exes(
        &target.exe_path,
        &known,
        state.fw.install_dir.as_deref(),
    );
    Json(serde_json::json!({ "related": related })).into_response()
}

async fn get_firewall_rules(State(state): State<ApiState>) -> Response {
    let db = state.read_db.lock().unwrap();
    match db.read_fw_rules() {
        Ok(rules) => Json(serde_json::json!({ "rules": rules })).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum RuleDuration {
    Label(String),
    Seconds(i64),
}

#[derive(Deserialize)]
pub(crate) struct CreateRuleBody {
    pub app_id: i64,
    #[serde(default)]
    pub exe_path: Option<String>,
    #[serde(default)]
    pub app_name: Option<String>,
    pub direction: String,
    pub action: String,
    #[serde(default = "default_forever")]
    pub duration: RuleDuration,
    #[serde(default = "default_source_user")]
    pub source: String,
}

fn default_forever() -> RuleDuration {
    RuleDuration::Label("forever".to_string())
}

fn default_source_user() -> String {
    "user".to_string()
}

async fn post_firewall_rule(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<CreateRuleBody>,
) -> Response {
    if let Err(resp) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return resp;
    }
    match create_rule(&state, body) {
        Ok((row, created, closed_connections)) => Json(serde_json::json!({
            "rule": row,
            "created": created,
            "closed_connections": closed_connections,
        }))
        .into_response(),
        Err(refusal) => refusal.into_response(),
    }
}

/// Why a change was not made: the status, a code for the app and a text for people.
pub(crate) struct Refusal(StatusCode, &'static str, pub String);

impl Refusal {
    fn internal(error: impl ToString) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, "", error.to_string())
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self(status, "", text) => json_error(status, text),
            Self(status, code, text) => json_error_code(status, code, text),
        }
    }
}

pub(crate) fn create_rule(
    state: &ApiState,
    body: CreateRuleBody,
) -> Result<(FwRuleRow, bool, Option<CloseConnectionsReport>), Refusal> {
    if body.direction != "in" && body.direction != "out" {
        return Err(Refusal(StatusCode::BAD_REQUEST, "invalid_direction", "direction must be 'in' or 'out'".into()));
    }
    if body.action != "block" && body.action != "allow" {
        return Err(Refusal(StatusCode::BAD_REQUEST, "invalid_action", "action must be 'block' or 'allow'".into()));
    }
    if body.source != "user" && body.source != "alert" {
        return Err(Refusal(StatusCode::BAD_REQUEST, "invalid_source", "source must be 'user' or 'alert'".into()));
    }

    let now = now_utc_secs();
    let app_info = if body.app_id > 0 {
        let db = state.read_db.lock().unwrap();
        match db.read_app_by_id(body.app_id) {
            Ok(Some(a)) => a,
            Ok(None) => return Err(Refusal(StatusCode::NOT_FOUND, "app_not_found", "App not found".into())),
            Err(e) => return Err(Refusal::internal(e)),
        }
    } else if let Some(ref raw_exe) = body.exe_path {
        let fname = std::path::Path::new(raw_exe)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| raw_exe.clone());
        let name = body.app_name.as_deref().unwrap_or(&fname);
        let mut wdb = state.write_db.lock().unwrap();
        match wdb.ensure_app_for_exe(raw_exe, name, now) {
            Ok(a) => a,
            Err(e) => return Err(Refusal::internal(e)),
        }
    } else {
        return Err(Refusal(StatusCode::NOT_FOUND, "app_not_found", "App not found".into()));
    };

    if let Err(refusal) = validate_blockable_app(&app_info.exe_path, state.fw.install_dir.as_deref()) {
        return Err(Refusal(StatusCode::BAD_REQUEST, refusal.code(), refusal.message().into()));
    }

    if let Some(refusal) = firewall_off_error(&state.fw) {
        return Err(refusal);
    }

    let mut expires_at = match body.duration {
        RuleDuration::Label(ref s) if s == "forever" => None,
        RuleDuration::Label(ref s) => {
            if let Ok(secs) = s.parse::<i64>() {
                if secs > 0 { Some(now + secs) } else { None }
            } else {
                return Err(Refusal(StatusCode::BAD_REQUEST, "invalid_duration", "Invalid duration".into()));
            }
        }
        RuleDuration::Seconds(secs) => {
            if secs > 0 {
                Some(now + secs)
            } else {
                return Err(Refusal(StatusCode::BAD_REQUEST, "invalid_duration", "Duration seconds must be > 0".into()));
            }
        }
    };

    if let Some(ttl) = testing_rule_ttl_secs() {
        let ttl_exp = now + ttl;
        expires_at = Some(expires_at.map_or(ttl_exp, |e| e.min(ttl_exp)));
    }

    let (row, created): (FwRuleRow, bool) = {
        let mut db = state.write_db.lock().unwrap();
        match db.upsert_fw_rule(
            app_info.id,
            &body.direction,
            &body.action,
            2_147_483_647,
            now,
            expires_at,
            &body.source,
            "ui",
        ) {
            Ok(res) => res,
            Err(e) => return Err(Refusal::internal(e)),
        }
    };

    let spec = FwRuleSpec::from_row(&row);
    if let Err(err) = state.fw.backend.apply(&spec) {
        *state.fw.last_report.lock().unwrap() = nettle_core::firewall::ReconcileReport {
            last_error: Some(err.0.clone()),
            ..Default::default()
        };
        return Err(Refusal(StatusCode::INTERNAL_SERVER_ERROR, "backend_error", err.0));
    }

    tracing::info!(
        win_rule_name = %row.win_rule_name,
        exe_path = %row.exe_path,
        direction = %row.direction,
        action = %row.action,
        "Applied Windows Firewall rule"
    );

    let closed_connections = if body.action == "block" && row.enabled {
        close_connections_on_block(&row.exe_path)
    } else {
        None
    };

    Ok((row, created, closed_connections))
}

/// The error for a new rule while Windows Firewall is off on the current network.
fn firewall_off_error(fw: &FirewallManager) -> Option<Refusal> {
    let status = fw.backend.status().ok()?;
    (!status.active_profile_enabled()).then(|| {
        Refusal(
            StatusCode::CONFLICT,
            "firewall_off",
            "Windows Firewall is disabled for the active network profile; rules would have no effect.".into(),
        )
    })
}

pub(crate) fn close_connections_on_block(exe_path: &str) -> Option<CloseConnectionsReport> {
    match close_connections_for_exe(exe_path) {
        Ok(rep) => {
            tracing::info!(exe_path, ?rep, "Closed existing TCP connections on block");
            Some(rep)
        }
        Err(err) => {
            tracing::warn!(exe_path, error = %err, "Failed to close existing TCP connections on block");
            None
        }
    }
}

#[derive(Deserialize)]
struct PatchRuleBody {
    enabled: bool,
}

async fn patch_firewall_rule(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(id): AxumPath<i64>,
    Json(body): Json<PatchRuleBody>,
) -> Response {
    if let Err(resp) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return resp;
    }
    let now = now_utc_secs();
    let row = {
        let mut db = state.write_db.lock().unwrap();
        match db.set_fw_rule_enabled(id, body.enabled, now, "ui") {
            Ok(Some(r)) => r,
            Ok(None) => return json_error(StatusCode::NOT_FOUND, "Rule not found"),
            Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    };

    let res = if body.enabled {
        state.fw.backend.apply(&FwRuleSpec::from_row(&row))
    } else {
        state.fw.backend.remove(&row.win_rule_name)
    };
    if let Err(err) = res {
        return json_error_code(StatusCode::INTERNAL_SERVER_ERROR, "backend_error", err.0);
    }
    if body.enabled && row.action == "block" {
        tracing::info!(
            win_rule_name = %row.win_rule_name,
            exe_path = %row.exe_path,
            direction = %row.direction,
            action = %row.action,
            "Re-enabled Windows Firewall rule"
        );
        if let Ok(rep) = close_connections_for_exe(&row.exe_path) {
            tracing::info!(
                exe_path = %row.exe_path,
                ?rep,
                "Closed existing TCP connections on rule enable"
            );
        }
    }
    let note = if body.enabled { None } else { still_blocked_note(&state, &row.exe_path) };
    Json(serde_json::json!({ "rule": row, "note": note })).into_response()
}

async fn delete_firewall_rule(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(id): AxumPath<i64>,
) -> Response {
    if let Err(resp) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return resp;
    }
    match delete_rule(&state, id) {
        Ok(rule) => Json(serde_json::json!({ "ok": true, "note": still_blocked_note(&state, &rule.exe_path) })).into_response(),
        Err(refusal) => refusal.into_response(),
    }
}

pub(crate) fn delete_rule(state: &ApiState, id: i64) -> Result<FwRuleRow, Refusal> {
    let existing = {
        let db = state.read_db.lock().unwrap();
        db.read_fw_rule_by_id(id)
            .map_err(Refusal::internal)?
            .ok_or_else(|| Refusal(StatusCode::NOT_FOUND, "", "Rule not found".into()))?
    };
    if let Err(err) = state.fw.backend.remove(&existing.win_rule_name) {
        return Err(Refusal(StatusCode::INTERNAL_SERVER_ERROR, "backend_error", err.0));
    }
    let mut db = state.write_db.lock().unwrap();
    db.delete_fw_rule(id, now_utc_secs(), "delete", "ui").map_err(Refusal::internal)?;
    Ok(existing)
}

#[derive(Deserialize)]
struct DriftRuleBody {
    win_rule_name: String,
}

async fn post_firewall_drift_adopt(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<DriftRuleBody>,
) -> Response {
    if let Err(resp) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return resp;
    }
    let rules = match state.fw.backend.list_nettle_rules() {
        Ok(r) => r,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.0),
    };
    let Some(win_rule) = rules.into_iter().find(|r| r.name == body.win_rule_name && !r.name.starts_with(AUTO_RULE_PREFIX)) else {
        return json_error(StatusCode::NOT_FOUND, "Drift rule not found in Windows Firewall");
    };
    let mut db = state.write_db.lock().unwrap();
    let app = match db.find_app_by_exe_path(&win_rule.app_path) {
        Ok(Some(a)) => a,
        Ok(None) => {
            return json_error_code(
                StatusCode::BAD_REQUEST,
                "app_not_in_db",
                "App for this drift rule is not in Nettle's database yet; remove it instead.",
            )
        }
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    match db.adopt_fw_rule(
        app.id,
        &win_rule.direction,
        &win_rule.action,
        win_rule.profiles,
        now_utc_secs(),
        &win_rule.name,
        "ui",
    ) {
        Ok(row) => {
            state
                .fw
                .last_report
                .lock()
                .unwrap()
                .drift
                .retain(|d| d.win_rule_name != win_rule.name);
            Json(serde_json::json!({ "rule": row })).into_response()
        }
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn post_firewall_drift_remove(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<DriftRuleBody>,
) -> Response {
    if let Err(resp) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return resp;
    }
    if let Err(err) = state.fw.backend.remove(&body.win_rule_name) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.0);
    }
    let db = state.write_db.lock().unwrap();
    let _ = db.append_fw_log(
        now_utc_secs(),
        "delete",
        None,
        &format!(
            "Removed drift rule '{}' from '{}' group",
            body.win_rule_name, NETTLE_RULE_GROUP
        ),
        "ui",
    );
    state
        .fw
        .last_report
        .lock()
        .unwrap()
        .drift
        .retain(|d| d.win_rule_name != body.win_rule_name);
    Json(serde_json::json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
struct RemoteAccessBody {
    enabled: bool,
}

/// Opens Windows Firewall for the Nettle app that asks, and for no other program.
async fn put_remote_access(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<RemoteAccessBody>,
) -> Response {
    let caller = match check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        Ok(caller) => caller,
        Err(resp) => return resp,
    };
    tracing::info!(enabled = body.enabled, exe_path = %caller, "Remote control firewall rule");
    match state.fw.backend.set_remote_access(body.enabled.then_some(caller.as_str())) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => json_error_code(StatusCode::INTERNAL_SERVER_ERROR, "backend_error", e.0),
    }
}

async fn post_firewall_panic(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if let Err(resp) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return resp;
    }
    in_background(move || {
        let done = clear_rules(&state)?;
        Ok(serde_json::json!({ "ok": true, "removed": done.blocks, "auto_rules": done.auto_rules, "computer_limit": done.computer_limit }))
    })
    .await
}

/// How many blocks were removed and automatic rules switched off, and whether the whole computer was
/// limited.
pub(crate) struct Cleared {
    pub blocks: usize,
    pub auto_rules: usize,
    pub computer_limit: bool,
}

/// Everything of "Clear all rules" except the limits per app. One failure does not keep the rest.
pub(crate) fn clear_rules(state: &ApiState) -> Result<Cleared, String> {
    // First, or an active rule would block again what is removed here.
    let modes = state.modes.clear();
    let priorities = state.priorities.clear();
    let auto_rules = state.auto_rules.turn_all_off("ui");
    let computer_limit = state.computer_limit.clear();
    let protection = state.protection.turn_all_off();
    let sites = state.sites.turn_off();
    let blocks = {
        let mut db = state.write_db.lock().unwrap_or_else(|e| e.into_inner());
        state.fw.panic_all(Some(&mut db), now_utc_secs(), "ui").map_err(|e| e.0)
    };
    modes?;
    priorities?;
    protection?;
    sites?;
    Ok(Cleared { blocks: blocks?, auto_rules: auto_rules?, computer_limit: computer_limit? })
}

async fn get_firewall_presets(State(state): State<ApiState>) -> Response {
    let db = state.read_db.lock().unwrap();
    let views: Result<Vec<_>, _> = presets::PRESETS
        .iter()
        .map(|preset| {
            let programs = presets::installed_programs(preset, state.fw.install_dir.as_deref());
            presets::view(&db, preset, &programs)
        })
        .collect();
    match views {
        Ok(presets) => Json(serde_json::json!({ "presets": presets })).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn post_firewall_preset(
    State(state): State<ApiState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<PatchRuleBody>,
) -> Response {
    if let Err(resp) = check_fw_write_guard(&state, peer.map(|c| c.0 .0)) {
        return resp;
    }
    let Some(preset) = presets::find(&id) else {
        return json_error_code(StatusCode::NOT_FOUND, "preset_not_found", "Preset not found");
    };
    tokio::task::spawn_blocking(move || {
        let programs = presets::installed_programs(preset, state.fw.install_dir.as_deref());
        switch_firewall_preset(&state, preset, &programs, body.enabled)
    })
    .await
    .unwrap_or_else(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "Firewall preset task failed."))
}

fn switch_firewall_preset(
    state: &ApiState,
    preset: &presets::Preset,
    programs: &[String],
    enable: bool,
) -> Response {
    if enable {
        if let Some(refusal) = firewall_off_error(&state.fw) {
            return refusal.into_response();
        }
    }
    let now = now_utc_secs();
    let mut db = state.write_db.lock().unwrap();
    let changed = if enable {
        presets::turn_on(&mut db, &state.fw, preset, programs, now)
    } else {
        presets::turn_off(&mut db, &state.fw, preset, now)
    };
    let (action, detail) = match &changed {
        Ok(paths) if enable => ("enable", format!("Preset '{}' switched on: {} rules added", preset.id, paths.len())),
        Ok(paths) => ("disable", format!("Preset '{}' switched off: {} rules removed", preset.id, paths.len())),
        Err(error) => ("reconcile", format!("Preset '{}' not switched {}: {error}", preset.id, if enable { "on" } else { "off" })),
    };
    let _ = db.append_fw_log(now, action, None, &detail, "ui");
    let view = presets::view(&db, preset, programs);
    drop(db);

    match (changed, view) {
        (Err(error), _) => json_error_code(StatusCode::INTERNAL_SERVER_ERROR, "backend_error", error),
        (_, Err(error)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, error),
        (Ok(paths), Ok(view)) => {
            if enable {
                for path in &paths {
                    close_connections_on_block(path);
                }
            }
            Json(serde_json::json!({ "preset": view })).into_response()
        }
    }
}

async fn get_firewall_policy_check() -> Response {
    match tokio::task::spawn_blocking(|| crate::policy_check::check(&crate::policy_check::ThisPc)).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "Firewall check failed."),
    }
}

async fn get_firewall_log(State(state): State<ApiState>) -> Response {
    let db = state.read_db.lock().unwrap();
    match db.read_fw_log(200) {
        Ok(logs) => Json(serde_json::json!({ "logs": logs })).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use nettle_core::firewall::REMOTE_ACCESS_RULE;
    use nettle_core::storage::{AppBatchEntry, FlushBatch};
    use tower::ServiceExt;

    fn setup_test_state() -> (ApiState, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "nettle_api_test_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");

        let mut writer = Database::open(&db_path).unwrap();
        let mut batch = FlushBatch::default();
        batch.apps.insert(
            r"C:\test.exe".to_string(),
            AppBatchEntry {
                name: "Test App".to_string(),
                sha256: None,
                first_seen: 1_796_083_200,
                last_seen: 1_796_083_260,
            },
        );
        batch
            .usage_1m
            .insert((r"C:\test.exe".to_string(), 1_796_083_200), (1000, 200));
        writer.flush_batch(&batch, 500).unwrap();
        writer
            .run_maintenance(
                1_796_083_200 + 86400 + 3600,
                0,
                &nettle_core::config::RetentionConfig::default(),
            )
            .unwrap();

        let read_db = Database::open_read_only(&db_path).unwrap();
        let write_db = Database::open(&db_path).unwrap();
        let (live_tx, _) = broadcast::channel(16);
        let (alert_tx, _) = broadcast::channel(16);
        let fw = Arc::new(FirewallManager::new(
            Arc::new(nettle_core::firewall::FakeFirewallBackend::new_healthy()),
            None,
        ));

        let speed_limits = Arc::new(crate::speed_limits::tests::FakeEngine::default().manager(db_path.with_file_name("speed-limits.json"), &read_db));
        let computer_limit = Arc::new(ComputerLimit::new(
            db_path.with_file_name("computer-limit.json"),
            Box::new(crate::computer_limit::tests::FakePc::default()),
        ));
        let write_db = Arc::new(Mutex::new(write_db));
        let sites = Arc::new(crate::sites::tests::FakePc::default().sites(&dir));
        let priorities = Arc::new(crate::priorities::Priorities::new(
            db_path.with_file_name("priorities.json"), Arc::clone(&speed_limits), Arc::clone(&computer_limit),
        ));
        let auto_rules = Arc::new(AutoRules::new(db_path.with_file_name("auto-rules.json"), crate::auto_rules::Deps {
            sites: Arc::clone(&sites),
            fw: Arc::clone(&fw),
            speed: Arc::clone(&speed_limits),
            computer: Arc::clone(&computer_limit),
            db: Mutex::new(Database::open_read_only(&db_path).unwrap()),
            write_db: Arc::clone(&write_db),
            alert_tx: alert_tx.clone(),
            pending: Box::new(|_, _| 0),
            clock: Box::new(crate::auto_rules::SystemClock),
            close_connections: Box::new(|_| {}),
        }));
        let devices = Arc::new(crate::devices::DeviceManager::new(write_db.clone(), alert_tx.clone()));
        let modes = Arc::new(crate::modes::Modes::new(db_path.with_file_name("modes.json"), auto_rules.clone(), priorities.clone()));
        let state = ApiState {
            modes,
            devices,
            token: Arc::new("secret-token-123".to_string()),
            port: 47821,
            started_at: Instant::now(),
            db_path: db_path.clone(),
            read_db: Arc::new(Mutex::new(read_db)),
            write_db,
            ring_buffer: Arc::new(Mutex::new(LiveRingBuffer::default())),
            capture_running: Arc::new(AtomicBool::new(true)),
            dropped_events: Arc::new(AtomicU64::new(0)),
            live_tx,
            alert_tx,
            dns_map: Arc::new(Mutex::new(DnsMap::new())),
            rdns: Arc::new(ReverseDnsWorker::with_resolver(
                Arc::new(NoopPtr),
                16,
            )),
            geoip: Arc::new(Mutex::new(GeoIpReader::empty())),
            fw,
            client_verifier: Arc::new(AllowFakeUi),
            fw_rate_limiter: Arc::new(Mutex::new(VecDeque::new())),
            speed_limits,
            priorities,
            computer_limit,
            auto_rules,
            protection: Arc::new(crate::protection::tests::FakePc::default().protection(&dir)),
            sites,
            lock: Arc::new(Lock::new(None)),
        };
        (state, dir)
    }

    struct AllowFakeUi;
    impl ClientProcessVerifier for AllowFakeUi {
        fn verify_peer(&self, _peer: Option<SocketAddr>, _api_port: u16) -> Result<String, String> {
            Ok(r"C:\Program Files\Nettle\nettle-ui.exe".to_string())
        }
    }

    struct RejectFakeProcess;
    impl ClientProcessVerifier for RejectFakeProcess {
        fn verify_peer(&self, _peer: Option<SocketAddr>, _api_port: u16) -> Result<String, String> {
            Err("Client process C:\\Temp\\evil.exe is not the Nettle UI binary".to_string())
        }
    }

    struct NoopPtr;
    impl nettle_core::rdns::PtrResolver for NoopPtr {
        fn resolve_ptr(&self, _ip: std::net::IpAddr) -> nettle_core::rdns::PtrAnswer {
            nettle_core::rdns::PtrAnswer::NoName
        }
    }

    async fn send(state: &ApiState, method: &str, uri: &str, body: &str) -> Result<Response, std::convert::Infallible> {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        build_router(state.clone()).oneshot(request).await
    }

    /// Every request that changes something, with a body that would work if Nettle were open.
    const CHANGES: &[(&str, &str, &str)] = &[
        ("POST", "/v1/devices/select", r#"{"network_id":"x"}"#),
        ("PUT", "/v1/devices/preferences", "{}"),
        ("POST", "/v1/devices/rename", "{}"),
        ("POST", "/v1/alerts/apps/1/mute", r#"{"muted":true}"#),
        ("PUT", "/v1/alerts/settings", "{}"),
        ("PUT", "/v1/data-plan", "{}"),
        ("PUT", "/v1/enrichment/settings", r#"{"reverse_dns_enabled":false,"geoip_auto_download":false}"#),
        ("POST", "/v1/data-plan/reset", ""),
        ("POST", "/v1/alerts/learning/reset", ""),
        ("POST", "/v1/firewall/rules", r#"{"app_id":1,"direction":"out","action":"allow"}"#),
        ("PATCH", "/v1/firewall/rules/1", r#"{"enabled":false}"#),
        ("DELETE", "/v1/firewall/rules/1", ""),
        ("POST", "/v1/firewall/drift/adopt", r#"{"win_rule_name":"x"}"#),
        ("POST", "/v1/firewall/drift/remove", r#"{"win_rule_name":"x"}"#),
        ("POST", "/v1/firewall/panic", ""),
        ("POST", "/v1/firewall/presets/windows-tools", r#"{"enabled":false}"#),
        ("PUT", "/v1/speed-limits", r#"{"app_id":1}"#),
        ("PUT", "/v1/speed-limit-groups", r#"{"root_id":1}"#),
        ("PUT", "/v1/computer-limit", r#"{"download_bps":100000,"upload_bps":null}"#),
        ("PUT", "/v1/modes", WORK),
        ("PUT", "/v1/priorities", r#"{"enabled":false,"download_bps":null,"upload_bps":null,"apps":[]}"#),
        ("POST", "/v1/modes/start", r#"{"id":"work","minutes":null}"#),
        ("POST", "/v1/modes/stop", ""),
        ("POST", "/v1/modes/normal", ""),
        ("POST", "/v1/auto-rules", NIGHT),
        ("PUT", "/v1/auto-rules/1", NIGHT),
        ("DELETE", "/v1/auto-rules/1", ""),
        ("PUT", "/v1/countries", r#"{"enabled":true,"codes":["CN"]}"#),
        ("PUT", "/v1/ask", r#"{"mode":"ask"}"#),
        ("POST", "/v1/ask/answer", r#"{"path":"C:\\test.exe","allow":false,"for":"always"}"#),
        ("POST", "/v1/ask/forget", r#"{"path":"C:\\test.exe"}"#),
        ("PUT", "/v1/vpn-guard", r#"{"enabled":true,"adapter":"wg0","programs":[],"allow_lan":true}"#),
        ("PUT", "/v1/sites", r#"{"enabled":true,"blocked":["example.com"]}"#),
        ("POST", "/v1/commands", r#"{"command":"{\"cmd\":\"panic\"}"}"#),
    ];

    const WORK: &str = r#"{"id":"work","auto":false,"programs":[],"schedule":null,"high":["c:/call.exe"],"low":[],"blocked":["c:/test.exe"],"websites":["example.com"],"quiet":false}"#;

    #[tokio::test]
    async fn modes_overlay_existing_rules_without_changing_them() {
        let (state, dir) = setup_test_state();
        let path = dir.join("modes.json");
        let saved = send(&state, "PUT", "/v1/modes", WORK).await.unwrap();
        assert_eq!(saved.status(), StatusCode::OK);
        let start = r#"{"id":"work","minutes":15}"#;
        let (_, status) = json_of(send(&state, "POST", "/v1/modes/start", start).await.unwrap()).await;
        assert_eq!(status["active"]["by"], "hand", "{status}");
        assert!(status["note"].is_string());
        assert!(state.auto_rules.blocked_by(r"C:\test.exe").is_some());
        assert!(state.sites.check("example.com").unwrap().blocked);
        let restored = crate::modes::Modes::new(path.clone(), state.auto_rules.clone(), state.priorities.clone());
        restored.tick();
        assert_eq!(serde_json::to_value(restored.status()).unwrap()["active"], status["active"]);
        use nettle_core::capture::{CaptureEvent, Direction, Protocol};
        for addr in ["192.168.1.1", "127.0.0.1", "1.1.1.1"] {
            restored.record(&CaptureEvent {
                pid: 5, direction: Direction::Download, proto: Protocol::Tcp, bytes: 513,
                remote_addr: Some(addr.parse().unwrap()), local_addr: None,
                remote_port: None, local_port: None, timestamp: now_utc_secs(),
            });
        }
        assert_eq!(serde_json::to_value(restored.status()).unwrap()["active"]["used_bytes"], 513);
        let (code, normal) = json_of(send(&state, "POST", "/v1/modes/normal", "{}").await.unwrap()).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(normal["active"], serde_json::Value::Null);
        assert!(!state.sites.check("example.com").unwrap().blocked);
        assert_eq!(send(&state, "POST", "/v1/modes/start", start).await.unwrap().status(), StatusCode::OK);
        assert_eq!(send(&state, "POST", "/v1/auto-rules", NIGHT).await.unwrap().status(), StatusCode::OK);
        assert_eq!(send(&state, "POST", "/v1/modes/stop", "").await.unwrap().status(), StatusCode::OK);
        assert!(state.auto_rules.blocked_by(r"C:\test.exe").is_some());
        assert!(!state.sites.check("example.com").unwrap().blocked);
        clear_rules(&state).unwrap();
        assert!(state.auto_rules.blocked_by(r"C:\test.exe").is_none());
        std::fs::write(&path, "{bad").unwrap();
        let damaged = crate::modes::Modes::new(path.clone(), state.auto_rules.clone(), state.priorities.clone());
        assert!(damaged.start(serde_json::from_str(start).unwrap()).is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "{bad");
        drop(damaged);
        drop(restored);
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Blocks the test app at any time.
    const NIGHT: &str = r#"{"name":"Night","target":{"kind":"apps","apps":["c:/TEST.exe"]},"when":{"kind":"schedule","days":[1,2,3,4,5,6,7],"from":"00:00","to":"00:00"},"then":{"kind":"block"}}"#;

    async fn json_of(response: Response) -> (StatusCode, serde_json::Value) {
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[tokio::test]
    async fn computer_limit_and_automatic_rules_over_http() {
        let (state, dir) = setup_test_state();
        let ask = |method: &'static str, path: String, body: String| {
            let state = state.clone();
            async move { json_of(send(&state, method, &path, &body).await.unwrap()).await }
        };
        let get = |path: &str| ask("GET", path.into(), String::new());
        assert_eq!(get("/v1/computer-limit").await.1, serde_json::json!({
            "download_bps": null, "upload_bps": null, "active_download_bps": null, "active_upload_bps": null,
            "source": null, "available": true, "error": null,
        }));
        let (status, limit) = ask("PUT", "/v1/computer-limit".into(), r#"{"download_bps":100000,"upload_bps":null}"#.into()).await;
        assert_eq!((status, &limit["active_download_bps"], &limit["source"]), (StatusCode::OK, &100_000.into(), &"manual".into()));
        assert_eq!(ask("PUT", "/v1/computer-limit".into(), r#"{"download_bps":1}"#.into()).await.0, StatusCode::BAD_REQUEST);

        assert_eq!(get("/v1/auto-rules").await.1, serde_json::json!({ "rules": [], "error": null }));
        let (status, rule) = ask("POST", "/v1/auto-rules".into(), NIGHT.into()).await;
        assert_eq!(status, StatusCode::OK, "{rule}");
        assert_eq!((&rule["id"], &rule["active"], &rule["app_names"], &rule["next_change"]), (&1.into(), &true.into(), &serde_json::json!(["Test App"]), &serde_json::Value::Null));
        assert_eq!(rule["target"]["apps"][0], r"c:\TEST.exe");
        let blocks = || state.fw.backend.list_nettle_rules().unwrap().len();
        assert_eq!(blocks(), 2);

        // A block made by hand is a different one, and ending it tells what goes on.
        assert_eq!(ask("POST", "/v1/firewall/rules".into(), r#"{"app_id":1,"direction":"out","action":"block"}"#.into()).await.0, StatusCode::OK);
        assert_eq!(blocks(), 3);
        let (_, deleted) = ask("DELETE", "/v1/firewall/rules/1".into(), String::new()).await;
        assert!(deleted["note"].as_str().unwrap().contains("Night"), "{deleted}");
        let adopt = ask("POST", "/v1/firewall/drift/adopt".into(), serde_json::json!({ "win_rule_name": state.fw.backend.list_nettle_rules().unwrap()[0].name }).to_string()).await;
        assert_eq!((adopt.0, blocks()), (StatusCode::NOT_FOUND, 2));

        // A missing rule is not a 404, which means an older Nettle.
        for (method, path, body) in [("PUT", "/v1/auto-rules/7", NIGHT), ("PUT", "/v1/auto-rules/0", NIGHT), ("DELETE", "/v1/auto-rules/7", "")] {
            assert_eq!(ask(method, path.into(), body.into()).await.0, StatusCode::BAD_REQUEST, "{method} {path}");
        }
        let (_, panic) = ask("POST", "/v1/firewall/panic".into(), String::new()).await;
        assert_eq!(panic, serde_json::json!({ "ok": true, "removed": 0, "auto_rules": 1, "computer_limit": true }));
        assert_eq!(blocks(), 0);
        let rules = get("/v1/auto-rules").await.1;
        assert_eq!((&rules["rules"][0]["enabled"], &rules["rules"][0]["active"]), (&false.into(), &false.into()));
        assert_eq!(get("/v1/computer-limit").await.1["source"], serde_json::Value::Null);
        assert_eq!(ask("DELETE", "/v1/auto-rules/1".into(), String::new()).await, (StatusCode::OK, serde_json::json!({})));
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_emergency_command_lasts() {
        use crate::emergency::{clear_running, clear_saved, Step};
        const STEPS: [Step; 6] = [Step::AutoRules, Step::Protection, Step::Sites, Step::Firewall, Step::ComputerLimit, Step::SpeedLimits];
        for running in [true, false] {
            let (state, dir) = setup_test_state();
            let changes = [
                ("POST", "/v1/auto-rules", NIGHT),
                ("POST", "/v1/firewall/rules", r#"{"app_id":1,"direction":"out","action":"block"}"#),
                ("PUT", "/v1/computer-limit", r#"{"download_bps":100000,"upload_bps":null}"#),
                ("PUT", "/v1/speed-limits", r#"{"app_id":1,"upload_bps":100000,"download_bps":null}"#),
                ("PUT", "/v1/countries", r#"{"enabled":true,"codes":["CN"]}"#),
                ("PUT", "/v1/ask", r#"{"mode":"ask"}"#),
                ("PUT", "/v1/vpn-guard", r#"{"enabled":true,"adapter":"wg0"}"#),
                ("PUT", "/v1/sites", r#"{"enabled":true,"blocked":["example.com"]}"#),
            ];
            for (method, path, body) in changes {
                let (status, answer) = json_of(send(&state, method, path, body).await.unwrap()).await;
                assert_eq!(status, StatusCode::OK, "{path} {answer}");
            }
            assert_eq!(state.fw.backend.list_nettle_rules().unwrap().len(), 3);
            for step in STEPS {
                if running {
                    clear_running(step, &state).unwrap();
                } else {
                    clear_saved(step, &state.db_path, &state.fw, &mut state.write_db.lock().unwrap()).unwrap();
                }
            }
            if running {
                assert_eq!(state.computer_limit.status().source, None);
                assert!(state.speed_limits.status().limits.is_empty());
                assert!(!state.auto_rules.list().rules[0].active);
                assert!(!state.protection.countries().settings.enabled);
                assert!(!state.sites.check("example.com").unwrap().blocked);
            }
            for (file, off, kept) in [
                ("countries.json", r#""enabled": false"#, "CN"),
                ("ask.json", r#""mode": "off""#, "test.exe"),
                ("vpn-guard.json", r#""enabled": false"#, "wg0"),
                ("sites.json", r#""enabled": false"#, "example.com"),
            ] {
                let saved = std::fs::read_to_string(dir.join(file)).unwrap();
                assert!(saved.contains(off) && saved.contains(kept), "{file} {saved}");
            }
            // What the service finds the next time it starts.
            let mut db = Database::open(&state.db_path).unwrap();
            state.fw.reconcile_and_expire(&mut db, now_utc_secs());
            assert!(state.fw.backend.list_nettle_rules().unwrap().is_empty());
            let rules = std::fs::read_to_string(dir.join("auto-rules.json")).unwrap();
            assert!(rules.contains("Night") && rules.contains(r#""enabled": false"#) && !rules.contains(r#""enabled": true"#));
            let speed = crate::speed_limits::tests::FakeEngine::default().manager(dir.join("speed-limits.json"), &db);
            assert!(speed.status().limits.is_empty());
            let computer = ComputerLimit::new(dir.join("computer-limit.json"), Box::new(crate::computer_limit::tests::FakePc::default()));
            assert_eq!(computer.status().source, None);
            drop((state, db));
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn commands_of_another_pc_for_automatic_rules() {
        use crate::lock::tests::locked;
        let (mut state, dir) = setup_test_state();
        let ask = |state: &ApiState, command: serde_json::Value| {
            let state = state.clone();
            async move { json_of(send(&state, "POST", "/v1/commands", &serde_json::json!({ "command": command.to_string() }).to_string()).await.unwrap()).await }
        };
        let priority = serde_json::json!({"cmd":"priorities_set","enabled":false,"download_bps":null,"upload_bps":null,"apps":[]});
        assert_eq!(ask(&state, priority.clone()).await.0, StatusCode::OK);
        let start = serde_json::json!({"cmd":"mode_start","id":"gaming","minutes":null});
        assert_eq!(ask(&state, start.clone()).await.1["active"]["id"], "gaming");
        assert_eq!(ask(&state, serde_json::json!({"cmd":"mode_stop"})).await.1["active"], serde_json::Value::Null);
        let mut rule: serde_json::Value = serde_json::from_str(NIGHT).unwrap();
        rule["id"] = serde_json::Value::Null;
        let (status, saved) = ask(&state, serde_json::json!({ "cmd": "auto_rule_save", "rule": rule })).await;
        assert_eq!((status, &saved["id"]), (StatusCode::OK, &1.into()), "{saved}");
        rule["id"] = 1.into();
        rule["enabled"] = false.into();
        assert_eq!(ask(&state, serde_json::json!({ "cmd": "auto_rule_save", "rule": rule })).await.1["active"], false);
        let limit = ask(&state, serde_json::json!({ "cmd": "computer_limit_set", "down": 100_000, "up": null })).await.1;
        assert_eq!((&limit["download_bps"], &limit["upload_bps"]), (&100_000.into(), &serde_json::Value::Null));
        assert_eq!(ask(&state, serde_json::json!({ "cmd": "auto_rule_save", "rule": { "id": 5 } })).await.0, StatusCode::BAD_REQUEST);

        // Locked: looking works, as often as wanted, and changing does not.
        state.lock = Arc::new(locked(&["on"]).0);
        for _ in 0..FW_WRITE_RATE_LIMIT_PER_MIN + 5 {
            assert_eq!(ask(&state, serde_json::json!({ "cmd": "computer_limit" })).await.1, limit);
        }
        assert_eq!(ask(&state, serde_json::json!({ "cmd": "auto_rules" })).await.1["rules"][0]["name"], "Night");
        assert_eq!(ask(&state, serde_json::json!({"cmd":"modes"})).await.0, StatusCode::OK);
        assert_eq!(ask(&state, serde_json::json!({"cmd":"priorities"})).await.0, StatusCode::OK);
        for change in [priority, start, serde_json::json!({ "cmd": "auto_rule_delete", "id": 1 }), serde_json::json!({ "cmd": "auto_rule_save", "rule": rule }), serde_json::json!({ "cmd": "computer_limit_set", "down": null, "up": null })] {
            assert_eq!(ask(&state, change).await.0, StatusCode::LOCKED);
        }
        state.lock = Arc::new(Lock::new(None));
        assert_eq!(ask(&state, serde_json::json!({ "cmd": "auto_rule_delete", "id": 1 })).await, (StatusCode::OK, serde_json::json!({})));
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn who_may_connect_over_http_and_from_another_pc() {
        use crate::lock::tests::locked;
        let (mut state, dir) = setup_test_state();
        let ask = |state: &ApiState, command: serde_json::Value| {
            let state = state.clone();
            async move { json_of(send(&state, "POST", "/v1/commands", &serde_json::json!({ "command": command.to_string() }).to_string()).await.unwrap()).await }
        };
        assert_eq!(json_of(send(&state, "GET", "/v1/vpn-guard", "").await.unwrap()).await.1, serde_json::json!({
            "enabled": false, "adapter": null, "adapter_name": null, "programs": [], "allow_lan": true, "available": true, "error": null, "adapter_up": false, "blocking": false,
            "adapters": [{ "id": "{2}", "name": "wg0", "up": true, "likely_vpn": true, "program": null }, { "id": "{1}", "name": "Ethernet", "up": true, "likely_vpn": false, "program": null }],
        }));
        let (status, countries) = ask(&state, serde_json::json!({ "cmd": "countries_set", "enabled": true, "codes": ["cn"], "except_apps": [r"C:\test.exe"] })).await;
        assert_eq!((status, countries), (StatusCode::OK, serde_json::json!({
            "enabled": true, "codes": ["CN"], "except_apps": [r"C:\test.exe"], "available": true, "error": null, "data_date": 7, "ranges": 1, "blocked_today": [],
        })));
        assert_eq!(ask(&state, serde_json::json!({ "cmd": "ask_set", "mode": "ask" })).await.1["answers"][0]["known_before"], true);
        let blocked = ask(&state, serde_json::json!({ "cmd": "ask_answer", "path": r"c:\TEST.exe", "allow": false, "for": "restart" })).await.1;
        assert_eq!((&blocked["answers"][0]["allow"], &blocked["answers"][0]["until_restart"], blocked["answers"][0].get("boot")), (&false.into(), &true.into(), None));
        assert_eq!(ask(&state, serde_json::json!({ "cmd": "ask_forget", "path": r"C:\test.exe" })).await.1["answers"].as_array().unwrap().len(), 1);
        assert_eq!(ask(&state, serde_json::json!({ "cmd": "vpn_guard_set", "enabled": true, "adapter": "{2}", "programs": [], "allow_lan": false })).await.1["allow_lan"], false);

        // Locked: looking works, changing and answering do not, and what is on stays on.
        state.lock = Arc::new(locked(&["on"]).0);
        for (look, on) in [("countries", "enabled"), ("ask", "mode"), ("vpn_guard", "enabled")] {
            let (status, answer) = ask(&state, serde_json::json!({ "cmd": look })).await;
            assert!(status == StatusCode::OK && answer[on] != false && answer[on] != "off", "{answer}");
        }
        for change in [serde_json::json!({ "cmd": "ask_answer", "path": "x", "allow": true, "for": "always" }), serde_json::json!({ "cmd": "vpn_guard_set", "enabled": false })] {
            assert_eq!(ask(&state, change).await.0, StatusCode::LOCKED);
        }
        state.lock = Arc::new(Lock::new(None));
        assert_eq!(send(&state, "POST", "/v1/firewall/panic", "").await.unwrap().status(), StatusCode::OK);
        for path in ["/v1/countries", "/v1/vpn-guard"] {
            assert_eq!(json_of(send(&state, "GET", path, "").await.unwrap()).await.1["enabled"], false);
        }
        assert_eq!(json_of(send(&state, "GET", "/v1/ask", "").await.unwrap()).await.1["mode"], "off");
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn websites_over_http_and_from_another_pc() {
        use crate::lock::tests::locked;
        let (mut state, dir) = setup_test_state();
        let ask = |state: &ApiState, command: serde_json::Value| {
            let state = state.clone();
            async move { json_of(send(&state, "POST", "/v1/commands", &serde_json::json!({ "command": command.to_string() }).to_string()).await.unwrap()).await }
        };
        let get = |state: &ApiState, path: &'static str| {
            let state = state.clone();
            async move { json_of(send(&state, "GET", path, "").await.unwrap()).await }
        };
        let (status, mut sites) = get(&state, "/v1/sites").await;
        assert_eq!(status, StatusCode::OK);
        let lists = sites["lists"].take();
        assert_eq!(sites, serde_json::json!({
            "enabled": false, "blocked": [], "allowed": [], "block_encrypted_dns": false, "available": true, "error": null, "note": null,
            "lists": null, "scheduled": [], "blocked_today": 0, "recent": [],
        }));
        assert_eq!(lists[0], serde_json::json!({
            "id": "ads", "name": "Ads and trackers", "author": "HaGeZi", "url": "https://github.com/hagezi/dns-blocklists", "licence": "GPL-3.0",
            "on": false, "state": "off", "domains": 0, "skipped": 0, "updated": null, "error": null,
        }));
        assert_eq!(lists.as_array().unwrap().iter().map(|l| l["id"].as_str().unwrap()).collect::<Vec<_>>(), ["ads", "ads-strict", "malware", "adguard"]);

        let set = |blocked: &str| serde_json::json!({ "cmd": "sites_set", "enabled": true, "blocked": [blocked], "allowed": ["ok.youtube.com"], "lists": ["ads"], "block_encrypted_dns": true });
        let (status, saved) = ask(&state, set("https://www.YouTube.com/watch?v=1")).await;
        assert_eq!((status, &saved["blocked"], &saved["lists"][0]["on"], &saved["lists"][0]["state"]), (StatusCode::OK, &serde_json::json!(["youtube.com"]), &true.into(), &"loading".into()));
        let (status, refused) = ask(&state, set("co.uk")).await;
        assert!(status == StatusCode::BAD_REQUEST && refused["error"].as_str().unwrap().starts_with("co.uk: This covers"), "{refused}");
        assert_eq!(json_of(send(&state, "PUT", "/v1/sites", r#"{"enabled":true,"lists":["other"]}"#).await.unwrap()).await.0, StatusCode::BAD_REQUEST);

        // The longest lists fit, from this window and from another PC.
        let names = |start: usize| (start..start + 500).map(|n| format!("{n:063}.{0}.{0}.{1}.com", "a".repeat(63), "b".repeat(57))).collect::<Vec<_>>();
        let mut long = serde_json::json!({ "cmd": "sites_set", "enabled": true, "blocked": names(0), "allowed": names(500), "lists": [], "block_encrypted_dns": false });
        let (status, answer) = ask(&state, long.clone()).await;
        assert_eq!((status, &answer["blocked"], &answer["allowed"]), (StatusCode::OK, &long["blocked"], &long["allowed"]));
        long.as_object_mut().unwrap().remove("cmd");
        assert_eq!(send(&state, "PUT", "/v1/sites", &long.to_string()).await.unwrap().status(), StatusCode::OK);
        ask(&state, set("youtube.com")).await;

        // Locked: looking works, changing does not.
        state.lock = Arc::new(locked(&["on"]).0);
        assert_eq!(ask(&state, serde_json::json!({ "cmd": "sites" })).await, (StatusCode::OK, saved));
        let found = serde_json::json!({ "name": "m.youtube.com", "blocked": true, "reason": "user", "entry": "youtube.com" });
        assert_eq!(ask(&state, serde_json::json!({ "cmd": "sites_check", "name": "m.youtube.com" })).await, (StatusCode::OK, found.clone()));
        assert_eq!(get(&state, "/v1/sites/check?name=https%3A%2F%2Fm.youtube.com%2F").await.1, found);
        assert_eq!(get(&state, "/v1/sites/check?name=dns.google").await.1, serde_json::json!({ "name": "dns.google", "blocked": true, "reason": "encrypted_dns", "entry": null }));
        assert_eq!(ask(&state, set("x.com")).await.0, StatusCode::LOCKED);
        state.lock = Arc::new(Lock::new(None));
        assert_eq!(send(&state, "POST", "/v1/firewall/panic", "").await.unwrap().status(), StatusCode::OK);
        let sites = get(&state, "/v1/sites").await.1;
        assert_eq!((&sites["enabled"], &sites["blocked"][0]), (&false.into(), &"youtube.com".into()));
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_locked_service_refuses_every_change_and_answers_every_look() {
        use crate::lock::tests::{as_admin, locked};
        let (mut state, dir) = setup_test_state();
        let (lock, store) = locked(&["on"]);
        state.lock = Arc::new(lock);
        assert_eq!(send(&state, "POST", "/v1/firewall/rules", CHANGES[9].2).await.unwrap().status(), StatusCode::LOCKED);
        // The list above must stay complete: every route that is not a GET is in it or allowed on purpose.
        let source = include_str!("api.rs");
        let routes = &source[source.find("pub fn build_router").unwrap()..source.find("pub async fn bind_api").unwrap()];
        let writes = ["post(", "put(", "patch(", "delete("].iter().map(|w| routes.matches(w).count()).sum::<usize>();
        let allowed_on_purpose = 5;
        assert_eq!(writes, CHANGES.len() - 1 + allowed_on_purpose, "a new request: decide what the lock does with it");

        for (method, path, body) in CHANGES {
            assert_eq!(send(&state, method, path, body).await.unwrap().status(), StatusCode::LOCKED, "{method} {path}");
        }
        // Other spellings of an address do not slip through.
        for path in ["/v1/firewall/panic/", "//v1/firewall/panic", "/v1/lock/../firewall/panic", "/v1/lock/%2e%2e/firewall/panic", "/V1/firewall/panic", "/v1/firewall/panic?x=/read"] {
            let status = send(&state, "POST", path, "").await.unwrap().status();
            assert!(matches!(status, StatusCode::LOCKED | StatusCode::NOT_FOUND), "{path}: {status}");
        }
        assert_eq!(send(&state, "POST", "/v1/firewall/rules/1/read", "").await.unwrap().status(), StatusCode::LOCKED);
        for path in ["/v1/modes", "/v1/priorities", "/v1/lock", "/v1/status", "/v1/apps", "/v1/firewall/rules", "/v1/speed-limits", "/v1/computer-limit", "/v1/auto-rules", "/v1/countries", "/v1/ask", "/v1/vpn-guard", "/v1/sites", "/v1/sites/check?name=example.com", "/v1/alerts"] {
            assert_eq!(send(&state, "GET", path, "").await.unwrap().status(), StatusCode::OK, "{path}");
        }
        assert_eq!(send(&state, "PUT", "/v1/remote-access", r#"{"enabled":true}"#).await.unwrap().status(), StatusCode::NO_CONTENT);
        assert!(state.read_db.lock().unwrap().read_fw_rules().unwrap().is_empty());

        as_admin(&store, &["open"]);
        assert_eq!(send(&state, "POST", "/v1/firewall/panic", "").await.unwrap().status(), StatusCode::OK);
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_managing_pc_changes_a_locked_pc() {
        use crate::lock::tests::{managed_by, Manager};
        async fn body(response: Response) -> (StatusCode, serde_json::Value) {
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
            (status, serde_json::from_slice(&bytes).unwrap_or_default())
        }
        let (mut state, dir) = setup_test_state();
        let main = Manager::new(1);
        state.lock = Arc::new(managed_by(&main).0);
        let ask = |by: Manager, command: &'static str| {
            let state = state.clone();
            async move {
                let (status, challenge) = body(send(&state, "POST", "/v1/lock/challenge", "").await.unwrap()).await;
                assert_eq!(status, StatusCode::OK);
                let challenge: nettle_lock::Challenge = serde_json::from_value(challenge).unwrap();
                let signature = by.sign(&challenge, command);
                let request = serde_json::json!({ "command": command, "signed": { "nonce": challenge.nonce, "signature": signature } });
                body(send(&state, "POST", "/v1/commands", &request.to_string()).await.unwrap()).await
            }
        };
        let signed = ask(Manager::new(1), r#"{"cmd":"auto_rule_save","rule":{"id":null,"target":{"kind":"computer"},"when":{"kind":"allowance","bytes":5000000000,"period":"month","reset_day":1},"then":{"kind":"limit","down":100000,"up":null}}}"#).await;
        assert_eq!((signed.0, &signed.1["active"], &signed.1["used_bytes"].is_u64()), (StatusCode::OK, &false.into(), &true), "{}", signed.1);
        assert_eq!(ask(Manager::new(1), r#"{"cmd":"computer_limit_set","down":null,"up":200000}"#).await.1["active_upload_bps"], 200_000);
        assert_eq!(ask(Manager::new(2), r#"{"cmd":"auto_rule_delete","id":1}"#).await.0, StatusCode::FORBIDDEN);
        const BLOCK: &str = r#"{"cmd":"block","app":"c:\\TEST.exe","directions":["in","out"],"seconds":60}"#;
        let rules = || state.read_db.lock().unwrap().read_fw_rules().unwrap().len();
        assert_eq!(ask(Manager::new(2), BLOCK).await.0, StatusCode::FORBIDDEN);
        assert_eq!(rules(), 0);
        let (status, answer) = ask(Manager::new(1), BLOCK).await;
        assert_eq!((status, answer["exe_path"].as_str()), (StatusCode::OK, Some(r"C:\test.exe")), "{answer}");
        assert!(answer["expires_at"].is_i64());
        assert_eq!(rules(), 2);
        assert_eq!(ask(Manager::new(1), r#"{"cmd":"unblock","app":"C:\\test.exe"}"#).await.0, StatusCode::OK);
        assert_eq!(rules(), 0);
        for (bad, why) in [
            (r#"{"cmd":"unblock","app":"C:\\test.exe"}"#, "is not blocked"),
            (r#"{"cmd":"block","app":"C:\\other.exe","directions":["in"],"seconds":null}"#, "does not know"),
            (r#"{"cmd":"block","app":"C:\\test.exe","directions":[],"seconds":null}"#, "direction"),
            (r#"{"cmd":"block","app":"C:\\test.exe","directions":["in"],"seconds":0}"#, "between"),
            (r#"{"cmd":"limit","app":"C:\\test.exe","down":null,"up":null}"#, "Give a"),
            (r#"{"cmd":"limit","app":"C:\\test.exe","down":null,"up":null,"off":true}"#, "no speed limit"),
            (r#"{"cmd":"format"}"#, "Unknown request"),
        ] {
            let (status, answer) = ask(Manager::new(1), bad).await;
            assert!(status == StatusCode::BAD_REQUEST && answer["error"].as_str().unwrap().contains(why), "{bad}: {answer}");
        }
        assert_eq!(ask(Manager::new(1), BLOCK).await.0, StatusCode::OK);
        assert_eq!(ask(Manager::new(1), r#"{"cmd":"panic"}"#).await.1, serde_json::json!({ "blocks": 2, "limits": 0, "auto_rules": 1, "computer_limit": true }));
        assert_eq!(ask(Manager::new(1), r#"{"cmd":"lock_off"}"#).await.0, StatusCode::OK);

        // Open again: the usual commands need no signature, those of the lock always do.
        let plain = |command: &str| serde_json::json!({ "command": command }).to_string();
        assert_eq!(send(&state, "POST", "/v1/commands", &plain(BLOCK)).await.unwrap().status(), StatusCode::OK);
        for command in [r#"{"cmd":"lock_off"}"#, r#"{"cmd":"lock_passcode","sealed":null}"#] {
            assert_eq!(send(&state, "POST", "/v1/commands", &plain(command)).await.unwrap().status(), StatusCode::BAD_REQUEST);
        }
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn only_the_nettle_app_can_try_a_passcode() {
        use crate::lock::tests::locked;
        let (mut state, dir) = setup_test_state();
        state.lock = Arc::new(locked(&["on", "passcode"]).0);
        let new = r#"{"new":"secret1","old":null}"#;
        let right = r#"{"passcode":"secret1"}"#;
        state.client_verifier = Arc::new(RejectFakeProcess);
        assert_eq!(send(&state, "POST", "/v1/lock/passcode", new).await.unwrap().status(), StatusCode::FORBIDDEN);
        state.client_verifier = Arc::new(AllowFakeUi);
        assert_eq!(send(&state, "POST", "/v1/lock/passcode", new).await.unwrap().status(), StatusCode::OK);
        assert_eq!(send(&state, "POST", "/v1/lock/open", r#"{"passcode":"secret2"}"#).await.unwrap().status(), StatusCode::BAD_REQUEST);
        assert_eq!(send(&state, "POST", "/v1/firewall/panic", "").await.unwrap().status(), StatusCode::LOCKED);
        assert_eq!(send(&state, "POST", "/v1/lock/open", right).await.unwrap().status(), StatusCode::OK);
        assert_eq!(send(&state, "POST", "/v1/firewall/panic", "").await.unwrap().status(), StatusCode::OK);
        assert_eq!(send(&state, "POST", "/v1/lock/close", "").await.unwrap().status(), StatusCode::OK);
        assert_eq!(send(&state, "POST", "/v1/firewall/panic", "").await.unwrap().status(), StatusCode::LOCKED);
        assert_eq!(send(&state, "POST", "/v1/lock/remove", right).await.unwrap().status(), StatusCode::OK);
        assert_eq!(send(&state, "POST", "/v1/firewall/panic", "").await.unwrap().status(), StatusCode::OK);
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn missing_or_wrong_token_returns_401() {
        let (state, dir) = setup_test_state();
        let app = build_router(state);

        let req_missing = Request::builder()
            .uri("/v1/status")
            .header(header::HOST, "127.0.0.1:47821")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req_missing).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let req_wrong = Request::builder()
            .uri("/v1/status")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer wrong-token")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req_wrong).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn speed_limits_require_authorization_and_valid_rates() {
        let (state, dir) = setup_test_state();
        let app = build_router(state);
        let request = |token: &str, rate: u64| {
            Request::builder()
                .method("PUT")
                .uri("/v1/speed-limits")
                .header(header::HOST, "127.0.0.1:47821")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(r#"{{"app_id":1,"upload_bps":{rate},"download_bps":null}}"#)))
                .unwrap()
        };
        assert_eq!(app.clone().oneshot(request("wrong", 65536)).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(app.oneshot(request("secret-token-123", 1)).await.unwrap().status(), StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn preset_request(method: &str, path: &str, body: &str) -> Request {
        Request::builder()
            .method(method)
            .uri(format!("/v1/firewall/{path}"))
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    async fn json_body(resp: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn preset_changes_need_the_write_guard_and_count_once() {
        let (mut state, dir) = setup_test_state();
        let app = build_router(state.clone());
        let resp = app.clone().oneshot(preset_request("GET", "presets", "")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let presets = json_body(resp).await;
        assert_eq!(presets["presets"][0]["id"], "windows-tools");
        assert_eq!(presets["presets"][1]["state"], "off");

        let off = r#"{"enabled":false}"#;
        let resp = app.clone().oneshot(preset_request("POST", "presets/no-such-preset", off)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(json_body(resp).await["code"], "preset_not_found");
        let resp = app.clone().oneshot(preset_request("POST", "presets/script-hosts", off)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(state.fw_rate_limiter.lock().unwrap().len(), 2);

        state.client_verifier = Arc::new(RejectFakeProcess);
        let resp = build_router(state.clone())
            .oneshot(preset_request("POST", "presets/script-hosts", r#"{"enabled":true}"#)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(state.read_db.lock().unwrap().read_fw_rules().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn preset_switch_reports_state_errors_and_a_disabled_firewall() {
        let (mut state, dir) = setup_test_state();
        let backend = Arc::new(nettle_core::firewall::FakeFirewallBackend::new_healthy());
        state.fw = Arc::new(FirewallManager::new(backend.clone(), None));
        let preset = presets::find("windows-tools").unwrap();
        // Made-up paths: closing connections must not touch programs of this PC.
        let programs = [r"Z:\nettle-test\mshta.exe".to_string(), r"Z:\nettle-test\hh.exe".to_string()];
        let switch = |enable| switch_firewall_preset(&state, preset, &programs, enable);
        let log = || state.read_db.lock().unwrap().read_fw_log(1).unwrap()[0].detail.clone();

        backend.status_override.lock().unwrap().private_enabled = false;
        let resp = switch(true);
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(json_body(resp).await["code"], "firewall_off");
        backend.status_override.lock().unwrap().private_enabled = true;

        backend.applies_left.store(1, Ordering::SeqCst);
        let resp = switch(true);
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(json_body(resp).await["error"], "access denied");
        assert!(backend.rules.lock().unwrap().is_empty());
        assert!(log().contains("not switched on"));
        backend.applies_left.store(usize::MAX, Ordering::SeqCst);

        let view = json_body(switch(true)).await;
        assert_eq!(view["preset"]["state"], "on");
        assert_eq!(view["preset"]["programs"][1]["status"], "blocked");
        assert_eq!(log(), "Preset 'windows-tools' switched on: 2 rules added");
        assert_eq!(json_body(switch(false)).await["preset"]["state"], "off");
        assert_eq!(log(), "Preset 'windows-tools' switched off: 2 rules removed");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn policy_check_reads_this_pc() {
        let (state, dir) = setup_test_state();
        let resp = build_router(state).oneshot(preset_request("GET", "policy-check", "")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(json_body(resp).await["items"].as_array().unwrap().len(), 21);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn wrong_host_and_any_origin_are_rejected() {
        let (state, dir) = setup_test_state();
        let app = build_router(state);

        let req_bad_host = Request::builder()
            .uri("/v1/status")
            .header(header::HOST, "evil.example:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req_bad_host).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let req_origin = Request::builder()
            .uri("/v1/status")
            .header(header::HOST, "localhost:47821")
            .header(header::ORIGIN, "https://evil.example")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req_origin).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn usage_picks_right_table_and_enforces_point_cap() {
        let (state, dir) = setup_test_state();

        // Insert > 5000 minute points directly via a writer to verify point cap.
        {
            let mut writer = Database::open(&state.db_path).unwrap();
            let mut batch = FlushBatch::default();
            batch.apps.insert(
                r"C:\test.exe".to_string(),
                AppBatchEntry {
                    name: "Test App".to_string(),
                    sha256: None,
                    first_seen: 1_796_083_200,
                    last_seen: 1_796_083_200 + 5100 * 60,
                },
            );
            for i in 0..5050i64 {
                batch.usage_1m.insert(
                    (r"C:\test.exe".to_string(), 1_796_083_200 + i * 60),
                    (10, 5),
                );
            }
            writer.flush_batch(&batch, 500).unwrap();
        }

        let app = build_router(state);

        // Auto resolution for 1h span -> 1m
        let req_1m = Request::builder()
            .uri("/v1/usage?from=1796083200&to=1796086800")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req_1m).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["resolution"], "1m");

        // Auto resolution for 2d span -> 1h
        let req_1h = Request::builder()
            .uri("/v1/usage?from=1796083200&to=1796256000")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req_1h).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["resolution"], "1h");

        // Explicit 1m over 5050 points -> 400 Bad Request
        let req_cap = Request::builder()
            .uri("/v1/usage?from=1796083200&to=1796500000&resolution=1m")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req_cap).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn enrichment_endpoints_return_expected_shapes() {
        let (state, dir) = setup_test_state();
        let app = build_router(state);

        let req_status = Request::builder()
            .uri("/v1/enrichment/status")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req_status).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let req_groups = Request::builder()
            .uri("/v1/groups?by=country")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req_groups).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let req_domains = Request::builder()
            .uri("/v1/apps/1/domains")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req_domains).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn alert_endpoints_work_and_persist_changes() {
        let (state, dir) = setup_test_state();
        {
            let wdb = state.write_db.lock().unwrap();
            wdb.insert_alert_if_new(
                "first-app",
                "warning",
                Some(1),
                "New app",
                "Body",
                "{}",
                "first-app:1",
                1_800_000_000,
            )
            .unwrap();
        }
        let app = build_router(state);

        let req = Request::builder()
            .uri("/v1/alerts")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["unread_count"], 1);
        let alert_id = json["alerts"][0]["id"].as_i64().unwrap();

        let req_read = Request::builder()
            .method("POST")
            .uri(format!("/v1/alerts/{alert_id}/read"))
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req_read).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let req_settings = Request::builder()
            .uri("/v1/alerts/settings")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req_settings).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn remote_access_opens_only_the_calling_app_and_survives_removing_all_blocks() {
        let (mut state, dir) = setup_test_state();
        let open = |state: &ApiState| state.fw.backend.exists(REMOTE_ACCESS_RULE).unwrap();

        state.client_verifier = Arc::new(RejectFakeProcess);
        // A path in the request must never count.
        let body = r#"{"enabled":true,"exe_path":"C:\\evil.exe"}"#;
        assert_eq!(send(&state, "PUT", "/v1/remote-access", body).await.unwrap().status(), StatusCode::FORBIDDEN);
        assert!(!open(&state));

        state.client_verifier = Arc::new(AllowFakeUi);
        assert_eq!(send(&state, "PUT", "/v1/remote-access", body).await.unwrap().status(), StatusCode::NO_CONTENT);
        assert!(open(&state));
        assert!(state.fw.backend.list_nettle_rules().unwrap().is_empty(), "not listed as a block or as drift");
        assert_eq!(send(&state, "POST", "/v1/firewall/panic", "").await.unwrap().status(), StatusCode::OK);
        assert!(open(&state));
        send(&state, "PUT", "/v1/remote-access", r#"{"enabled":false}"#).await.unwrap();
        assert!(!open(&state));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn firewall_write_guard_rate_limit_refusals_and_panic() {
        let (mut state, dir) = setup_test_state();

        // Insert a protected svchost app row.
        {
            let mut wdb = state.write_db.lock().unwrap();
            let mut batch = FlushBatch::default();
            batch.apps.insert(
                r"C:\Windows\System32\svchost.exe".to_string(),
                AppBatchEntry {
                    name: "svchost.exe".to_string(),
                    sha256: None,
                    first_seen: 1_796_083_200,
                    last_seen: 1_796_083_260,
                },
            );
            wdb.flush_batch(&batch, 500).unwrap();
        }

        // 1. Reject non-UI client process.
        state.client_verifier = Arc::new(RejectFakeProcess);
        let app_reject = build_router(state.clone());
        let req_rej = Request::builder()
            .method("POST")
            .uri("/v1/firewall/rules")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"app_id":1,"direction":"out","action":"block","duration":"forever"}"#))
            .unwrap();
        let resp = app_reject.oneshot(req_rej).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // 2. Allow UI client process, test svchost refusal reason, rule create + panic.
        state.client_verifier = Arc::new(AllowFakeUi);
        let app = build_router(state.clone());

        let svchost_id: i64 = state
            .read_db
            .lock()
            .unwrap()
            .find_app_by_exe_path(r"C:\Windows\System32\svchost.exe")
            .unwrap()
            .unwrap()
            .id;
        let req_svc = Request::builder()
            .method("POST")
            .uri("/v1/firewall/rules")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(format!(
                r#"{{"app_id":{svchost_id},"direction":"out","action":"block","duration":"forever"}}"#
            )))
            .unwrap();
        let resp = app.clone().oneshot(req_svc).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["code"], "svchost_unsupported");

        // 3. Create valid rule for app_id 1, then panic removes it.
        let req_ok = Request::builder()
            .method("POST")
            .uri("/v1/firewall/rules")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"app_id":1,"direction":"out","action":"block","duration":3600}"#))
            .unwrap();
        let resp = app.clone().oneshot(req_ok).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(state.fw.backend.list_nettle_rules().unwrap().len(), 1);

        let req_panic = Request::builder()
            .method("POST")
            .uri("/v1/firewall/panic")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req_panic).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(state.fw.backend.list_nettle_rules().unwrap().len(), 0);

        // 4. Rate limit after 20 writes in 60s.
        for _ in 0..20 {
            state.fw_rate_limiter.lock().unwrap().push_back(Instant::now());
        }
        let req_rl = Request::builder()
            .method("POST")
            .uri("/v1/firewall/panic")
            .header(header::HOST, "127.0.0.1:47821")
            .header(header::AUTHORIZATION, "Bearer secret-token-123")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req_rl).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn installed_ui_path_check_enforces_install_dir_and_debug_override() {
        let dir = Path::new(r"C:\Program Files\Nettle");
        assert!(is_allowed_ui_exe(
            r"C:\Program Files\Nettle\Nettle.exe",
            Some(dir),
            None
        ));
        assert!(!is_allowed_ui_exe(
            r"C:\Temp\Nettle.exe",
            Some(dir),
            None
        ));
        assert!(!is_allowed_ui_exe(
            r"C:\Program Files\Nettle\evil.exe",
            Some(dir),
            None
        ));
        let dev_res = is_allowed_ui_exe(
            r"D:\Projects\Nettle\ui\src-tauri\target\debug\ui.exe",
            Some(dir),
            Some(r"D:\Projects\Nettle\ui\src-tauri\target\debug\ui.exe"),
        );
        assert_eq!(dev_res, cfg!(debug_assertions));
    }
}
// Device discovery requests are local and require the same verified UI as firewall writes.
#[derive(Deserialize)]
struct DeviceAction { network: String }
#[derive(Deserialize)]
struct DevicePrefsAction { network: String, auto_scan: bool, interval_minutes: u32 }
#[derive(Deserialize)]
struct DeviceRenameAction { network: String, key: String, alias: String }

fn device_guard(state: &ApiState, peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>) -> Result<(), Response> {
    state.client_verifier.verify_peer(peer.map(|c| c.0 .0), state.port)
        .map(|_| ()).map_err(|_| json_error(StatusCode::FORBIDDEN, "Nettle UI verification failed"))
}
async fn get_devices(State(state): State<ApiState>) -> Response {
    let devices = state.devices.clone();
    match tokio::task::spawn_blocking(move || devices.snapshot()).await {
        Ok(Ok(data)) => Json(data).into_response(),
        Ok(Err(e)) => json_error(StatusCode::SERVICE_UNAVAILABLE, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "Device inventory unavailable"),
    }
}
async fn device_select(State(state): State<ApiState>, peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>, Json(body): Json<DeviceAction>) -> Response {
    if let Err(r) = device_guard(&state, peer) { return r; }
    let devices = state.devices.clone();
    device_action_result(tokio::task::spawn_blocking(move || devices.select(&body.network)).await)
}
async fn device_scan(State(state): State<ApiState>, peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>) -> Response {
    if let Err(r) = device_guard(&state, peer) { return r; }
    let devices = state.devices.clone();
    device_action_result(tokio::task::spawn_blocking(move || devices.start(false)).await)
}
async fn device_preferences(State(state): State<ApiState>, peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>, Json(body): Json<DevicePrefsAction>) -> Response {
    if let Err(r) = device_guard(&state, peer) { return r; }
    let devices = state.devices.clone();
    device_action_result(tokio::task::spawn_blocking(move || devices.preferences(&body.network, body.auto_scan, body.interval_minutes)).await)
}
async fn device_rename(State(state): State<ApiState>, peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>, Json(body): Json<DeviceRenameAction>) -> Response {
    if let Err(r) = device_guard(&state, peer) { return r; }
    let devices = state.devices.clone();
    device_action_result(tokio::task::spawn_blocking(move || devices.rename(&body.network, &body.key, &body.alias)).await)
}
fn device_action_result(result: Result<Result<(), String>, tokio::task::JoinError>) -> Response {
    match result {
        Ok(Ok(())) => Json(serde_json::json!({"ok":true})).into_response(),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, e),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "Device request failed"),
    }
}
