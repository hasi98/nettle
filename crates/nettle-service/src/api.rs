// SPDX-License-Identifier: GPL-3.0-or-later

//! Local-only HTTP + WebSocket API (`127.0.0.1`) with bearer token, Host, and Origin guards.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nettle_core::dns::DnsMap;
use nettle_core::geoip::{GeoIpReader, GeoIpStatus};
use nettle_core::rdns::ReverseDnsWorker;
use nettle_core::ring_buffer::{LiveRingBuffer, LiveTick};
use nettle_core::storage::{
    local_midnight_utc, local_tz_offset_secs, AlertQuery, AlertRow, AlertSettings, AppDomainRow,
    AppUsageSeries, AwaySummary, ConnectionRow, Database, GroupBy, GroupRow, UsageQueryError,
    UsageResolution,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;

use crate::runner::now_utc_secs;
use crate::service_scm::grant_interactive_read_acl;

pub const MAX_USAGE_POINTS: usize = 5000;

#[derive(Clone)]
pub struct ApiState {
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
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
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

pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/v1/status", get(get_status))
        .route("/v1/apps", get(get_apps))
        .route("/v1/apps/{id}/domains", get(get_app_domains))
        .route("/v1/usage", get(get_usage))
        .route("/v1/connections", get(get_connections))
        .route("/v1/groups", get(get_groups))
        .route("/v1/enrichment/status", get(get_enrichment_status))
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
        .route("/v1/alerts/learning/reset", post(post_reset_learning))
        .route("/v1/ui/seen", post(post_ui_seen))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state)
}

pub async fn serve_api(
    state: ApiState,
    shutdown: Arc<AtomicBool>,
) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], state.port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Failed to bind API server on {addr}: {e}"))?;

    tracing::info!(%addr, "Local HTTP/WS API listening");

    let router = build_router(state);
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            while !shutdown.load(Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|e| format!("API server error: {e}"))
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

    let res = state.read_db.lock().unwrap().read_usage(
        from,
        to,
        resolution,
        q.app_id,
        MAX_USAGE_POINTS,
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
                let Ok(json) = serde_json::to_string(&alert) else {
                    continue;
                };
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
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

        let state = ApiState {
            token: Arc::new("secret-token-123".to_string()),
            port: 47821,
            started_at: Instant::now(),
            db_path: db_path.clone(),
            read_db: Arc::new(Mutex::new(read_db)),
            write_db: Arc::new(Mutex::new(write_db)),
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
        };
        (state, dir)
    }

    struct NoopPtr;
    impl nettle_core::rdns::PtrResolver for NoopPtr {
        fn resolve_ptr(&self, _ip: std::net::IpAddr) -> Option<String> {
            None
        }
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
}
