// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared runtime loop used by both `run-console` and the Windows service.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nettle_core::alerts::evaluate_alerts;
use nettle_core::app_id::AppIdentifier;
use nettle_core::batcher::EventBatcher;
use nettle_core::capture::{stop_stale_session, Direction, EtwCapture};
use nettle_core::config::{ApiConfig, CaptureConfig, StorageConfig};
use nettle_core::dns::DnsMap;
use nettle_core::firewall::{
    current_install_dir, FakeFirewallBackend, FirewallBackend, FirewallManager,
    WindowsFirewallBackend,
};
use nettle_core::geoip::{default_geo_dir, download_dbip_databases, GeoIpReader};
use nettle_core::rdns::{ReverseDnsWorker, NEGATIVE_RDNS_TTL_SECS, POSITIVE_RDNS_TTL_SECS};
use nettle_core::ring_buffer::{LiveRingBuffer, LiveTick};
use nettle_core::storage::{
    local_tz_offset_secs, normalize_ip_str, resolve_db_path, AlertRow, Database, HostRecord,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::api::{
    default_token_path, load_or_create_token, serve_api, ApiState, WindowsClientProcessVerifier,
};

const MONTHLY_SECONDS: u64 = 30 * 86_400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichmentConfigFile {
    pub reverse_dns_enabled: bool,
    pub geoip_auto_download: bool,
}

impl Default for EnrichmentConfigFile {
    fn default() -> Self {
        Self {
            reverse_dns_enabled: true,
            geoip_auto_download: true,
        }
    }
}

pub fn enrichment_config_path() -> PathBuf {
    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    program_data.join("Nettle").join("enrichment.json")
}

pub fn load_enrichment_config() -> EnrichmentConfigFile {
    let path = enrichment_config_path();
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn now_utc_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn spawn_geoip_download(geo_dir: PathBuf, geoip: Arc<Mutex<GeoIpReader>>, now: i64) {
    let _ = std::thread::Builder::new()
        .name("nettle-geoip-dl".to_string())
        .spawn(move || {
            tracing::info!(dir = %geo_dir.display(), "Downloading DB-IP Lite GeoIP/ASN databases");
            match download_dbip_databases(&geo_dir, now) {
                Ok(()) => {
                    geoip.lock().unwrap().reload(&geo_dir);
                    tracing::info!("DB-IP Lite databases updated and reloaded");
                }
                Err(err) => {
                    tracing::warn!(error = %err, "Failed to download DB-IP Lite databases");
                }
            }
        });
}

fn enrich_ips(
    ips: &[String],
    now: i64,
    reverse_dns_enabled: bool,
    dns_map: &Mutex<DnsMap>,
    rdns: &ReverseDnsWorker,
    geoip: &Mutex<GeoIpReader>,
    db: &mut Database,
) {
    if ips.is_empty() {
        return;
    }

    let mut records = Vec::new();
    for raw_ip in ips {
        let norm = normalize_ip_str(raw_ip);
        let Ok(ip) = norm.parse::<IpAddr>() else {
            continue;
        };

        let mut domain = None;
        let mut domain_source = None;
        let mut ttl = POSITIVE_RDNS_TTL_SECS;

        if let Some(dns_entry) = dns_map.lock().unwrap().lookup(ip, now) {
            domain = Some(dns_entry.domain.clone());
            domain_source = Some("dns-query".to_string());
        } else if reverse_dns_enabled {
            match rdns.lookup_cached(ip, now) {
                Some(Some(host)) => {
                    domain = Some(host);
                    domain_source = Some("reverse-dns".to_string());
                }
                Some(None) => {
                    ttl = NEGATIVE_RDNS_TTL_SECS;
                }
                None => {
                    rdns.enqueue(ip, now);
                }
            }
        }

        let geo = geoip.lock().unwrap().lookup(ip);
        records.push(HostRecord {
            ip: norm,
            domain,
            domain_source,
            country_code: geo.country_code,
            asn: geo.asn,
            asn_org: geo.asn_org,
            resolved_at: now,
            expires_at: now.saturating_add(ttl),
        });
    }

    if let Err(err) = db.upsert_hosts(&records) {
        tracing::warn!(error = %err, "Failed to upsert enriched host records");
    }
}

pub fn run_nettle_runtime(running: Arc<AtomicBool>) -> Result<(), String> {
    let storage_cfg = StorageConfig::default();
    let capture_cfg = CaptureConfig::default();
    let api_cfg = ApiConfig::default();
    let db_path = resolve_db_path(&storage_cfg);

    let mut db = Database::open(&db_path)
        .map_err(|e| format!("Failed to open SQLite database at {}: {e}", db_path.display()))?;
    tracing::info!(db = %db_path.display(), "Opened SQLite database");

    match db.run_maintenance(
        now_utc_secs(),
        local_tz_offset_secs(),
        &storage_cfg.retention,
    ) {
        Ok(stats) => tracing::info!(?stats, "Startup maintenance complete"),
        Err(err) => tracing::error!(error = %err, "Startup maintenance failed"),
    }

    let token_path = default_token_path();
    let token = load_or_create_token(&token_path)?;
    let read_db = Database::open_read_only(&db_path).map_err(|e| {
        format!(
            "Failed to open read-only SQLite connection at {}: {e}",
            db_path.display()
        )
    })?;
    let write_db = Database::open(&db_path).map_err(|e| {
        format!(
            "Failed to open API writable SQLite connection at {}: {e}",
            db_path.display()
        )
    })?;

    match stop_stale_session(&capture_cfg.session_name) {
        Ok(true) => tracing::warn!(
            session = %capture_cfg.session_name,
            "Stopped stale ETW session left over from a previous run"
        ),
        Ok(false) => {}
        Err(err) => tracing::warn!(
            session = %capture_cfg.session_name,
            error = %err,
            "Could not check stale ETW session"
        ),
    }

    let geo_dir = default_geo_dir();
    let geoip = Arc::new(Mutex::new(GeoIpReader::open_dir(&geo_dir)));
    let enrichment_cfg = load_enrichment_config();
    if enrichment_cfg.geoip_auto_download {
        let status = geoip.lock().unwrap().status();
        let now = now_utc_secs();
        let needs_dl = status.city_db_date.is_none_or(|d| now.saturating_sub(d as i64) >= MONTHLY_SECONDS as i64)
            || status.asn_db_date.is_none_or(|d| now.saturating_sub(d as i64) >= MONTHLY_SECONDS as i64);
        if needs_dl {
            spawn_geoip_download(geo_dir.clone(), Arc::clone(&geoip), now);
        }
    }

    let dns_map = Arc::new(Mutex::new(DnsMap::new()));
    let rdns = Arc::new(ReverseDnsWorker::new());
    let batcher = Arc::new(Mutex::new(EventBatcher::new(AppIdentifier::new())));
    let ring_buffer = Arc::new(Mutex::new(LiveRingBuffer::default()));
    let capture_running = Arc::new(AtomicBool::new(false));
    let dropped_events = Arc::new(AtomicU64::new(0));
    let (live_tx, _) = broadcast::channel::<LiveTick>(64);
    let (alert_tx, _) = broadcast::channel::<AlertRow>(64);

    let fw_backend: Arc<dyn FirewallBackend> = match WindowsFirewallBackend::new() {
        Ok(b) => Arc::new(b),
        Err(err) => {
            tracing::error!(error = %err, "Failed to initialize Windows Firewall COM backend");
            Arc::new(FakeFirewallBackend::default())
        }
    };
    let fw = Arc::new(FirewallManager::new(fw_backend, current_install_dir()));
    let startup_reconcile = fw.reconcile_and_expire(&mut db, now_utc_secs());
    tracing::info!(?startup_reconcile, "Startup firewall reconciliation complete");

    let api_state = ApiState {
        token: Arc::new(token),
        port: api_cfg.port,
        started_at: Instant::now(),
        db_path: db_path.clone(),
        read_db: Arc::new(Mutex::new(read_db)),
        write_db: Arc::new(Mutex::new(write_db)),
        ring_buffer: Arc::clone(&ring_buffer),
        capture_running: Arc::clone(&capture_running),
        dropped_events: Arc::clone(&dropped_events),
        live_tx: live_tx.clone(),
        alert_tx: alert_tx.clone(),
        dns_map: Arc::clone(&dns_map),
        rdns: Arc::clone(&rdns),
        geoip: Arc::clone(&geoip),
        fw: Arc::clone(&fw),
        client_verifier: Arc::new(WindowsClientProcessVerifier),
        fw_rate_limiter: Arc::new(Mutex::new(VecDeque::new())),
    };
    let api_shutdown = Arc::clone(&running);
    let api_thread = std::thread::Builder::new()
        .name("nettle-api".to_string())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("failed to build Tokio runtime for API");
            if let Err(err) = rt.block_on(serve_api(api_state, api_shutdown)) {
                tracing::error!(error = %err, "Local API server stopped with error");
            }
        })
        .map_err(|e| format!("Failed to spawn API thread: {e}"))?;

    let batcher_cb = Arc::clone(&batcher);
    let ring_cb = Arc::clone(&ring_buffer);
    let dns_for_net = Arc::clone(&dns_map);
    let dns_for_dns = Arc::clone(&dns_map);

    let capture = EtwCapture::start_with_dns(
        capture_cfg.clone(),
        move |ev| {
            let tz = local_tz_offset_secs();
            let dns_match = ev.remote_addr.and_then(|ip| {
                let mut map = dns_for_net.lock().unwrap();
                map.lookup(ip, ev.timestamp)
                    .filter(|e| e.pid == ev.pid || e.pid == 0)
                    .map(|e| e.domain.clone())
            });

            let (exe_path, name) = if let Ok(mut guard) = batcher_cb.lock() {
                guard.record_with_dns(
                    &ev,
                    tz,
                    dns_match.as_deref().map(|d| (d, "dns-query")),
                )
            } else {
                return;
            };

            let (down, up) = match ev.direction {
                Direction::Download => (ev.bytes, 0),
                Direction::Upload => (0, ev.bytes),
            };
            if let Ok(mut rb) = ring_cb.lock() {
                rb.record(ev.timestamp, &exe_path, &name, down, up);
            }
        },
        move |dns_ev| {
            if let Ok(mut map) = dns_for_dns.lock() {
                map.record_answer(&dns_ev);
            }
        },
    )
    .map_err(|e| format!("Failed to start ETW session '{}': {e}", capture_cfg.session_name))?;

    capture_running.store(true, Ordering::Relaxed);
    tracing::info!(
        session = %capture_cfg.session_name,
        exclude_loopback = capture_cfg.exclude_loopback,
        flush_secs = storage_cfg.flush_interval_secs,
        api_port = api_cfg.port,
        "Nettle capture and local API started"
    );

    let flush_interval = Duration::from_secs(storage_cfg.flush_interval_secs);
    let maint_interval = Duration::from_secs(storage_cfg.maintenance_interval_secs);
    let alert_interval = Duration::from_secs(60);
    let fw_reconcile_interval = Duration::from_secs(300);
    let mut last_tick = Instant::now();
    let mut last_flush = Instant::now();
    let mut last_maint = Instant::now();
    let mut last_alert_eval = Instant::now();
    let mut last_fw_reconcile = Instant::now();
    let mut last_lost_count = 0u64;

    while !running.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));

        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            let snap_ts = now_utc_secs().saturating_sub(1);
            let dropped = dropped_events.load(Ordering::Relaxed);
            if let Ok(rb) = ring_buffer.lock() {
                let tick = rb.snapshot_second(snap_ts, dropped);
                let _ = live_tx.send(tick);
            }
        }

        if last_flush.elapsed() >= flush_interval {
            last_flush = Instant::now();
            let batch = batcher.lock().unwrap().take_batch();
            if !batch.is_empty() {
                if let Err(err) =
                    db.flush_batch(&batch, storage_cfg.max_connections_per_app_per_day)
                {
                    tracing::error!(error = %err, "Failed to flush batch to SQLite");
                }
            }

            // Enrich newly seen and uncached/expired IPs from the last 7 days (slow backfill).
            let now = now_utc_secs();
            let cfg = load_enrichment_config();
            if let Ok(ips) = db.read_ips_needing_enrichment(now - 7 * 86_400, now, 32) {
                enrich_ips(
                    &ips,
                    now,
                    cfg.reverse_dns_enabled,
                    &dns_map,
                    &rdns,
                    &geoip,
                    &mut db,
                );
            }

            let lost = capture.lost_events_count();
            dropped_events.store(lost, Ordering::Relaxed);
            if lost > last_lost_count {
                tracing::warn!(
                    total_lost = lost,
                    delta = lost - last_lost_count,
                    "ETW capture reported lost/dropped events"
                );
                last_lost_count = lost;
            }
        }

        if last_alert_eval.elapsed() >= alert_interval {
            last_alert_eval = Instant::now();
            let now = now_utc_secs();
            match evaluate_alerts(&db, now, local_tz_offset_secs()) {
                Ok(new_alerts) => {
                    for alert in new_alerts {
                        let _ = alert_tx.send(alert);
                    }
                }
                Err(err) => tracing::error!(error = %err, "Alert evaluation failed"),
            }
        }

        if last_fw_reconcile.elapsed() >= fw_reconcile_interval {
            last_fw_reconcile = Instant::now();
            let rep = fw.reconcile_and_expire(&mut db, now_utc_secs());
            if rep.recreated > 0 || rep.expired > 0 || !rep.drift.is_empty() || rep.last_error.is_some() {
                tracing::info!(?rep, "Periodic firewall reconciliation");
            }
        }

        if last_maint.elapsed() >= maint_interval {
            last_maint = Instant::now();
            let now = now_utc_secs();
            match db.run_maintenance(now, local_tz_offset_secs(), &storage_cfg.retention) {
                Ok(stats) => tracing::info!(?stats, "Hourly maintenance complete"),
                Err(err) => tracing::error!(error = %err, "Hourly maintenance failed"),
            }
            dns_map.lock().unwrap().prune_expired(now);

            let cfg = load_enrichment_config();
            if cfg.geoip_auto_download {
                let status = geoip.lock().unwrap().status();
                let needs_dl = status.city_db_date.is_none_or(|d| now.saturating_sub(d as i64) >= MONTHLY_SECONDS as i64);
                if needs_dl {
                    spawn_geoip_download(geo_dir.clone(), Arc::clone(&geoip), now);
                }
            }
        }
    }

    tracing::info!("Shutting down: stopping ETW session and flushing final batch...");
    capture_running.store(false, Ordering::Relaxed);
    if let Err(err) = capture.stop() {
        tracing::warn!(error = %err, "Error while stopping ETW session");
    }

    let final_batch = batcher.lock().unwrap().take_batch();
    if !final_batch.is_empty() {
        if let Err(err) = db.flush_batch(&final_batch, storage_cfg.max_connections_per_app_per_day)
        {
            tracing::error!(error = %err, "Failed to flush final batch to SQLite");
        }
    }
    drop(db);
    let _ = api_thread.join();
    tracing::info!("Nettle runtime stopped cleanly");
    Ok(())
}
