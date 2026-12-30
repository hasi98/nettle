// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared runtime loop used by both `run-console` and the Windows service.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nettle_core::alerts::evaluate_alerts;
use nettle_core::app_id::AppIdentifier;
use nettle_core::batcher::EventBatcher;
use nettle_core::capture::{stop_stale_session, Direction, EtwCapture};
use nettle_core::config::{ApiConfig, CaptureConfig, StorageConfig};
use nettle_core::dns::DnsMap;
use nettle_core::dns_cache::read_dns_cache;
use nettle_core::firewall::{
    current_install_dir, FakeFirewallBackend, FirewallBackend, FirewallManager,
    WindowsFirewallBackend,
};
use nettle_core::geoip::{default_geo_dir, download_dbip_databases, GeoIpReader};
use nettle_core::rdns::{
    is_non_routable_ip, RdnsCacheEntry, ReverseDnsWorker, NEGATIVE_RDNS_TTL_SECS, POSITIVE_RDNS_TTL_SECS,
};
use nettle_core::ring_buffer::{LiveRingBuffer, LiveTick};
use nettle_core::storage::{
    local_tz_offset_secs, normalize_ip, normalize_ip_str, resolve_db_path, AlertRow, Database, HostRecord,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::api::{
    bind_api, default_token_path, load_or_create_token, serve_api, ApiState, WindowsClientProcessVerifier,
};
use crate::auto_rules::AutoRules;
use crate::emergency::{clear_running, clear_saved, Emergency, RegistryRequests};

const MONTHLY_SECONDS: u64 = 30 * 86_400;
/// How soon to look again for a reverse DNS answer that is still on its way.
const PENDING_NAME_TTL_SECS: i64 = 5;
/// Addresses checked per flush.
const ADDRESSES_PER_ROUND: usize = 128;
/// No more lookups are queued above this, so an address used just now does not wait behind old ones.
const MAX_WAITING_LOOKUPS: usize = 64;
/// Lookups made while Nettle runs are seen as they happen, so the DNS cache is only a safety net.
const DNS_CACHE_INTERVAL: Duration = Duration::from_secs(600);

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

/// Replaces the file, also one that a user of this PC made earlier.
pub fn save_enrichment_config(path: &std::path::Path, config: &EnrichmentConfigFile) -> std::io::Result<()> {
    let new = path.with_extension("json.new");
    let _ = std::fs::remove_file(&new);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&new)?;
    std::io::Write::write_all(&mut file, &serde_json::to_vec_pretty(config)?)?;
    drop(file);
    std::fs::rename(&new, path)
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

/// Adds the names in the DNS cache of Windows, for lookups that Nettle did not see.
/// Stops after a failure: the names are nice to have, so a slow or broken WMI is left alone.
fn spawn_dns_cache_reader(running: Arc<AtomicBool>, dns_map: Arc<Mutex<DnsMap>>) {
    let _ = std::thread::Builder::new()
        .name("nettle-dns-cache".to_string())
        .spawn(move || {
            while !running.load(Ordering::SeqCst) {
                match read_dns_cache(now_utc_secs()) {
                    Ok(answers) => {
                        tracing::debug!(answers = answers.len(), "Read the Windows DNS cache");
                        let mut map = dns_map.lock().unwrap();
                        for answer in &answers {
                            map.record_answer(answer);
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "Not reading the Windows DNS cache any more");
                        return;
                    }
                }
                let read_at = Instant::now();
                while read_at.elapsed() < DNS_CACHE_INTERVAL && !running.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        });
}

/// Adds names and countries to a few addresses used in the last 7 days (slow backfill).
/// `recheck` is set when addresses without a name that wait longer than this many seconds must be
/// checked again now: at the start and after reverse DNS was off.
fn enrich_addresses(
    db: &mut Database,
    now: i64,
    reverse_dns_enabled: bool,
    recheck: &mut Option<i64>,
    dns_map: &Mutex<DnsMap>,
    rdns: &ReverseDnsWorker,
    geoip: &Mutex<GeoIpReader>,
) {
    if !reverse_dns_enabled {
        rdns.cancel_waiting();
        *recheck = Some(0);
    } else if let Some(max_wait) = *recheck {
        match db.expire_unnamed_hosts(now, max_wait) {
            Ok(_) => *recheck = None,
            Err(err) => tracing::warn!(error = %err, "Failed to recheck addresses without a name"),
        }
    }

    let new_names: Vec<(String, String)> = dns_map
        .lock()
        .unwrap()
        .take_new_names(now)
        .into_iter()
        .map(|(ip, name)| (normalize_ip(ip), name))
        .collect();
    if let Err(err) = db.name_hosts(&new_names, now.saturating_add(POSITIVE_RDNS_TTL_SECS)) {
        tracing::warn!(error = %err, "Failed to save new names of known addresses");
    }

    let Ok(ips) = db.read_ips_needing_enrichment(now - 7 * 86_400, now, ADDRESSES_PER_ROUND) else {
        return;
    };
    let mut records = Vec::new();
    for (raw_ip, has_dns_name) in &ips {
        let norm = normalize_ip_str(raw_ip);
        let Ok(ip) = norm.parse::<IpAddr>() else {
            continue;
        };

        let mut domain = None;
        let mut domain_source = None;
        let mut ttl = NEGATIVE_RDNS_TTL_SECS;

        if let Some(dns_entry) = dns_map.lock().unwrap().lookup(ip, now) {
            domain = Some(dns_entry.domain.clone());
            domain_source = Some("dns-query".to_string());
            ttl = POSITIVE_RDNS_TTL_SECS;
        } else if *has_dns_name {
            // The saved name stays; a reverse DNS name would not replace it.
            ttl = POSITIVE_RDNS_TTL_SECS;
        } else if reverse_dns_enabled && !is_non_routable_ip(ip) {
            match rdns.lookup_cached(ip, now) {
                Some(RdnsCacheEntry { hostname: Some(host), .. }) => {
                    domain = Some(host);
                    domain_source = Some("reverse-dns".to_string());
                    ttl = POSITIVE_RDNS_TTL_SECS;
                }
                Some(entry) if entry.failures > 0 => ttl = entry.expires_at - now,
                Some(_) => {}
                None => {
                    // Also covers a full queue: the lookup is simply tried again.
                    if rdns.queue_depth() < MAX_WAITING_LOOKUPS {
                        rdns.enqueue(ip, now);
                    }
                    ttl = PENDING_NAME_TTL_SECS;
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

// flush_batch is one transaction. Retry the same immutable snapshot only after
// rollback, outside the capture lock, and stop immediately after a commit.
fn retry_flush<E: std::fmt::Display>(
    mut write: impl FnMut() -> Result<(), E>,
    mut wait: impl FnMut(Duration),
) -> Result<(), E> {
    for delay in [100, 400] {
        match write() {
            Ok(()) => return Ok(()),
            Err(error) => tracing::warn!(%error, delay, "Retrying SQLite batch"),
        }
        wait(Duration::from_millis(delay));
    }
    write()
}

pub fn run_nettle_runtime(running: Arc<AtomicBool>) -> Result<(), String> {
    run_with_ready(running, None, || {})
}

pub fn run_with_ready(
    running: Arc<AtomicBool>,
    portable_parent: Option<u32>,
    ready: impl FnOnce(),
) -> Result<(), String> {
    let storage_cfg = StorageConfig::default();
    let capture_cfg = CaptureConfig::default();
    let api_cfg = ApiConfig::default();
    // Reserve the endpoint before touching the database or stopping any ETW session.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to create API runtime: {e}"))?;
    let listener = rt.block_on(bind_api(api_cfg.port))?;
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

    let dns_map = Arc::new(Mutex::new(DnsMap::new()));
    let rdns = Arc::new(ReverseDnsWorker::new());
    spawn_dns_cache_reader(Arc::clone(&running), Arc::clone(&dns_map));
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
    // A portable Nettle has its own rules, which the command does not know.
    let mut emergency = portable_parent.is_none().then(|| {
        Emergency::new(Box::new(RegistryRequests::default()), db_path.with_file_name("panic-done"))
    });
    if let Some(emergency) = &mut emergency {
        emergency.poll(|step| clear_saved(step, &db_path, &fw, &mut db));
    }
    let startup_reconcile = fw.reconcile_and_expire(&mut db, now_utc_secs());
    tracing::info!(?startup_reconcile, "Startup firewall reconciliation complete");

    let speed_limits = Arc::new(crate::speed_limits::SpeedManager::new(
        db_path.with_file_name("speed-limits.json"), &read_db,
    ));
    let computer_limit = Arc::new(crate::computer_limit::ComputerLimit::new(
        db_path.with_file_name("computer-limit.json"), Box::new(crate::computer_limit::ThisPc),
    ));
    let sites = Arc::new(crate::sites::Sites::new(
        db_path.parent().unwrap_or(std::path::Path::new(".")), Arc::new(crate::sites::ThisPc),
    ));
    let write_db = Arc::new(Mutex::new(write_db));
    let rules_db = Database::open_read_only(&db_path)
        .map_err(|e| format!("Failed to open SQLite database at {}: {e}", db_path.display()))?;
    let priorities = Arc::new(crate::priorities::Priorities::new(
        db_path.with_file_name("priorities.json"), Arc::clone(&speed_limits), Arc::clone(&computer_limit),
    ));
    let pending = Arc::clone(&batcher);
    let auto_rules = Arc::new(AutoRules::new(db_path.with_file_name("auto-rules.json"), crate::auto_rules::Deps {
        fw: Arc::clone(&fw),
        speed: Arc::clone(&speed_limits),
        computer: Arc::clone(&computer_limit),
        sites: Arc::clone(&sites),
        db: Mutex::new(rules_db),
        write_db: Arc::clone(&write_db),
        alert_tx: alert_tx.clone(),
        pending: Box::new(move |apps, from| pending.lock().unwrap_or_else(|e| e.into_inner()).pending_internet_bytes(apps, from)),
        clock: Box::new(crate::auto_rules::SystemClock),
        close_connections: Box::new(|path| {
            crate::api::close_connections_on_block(path);
        }),
    }));
    let protection = Arc::new(crate::protection::Protection::new(
        db_path.parent().unwrap_or(std::path::Path::new(".")),
        Box::new(crate::protection::ThisPc {
            geo_dir: geo_dir.clone(),
            geoip: Arc::clone(&geoip),
            dns_map: Arc::clone(&dns_map),
            db: Mutex::new(Database::open_read_only(&db_path)
                .map_err(|e| format!("Failed to open SQLite database at {}: {e}", db_path.display()))?),
            batcher: Arc::clone(&batcher),
        }),
        alert_tx.clone(),
    ));
    let devices = Arc::new(crate::devices::DeviceManager::new(write_db.clone(), alert_tx.clone()));
    let modes = Arc::new(crate::modes::Modes::new(
        db_path.with_file_name("modes.json"), auto_rules.clone(), priorities.clone(),
    ));
    let api_state = ApiState {
        modes: modes.clone(),
        devices,
        token: Arc::new(token),
        port: api_cfg.port,
        started_at: Instant::now(),
        db_path: db_path.clone(),
        read_db: Arc::new(Mutex::new(read_db)),
        write_db,
        ring_buffer: Arc::clone(&ring_buffer),
        capture_running: Arc::clone(&capture_running),
        dropped_events: Arc::clone(&dropped_events),
        live_tx: live_tx.clone(),
        alert_tx: alert_tx.clone(),
        dns_map: Arc::clone(&dns_map),
        rdns: Arc::clone(&rdns),
        geoip: Arc::clone(&geoip),
        fw: Arc::clone(&fw),
        client_verifier: Arc::new(WindowsClientProcessVerifier(portable_parent)),
        fw_rate_limiter: Arc::new(Mutex::new(VecDeque::new())),
        speed_limits: Arc::clone(&speed_limits),
        priorities: Arc::clone(&priorities),
        computer_limit: Arc::clone(&computer_limit),
        auto_rules: Arc::clone(&auto_rules),
        protection: Arc::clone(&protection),
        sites: Arc::clone(&sites),
        lock: Arc::new(crate::lock::Lock::new(match portable_parent {
            Some(_) => None,
            None => Some(Box::new(crate::lock::RegistryStore::default())),
        })),
    };
    let emergency_state = api_state.clone();
    let guard = Arc::clone(&protection);
    let protection_thread = std::thread::Builder::new()
        .name("nettle-protection".to_string())
        .spawn(move || guard.run())
        .map_err(|e| format!("Failed to spawn the protection thread: {e}"))?;
    let watched = Arc::clone(&sites);
    let sites_thread = std::thread::Builder::new()
        .name("nettle-sites".to_string())
        .spawn(move || watched.run())
        .map_err(|e| format!("Failed to spawn the websites thread: {e}"))?;
    // Restore Hotspot before the first block list download.
    modes.tick();
    let enrichment_cfg = load_enrichment_config();
    if enrichment_cfg.geoip_auto_download && !modes.hotspot() {
        let status = geoip.lock().unwrap().status();
        let now = now_utc_secs();
        let needs_dl = status.city_db_date.is_none_or(|d| now.saturating_sub(d as i64) >= MONTHLY_SECONDS as i64)
            || status.asn_db_date.is_none_or(|d| now.saturating_sub(d as i64) >= MONTHLY_SECONDS as i64);
        if needs_dl {
            spawn_geoip_download(geo_dir.clone(), Arc::clone(&geoip), now);
        }
    }

    // Nobody waits for the end of this one, as a server may take long to answer.
    let updated = Arc::clone(&sites);
    std::thread::Builder::new()
        .name("nettle-block-lists".to_string())
        .spawn(move || updated.run_lists())
        .map_err(|e| {
            modes.shutdown();
            format!("Failed to spawn the block list thread: {e}")
        })?;
    let api_shutdown = Arc::clone(&running);
    let api_thread = std::thread::Builder::new()
        .name("nettle-api".to_string())
        .spawn(move || rt.block_on(serve_api(listener, api_state, api_shutdown)))
        .map_err(|e| {
            modes.shutdown();
            format!("Failed to spawn API thread: {e}")
        })?;

    let timezone = Arc::new(AtomicI64::new(local_tz_offset_secs()));
    let capture_timezone = Arc::clone(&timezone);
    let batcher_cb = Arc::clone(&batcher);
    let modes_cb = modes.clone();
    let priority_cb = Arc::clone(&priorities);
    let ring_cb = Arc::clone(&ring_buffer);
    let dns_for_net = Arc::clone(&dns_map);
    let dns_for_dns = Arc::clone(&dns_map);

    let capture = match EtwCapture::start_with_dns(
        capture_cfg.clone(),
        move |ev| {
            let tz = capture_timezone.load(Ordering::Relaxed);
            let dns_match = ev.remote_addr.and_then(|ip| {
                let mut map = dns_for_net.lock().unwrap();
                map.lookup_for_process(ip, ev.pid, ev.timestamp).map(|e| e.domain.clone())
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

            modes_cb.record(&ev);
            priority_cb.record(&exe_path, &ev);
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
    ) {
        Ok(capture) => capture,
        Err(err) => {
            running.store(true, Ordering::SeqCst);
            modes.shutdown();
            protection.stop();
            sites.stop();
            let _ = protection_thread.join();
            let _ = sites_thread.join();
            let _ = api_thread.join();
            return Err(format!("Failed to start ETW session '{}': {err}", capture_cfg.session_name));
        }
    };
    ready();
    let rules = Arc::clone(&auto_rules);
    let mode_timer = modes.clone();
    let rules_thread = std::thread::Builder::new()
        .name("nettle-auto-rules".to_string())
        .spawn(move || rules.run(|| {
            let started = Instant::now();
            mode_timer.tick();
            let elapsed = started.elapsed();
            if elapsed >= Duration::from_millis(50) && mode_timer.gaming() {
                tracing::info!(elapsed_ms = elapsed.as_millis() as u64, "Gaming slow mode tick");
            }
        }));
    if let Err(err) = &rules_thread {
        tracing::error!(error = %err, "Automatic rules do not work");
    }

    let controller = Arc::clone(&priorities);
    let tunnels = Arc::clone(&protection);
    let session = capture_cfg.session_name.clone();
    let priority_thread = std::thread::Builder::new()
        .name("nettle-priorities".to_owned())
        .spawn(move || controller.run(session, &tunnels));
    if let Err(err) = &priority_thread {
        tracing::error!(error = %err, "Speed priorities could not start");
    }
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
    let mut last_gaming_sample: Option<Instant> = None;
    let mut last_emergency = Instant::now();
    let mut last_flush = Instant::now();
    let mut last_maint = Instant::now();
    let mut last_alert_eval = Instant::now();
    let mut last_fw_reconcile = Instant::now();
    let mut last_lost_count = 0u64;
    // Nettle 1.1 and older gave an address a 24-hour wait while its name was still being looked up.
    let mut recheck = Some(NEGATIVE_RDNS_TTL_SECS);

    let mut failed_flush = None;
    while !running.load(Ordering::SeqCst) && !api_thread.is_finished() {
        std::thread::sleep(Duration::from_millis(200));

        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            timezone.store(local_tz_offset_secs(), Ordering::Relaxed);
            let snap_ts = now_utc_secs().saturating_sub(1);
            let dropped = dropped_events.load(Ordering::Relaxed);
            if let Ok(rb) = ring_buffer.lock() {
                let tick = rb.snapshot_second(snap_ts, dropped);
                drop(rb);
                if !modes.gaming() {
                    last_gaming_sample = None;
                } else if last_gaming_sample.is_none_or(|at| at.elapsed() >= Duration::from_secs(15)) {
                    priorities.log_gaming_sample(&tick);
                    last_gaming_sample = Some(last_tick);
                }
                let _ = live_tx.send(tick);
            }
        }

        if last_emergency.elapsed() >= Duration::from_secs(5) {
            last_emergency = Instant::now();
            if let Some(emergency) = &mut emergency {
                emergency.poll(|step| clear_running(step, &emergency_state));
            }
        }

        if last_flush.elapsed() >= flush_interval {
            last_flush = Instant::now();
            let batch = batcher.lock().unwrap().take_batch();
            if !batch.is_empty() {
                if let Err(err) = retry_flush(
                    || db.flush_batch(&batch, storage_cfg.max_connections_per_app_per_day),
                    std::thread::sleep,
                ) {
                    // Do not keep capturing into an unbounded backlog on a persistent failure.
                    failed_flush = Some(format!("SQLite batch failed after three attempts: {err}"));
                    running.store(true, Ordering::SeqCst);
                    break;
                }
            }

            enrich_addresses(
                &mut db,
                now_utc_secs(),
                load_enrichment_config().reverse_dns_enabled,
                &mut recheck,
                &dns_map,
                &rdns,
                &geoip,
            );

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
            let gaming = modes.gaming();
            last_fw_reconcile = Instant::now();
            let rep = fw.reconcile_and_expire(&mut db, now_utc_secs());
            if gaming {
                tracing::info!(
                    elapsed_ms = last_fw_reconcile.elapsed().as_millis() as u64,
                    interval_secs = fw_reconcile_interval.as_secs(),
                    recreated = rep.recreated,
                    expired = rep.expired,
                    drift_count = rep.drift.len(),
                    failed = rep.last_error.is_some(),
                    "Gaming periodic firewall reconciliation"
                );
            } else if rep.recreated > 0 || rep.expired > 0 || !rep.drift.is_empty() || rep.last_error.is_some() {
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
            if cfg.geoip_auto_download && !modes.hotspot() {
                let status = geoip.lock().unwrap().status();
                let needs_dl = status.city_db_date.is_none_or(|d| now.saturating_sub(d as i64) >= MONTHLY_SECONDS as i64);
                if needs_dl {
                    spawn_geoip_download(geo_dir.clone(), Arc::clone(&geoip), now);
                }
            }
        }
    }

    tracing::info!("Shutting down: stopping ETW session and flushing final batch...");
    // In portable mode no service stays that could end a block later.
    modes.shutdown();
    auto_rules.stop(portable_parent.is_some());
    priorities.stop();
    if let Ok(thread) = priority_thread {
        let _ = thread.join();
    }
    computer_limit.stop();
    speed_limits.stop();
    protection.stop();
    sites.stop();
    let _ = protection_thread.join();
    let _ = sites_thread.join();
    if let Ok(thread) = rules_thread {
        let _ = thread.join();
    }
    capture_running.store(false, Ordering::Relaxed);
    if let Err(err) = capture.stop() {
        tracing::warn!(error = %err, "Error while stopping ETW session");
    }

    let final_batch = batcher.lock().unwrap().take_batch();
    if !final_batch.is_empty() {
        if let Err(err) = retry_flush(
            || db.flush_batch(&final_batch, storage_cfg.max_connections_per_app_per_day),
            std::thread::sleep,
        ) {
            failed_flush = Some(format!("Final SQLite flush failed after three attempts: {err}"));
        }
    }
    drop(db);
    api_thread.join().map_err(|_| "API thread panicked".to_string())??;
    if let Some(error) = failed_flush {
        return Err(error);
    }
    tracing::info!("Nettle runtime stopped cleanly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_the_privacy_settings() {
        let path = std::env::temp_dir().join(format!("nettle-enrichment-{}.json", std::process::id()));
        for on in [false, true] {
            save_enrichment_config(&path, &EnrichmentConfigFile { reverse_dns_enabled: on, geoip_auto_download: !on }).unwrap();
            let saved: EnrichmentConfigFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert!(saved.reverse_dns_enabled == on && saved.geoip_auto_download != on);
        }
        std::fs::remove_file(&path).unwrap();
        assert!(save_enrichment_config(&path.join("missing").join("x.json"), &EnrichmentConfigFile::default()).is_err());
    }
    use nettle_core::dns::DnsAnswerEvent;
    use nettle_core::rdns::{PtrAnswer, PtrResolver, FAILED_RDNS_RETRY_SECS};
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn busy_endpoint_fails_before_capture() {
        let first = bind_api(0).await.unwrap();
        let port = first.local_addr().unwrap().port();
        assert!(bind_api(port).await.unwrap_err().contains("Failed to bind"));
    }

    #[test]
    fn sqlite_rollback_then_retry_preserves_exact_totals() {
        use nettle_core::storage::{AppBatchEntry, FlushBatch};

        let mut db = Database::open_in_memory().unwrap();
        let mut batch = FlushBatch::default();
        batch.apps.insert("example.exe".into(), AppBatchEntry {
            name: "Example".into(), sha256: None, first_seen: 60, last_seen: 60,
        });
        batch.usage_1m.insert(("example.exe".into(), 60), (100, 40));
        db.connection().execute_batch(
            "CREATE TEMP TRIGGER fail_once AFTER INSERT ON usage_1m
             BEGIN SELECT RAISE(ABORT, 'test write failure'); END;"
        ).unwrap();
        let mut attempts = 0;
        retry_flush(|| {
            attempts += 1;
            if attempts == 2 {
                let count: i64 = db.connection()
                    .query_row("SELECT COUNT(*) FROM apps", [], |r| r.get(0)).unwrap();
                assert_eq!(count, 0);
                db.connection().execute_batch("DROP TRIGGER fail_once").unwrap();
            }
            db.flush_batch(&batch, 500)
        }, |_| {}).unwrap();
        assert_eq!(attempts, 2);
        let totals: (i64, i64) = db.connection().query_row(
            "SELECT SUM(bytes_down), SUM(bytes_up) FROM usage_1m", [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(totals, (100, 40));
    }

    #[test]
    fn transient_failure_commits_once_and_persistent_failure_is_bounded() {
        for failures in 0..=3 {
            let mut attempts = 0;
            let mut delays = Vec::new();
            let result = retry_flush(|| {
                attempts += 1;
                if attempts <= failures { Err("busy") } else { Ok(()) }
            }, |delay| delays.push(delay));
            assert_eq!(attempts, (failures + 1).min(3));
            assert_eq!(delays.len(), failures.min(2));
            assert_eq!(result.is_ok(), failures < 3);
        }
    }

    struct FakePtr {
        answer: PtrAnswer,
        calls: Arc<AtomicUsize>,
        gate: Arc<Mutex<()>>,
    }

    impl PtrResolver for FakePtr {
        fn resolve_ptr(&self, _: IpAddr) -> PtrAnswer {
            self.calls.fetch_add(1, Ordering::SeqCst);
            drop(self.gate.lock().unwrap());
            self.answer.clone()
        }
    }

    /// Recently used addresses in a fresh database, with a fake reverse DNS server.
    struct Names {
        db: Database,
        recheck: Option<i64>,
        dns_map: Mutex<DnsMap>,
        rdns: ReverseDnsWorker,
        calls: Arc<AtomicUsize>,
        gate: Arc<Mutex<()>>,
        start: i64,
    }

    impl Names {
        fn new(addresses: &[&str], name: Option<&'static str>, queue_cap: usize) -> Self {
            let answer = name.map_or(PtrAnswer::NoName, |n| PtrAnswer::Name(n.to_string()));
            Self::with_answer(addresses, answer, queue_cap)
        }

        fn with_answer(addresses: &[&str], answer: PtrAnswer, queue_cap: usize) -> Self {
            use nettle_core::storage::{AppBatchEntry, ConnectionKey, ConnectionTotals, FlushBatch};

            let start = now_utc_secs();
            let mut db = Database::open_in_memory().unwrap();
            let mut batch = FlushBatch::default();
            batch.apps.insert("example.exe".into(), AppBatchEntry {
                name: "Example".into(), sha256: None, first_seen: start, last_seen: start,
            });
            for address in addresses {
                batch.connections.insert(ConnectionKey {
                    exe_path: "example.exe".into(), day_ts: start - start % 86_400, direction: "out",
                    proto: "tcp", remote_addr: address.to_string(), remote_port: 443,
                }, ConnectionTotals {
                    first_seen: start, last_seen: start, bytes_down: 1, bytes_up: 1,
                    domain: None, domain_source: None,
                });
            }
            db.flush_batch(&batch, 500).unwrap();
            let (calls, gate) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(())));
            let resolver = FakePtr { answer, calls: Arc::clone(&calls), gate: Arc::clone(&gate) };
            let rdns = ReverseDnsWorker::with_resolver(Arc::new(resolver), queue_cap);
            Self { db, recheck: Some(NEGATIVE_RDNS_TTL_SECS), dns_map: Mutex::new(DnsMap::new()), rdns, calls, gate, start }
        }

        fn due(&self, secs: i64) -> usize {
            let now = self.start + secs;
            self.db.read_ips_needing_enrichment(now - 7 * 86_400, now, 32).unwrap().len()
        }

        /// What the runtime loop does at every flush, `secs` after the start.
        fn round(&mut self, secs: i64, reverse_dns_enabled: bool) {
            enrich_addresses(
                &mut self.db, self.start + secs, reverse_dns_enabled, &mut self.recheck,
                &self.dns_map, &self.rdns, &Mutex::new(GeoIpReader::empty()),
            );
        }

        /// An app (or with pid 0 the DNS cache) got `ip` as the answer for `name`.
        fn asked(&self, pid: u32, name: &str, ip: &str, secs: i64) {
            self.dns_map.lock().unwrap().record_answer(&DnsAnswerEvent {
                pid, query_name: name.into(), query_results: ip.into(),
                timestamp: self.start + secs, ttl_secs: None,
            });
        }

        fn wait_for_answers(&self, count: usize) {
            for _ in 0..500 {
                if self.rdns.cache_len() >= count { return; }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("reverse DNS answers did not arrive");
        }

        /// Saved name, its source, and the time of the next check in seconds after the start.
        fn saved(&self, ip: &str) -> (Option<String>, Option<String>, i64) {
            self.db.connection().query_row(
                "SELECT domain, domain_source, expires_at - ?2 FROM hosts WHERE ip = ?1", (ip, self.start),
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            ).unwrap()
        }
    }

    #[test]
    fn reverse_dns_name_is_saved_once_the_answer_arrives() {
        let mut names = Names::new(&["93.184.216.34"], Some("host.example"), 16);
        names.round(0, true);
        names.wait_for_answers(1);
        assert_eq!(names.due(1), 0);
        names.round(10, true);
        assert_eq!(
            names.saved("93.184.216.34"),
            (Some("host.example".into()), Some("reverse-dns".into()), 10 + POSITIVE_RDNS_TTL_SECS)
        );
        assert_eq!(names.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn lookup_dropped_by_a_full_queue_is_retried() {
        let addresses: Vec<String> = (1..=12).map(|i| format!("93.184.216.{i}")).collect();
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        let mut names = Names::new(&addresses, Some("host.example"), 1);
        let gate = Arc::clone(&names.gate);
        let closed = gate.lock().unwrap();
        names.round(0, true);
        assert!(names.rdns.dropped_lookups() > 0);
        drop(closed);
        for round in 1..=50 {
            std::thread::sleep(Duration::from_millis(20));
            names.round(round * 10, true);
        }
        for ip in addresses {
            assert_eq!(names.saved(ip).0.as_deref(), Some("host.example"), "{ip}");
        }
    }

    #[test]
    fn address_without_a_name_waits_the_normal_time() {
        let mut names = Names::new(&["198.51.100.1"], None, 16);
        names.round(0, true);
        names.wait_for_answers(1);
        names.round(10, true);
        assert_eq!(names.saved("198.51.100.1"), (None, None, 10 + NEGATIVE_RDNS_TTL_SECS));
        assert_eq!(names.due(9 + NEGATIVE_RDNS_TTL_SECS), 0);
        assert_eq!(names.due(10 + NEGATIVE_RDNS_TTL_SECS), 1);
        assert_eq!(names.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn private_address_is_neither_looked_up_nor_retried_at_once() {
        let mut names = Names::new(&["192.168.1.10", "fe80::1"], Some("nas.example"), 16);
        names.round(0, true);
        assert_eq!(names.due(3_000), 0);
        assert_eq!(names.saved("192.168.1.10"), (None, None, NEGATIVE_RDNS_TTL_SECS));
        assert_eq!(names.rdns.queue_depth(), 0);
        assert_eq!(names.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn reverse_dns_switched_off_sends_no_lookups() {
        let mut names = Names::new(&["93.184.216.34"], Some("host.example"), 16);
        names.round(0, false);
        names.round(NEGATIVE_RDNS_TTL_SECS, false);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(names.calls.load(Ordering::SeqCst), 0);
        assert_eq!(names.saved("93.184.216.34").0, None);
    }

    #[test]
    fn switching_reverse_dns_on_looks_up_names_at_once() {
        let mut names = Names::new(&["93.184.216.34"], Some("host.example"), 16);
        names.round(0, false);
        assert_eq!(names.saved("93.184.216.34"), (None, None, NEGATIVE_RDNS_TTL_SECS));
        names.round(5, true);
        names.wait_for_answers(1);
        names.round(10, true);
        assert_eq!(names.saved("93.184.216.34").0.as_deref(), Some("host.example"));
    }

    #[test]
    fn switching_reverse_dns_off_drops_lookups_that_are_still_waiting() {
        let addresses: Vec<String> = (1..=12).map(|i| format!("93.184.216.{i}")).collect();
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        let mut names = Names::new(&addresses, Some("host.example"), 16);
        let gate = Arc::clone(&names.gate);
        let closed = gate.lock().unwrap();
        names.round(0, true);
        let workers = nettle_core::rdns::RDNS_WORKERS;
        while names.calls.load(Ordering::SeqCst) < workers {
            std::thread::sleep(Duration::from_millis(5));
        }
        names.round(5, false);
        drop(closed);
        while names.rdns.queue_depth() > 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(names.calls.load(Ordering::SeqCst), workers);
        // Switched on again: every address gets its name.
        for round in 1..=50 {
            names.round(round * 10, true);
            std::thread::sleep(Duration::from_millis(10));
        }
        for ip in addresses {
            assert_eq!(names.saved(ip).0.as_deref(), Some("host.example"), "{ip}");
        }
    }

    #[test]
    fn addresses_saved_without_a_name_by_older_versions_recover_at_once() {
        let mut names = Names::new(&["93.184.216.34"], Some("host.example"), 16);
        names.db.upsert_hosts(&[HostRecord {
            ip: "93.184.216.34".into(), domain: None, domain_source: None, country_code: Some("US".into()),
            asn: None, asn_org: None, resolved_at: names.start, expires_at: names.start + POSITIVE_RDNS_TTL_SECS,
        }]).unwrap();
        names.round(5, false);
        assert_eq!(names.saved("93.184.216.34").2, POSITIVE_RDNS_TTL_SECS);
        names.round(10, true);
        names.wait_for_answers(1);
        names.round(20, true);
        assert_eq!(names.saved("93.184.216.34").0.as_deref(), Some("host.example"));
    }

    #[test]
    fn name_asked_for_later_replaces_a_missing_or_reverse_dns_name_at_once() {
        for reverse_name in [None, Some("host.example")] {
            let mut names = Names::new(&["93.184.216.34"], reverse_name, 16);
            names.round(0, true);
            names.wait_for_answers(1);
            names.round(10, true);
            assert_eq!(names.saved("93.184.216.34").0.as_deref(), reverse_name);
            names.asked(7, "www.example.com", "::ffff:93.184.216.34;", 20);
            names.round(20, true);
            let expected = (Some("www.example.com".into()), Some("dns-query".into()), 20 + POSITIVE_RDNS_TTL_SECS);
            assert_eq!(names.saved("93.184.216.34"), expected);
        }
    }

    #[test]
    fn known_dns_name_survives_a_restart_and_needs_no_reverse_lookup() {
        let mut names = Names::new(&["93.184.216.34"], Some("host.example"), 16);
        names.asked(0, "www.example.com", "93.184.216.34", 0);
        names.round(0, true);
        names.dns_map = Mutex::new(DnsMap::new());
        names.round(POSITIVE_RDNS_TTL_SECS, true);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(names.calls.load(Ordering::SeqCst), 0);
        let expected = (Some("www.example.com".into()), Some("dns-query".into()), 2 * POSITIVE_RDNS_TTL_SECS);
        assert_eq!(names.saved("93.184.216.34"), expected);
    }

    #[test]
    fn failed_reverse_lookup_is_tried_again_within_a_minute_or_so() {
        let mut names = Names::with_answer(&["93.184.216.34"], PtrAnswer::Failed, 16);
        names.round(0, true);
        names.wait_for_answers(1);
        names.round(10, true);
        let (name, _, wait) = names.saved("93.184.216.34");
        assert_eq!(name, None);
        assert!((10..=FAILED_RDNS_RETRY_SECS + 10).contains(&wait), "{wait}");
        names.round(wait, true);
        for _ in 0..500 {
            if names.calls.load(Ordering::SeqCst) == 2 { return; }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the lookup was not tried again");
    }

    #[test]
    fn address_used_just_now_does_not_wait_behind_old_ones() {
        let addresses: Vec<String> = (1..=200).map(|i| format!("93.184.216.{i}")).collect();
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        let mut names = Names::new(&addresses, Some("host.example"), 512);
        let gate = Arc::clone(&names.gate);
        let closed = gate.lock().unwrap();
        for round in 0..5 {
            names.round(round * 10, true);
        }
        assert!(names.rdns.queue_depth() <= MAX_WAITING_LOOKUPS);
        assert_eq!(names.rdns.dropped_lookups(), 0);
        drop(closed);
    }
}
