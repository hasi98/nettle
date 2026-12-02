// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared runtime loop used by both `run-console` and the Windows service.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nettle_core::app_id::AppIdentifier;
use nettle_core::batcher::EventBatcher;
use nettle_core::capture::{stop_stale_session, Direction, EtwCapture};
use nettle_core::config::{ApiConfig, CaptureConfig, StorageConfig};
use nettle_core::ring_buffer::{LiveRingBuffer, LiveTick};
use nettle_core::storage::{local_tz_offset_secs, resolve_db_path, Database};
use tokio::sync::broadcast;

use crate::api::{default_token_path, load_or_create_token, serve_api, ApiState};

pub fn now_utc_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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

    let batcher = Arc::new(Mutex::new(EventBatcher::new(AppIdentifier::new())));
    let ring_buffer = Arc::new(Mutex::new(LiveRingBuffer::default()));
    let capture_running = Arc::new(AtomicBool::new(false));
    let dropped_events = Arc::new(AtomicU64::new(0));
    let (live_tx, _) = broadcast::channel::<LiveTick>(64);

    let api_state = ApiState {
        token: Arc::new(token),
        port: api_cfg.port,
        started_at: Instant::now(),
        db_path: db_path.clone(),
        read_db: Arc::new(Mutex::new(read_db)),
        ring_buffer: Arc::clone(&ring_buffer),
        capture_running: Arc::clone(&capture_running),
        dropped_events: Arc::clone(&dropped_events),
        live_tx: live_tx.clone(),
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

    let capture = EtwCapture::start(capture_cfg.clone(), move |ev| {
        let tz = local_tz_offset_secs();
        let (exe_path, name) = if let Ok(mut guard) = batcher_cb.lock() {
            guard.record(&ev, tz)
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
    })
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
    let mut last_tick = Instant::now();
    let mut last_flush = Instant::now();
    let mut last_maint = Instant::now();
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

        if last_maint.elapsed() >= maint_interval {
            last_maint = Instant::now();
            match db.run_maintenance(
                now_utc_secs(),
                local_tz_offset_secs(),
                &storage_cfg.retention,
            ) {
                Ok(stats) => tracing::info!(?stats, "Hourly maintenance complete"),
                Err(err) => tracing::error!(error = %err, "Hourly maintenance failed"),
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
