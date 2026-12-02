// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared runtime loop used by both `run-console` and the Windows service.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nettle_core::app_id::AppIdentifier;
use nettle_core::batcher::EventBatcher;
use nettle_core::capture::{stop_stale_session, EtwCapture};
use nettle_core::config::{CaptureConfig, StorageConfig};
use nettle_core::storage::{local_tz_offset_secs, resolve_db_path, Database};

pub fn now_utc_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn run_nettle_runtime(running: Arc<AtomicBool>) -> Result<(), String> {
    let storage_cfg = StorageConfig::default();
    let capture_cfg = CaptureConfig::default();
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
    let batcher_cb = Arc::clone(&batcher);

    let capture = EtwCapture::start(capture_cfg.clone(), move |ev| {
        let tz = local_tz_offset_secs();
        if let Ok(mut guard) = batcher_cb.lock() {
            guard.record(&ev, tz);
        }
    })
    .map_err(|e| format!("Failed to start ETW session '{}': {e}", capture_cfg.session_name))?;

    tracing::info!(
        session = %capture_cfg.session_name,
        exclude_loopback = capture_cfg.exclude_loopback,
        flush_secs = storage_cfg.flush_interval_secs,
        "Nettle capture started"
    );

    let flush_interval = Duration::from_secs(storage_cfg.flush_interval_secs);
    let maint_interval = Duration::from_secs(storage_cfg.maintenance_interval_secs);
    let mut last_flush = Instant::now();
    let mut last_maint = Instant::now();
    let mut last_lost_count = 0u64;

    while !running.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));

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
    tracing::info!("Nettle runtime stopped cleanly");
    Ok(())
}
