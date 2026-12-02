// SPDX-License-Identifier: GPL-3.0-or-later

//! Nettle background capture and storage console service (Layer 1).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nettle_core::aggregator::bytes_to_mb;
use nettle_core::app_id::AppIdentifier;
use nettle_core::batcher::EventBatcher;
use nettle_core::capture::{is_elevated, pause_if_own_console, stop_stale_session, EtwCapture};
use nettle_core::config::{CaptureConfig, StorageConfig};
use nettle_core::storage::{local_tz_offset_secs, resolve_db_path, Database};
use tracing_subscriber::EnvFilter;

fn now_utc_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn exit_with_error(msg: &str) -> ! {
    eprintln!("{msg}");
    pause_if_own_console();
    std::process::exit(1);
}

fn run_report(storage_cfg: &StorageConfig) {
    let db_path = resolve_db_path(storage_cfg);
    let db = match Database::open(&db_path) {
        Ok(d) => d,
        Err(err) => {
            exit_with_error(&format!(
                "Error: failed to open SQLite database at {}: {err}",
                db_path.display()
            ));
        }
    };

    let now = now_utc_secs();
    let tz_offset = local_tz_offset_secs();
    let rows = match db.today_report(now, tz_offset) {
        Ok(r) => r,
        Err(err) => {
            exit_with_error(&format!("Error: failed to query today's report: {err}"));
        }
    };

    println!("Nettle today's usage report (DB: {})", db_path.display());
    println!("{:<32} | {:>12} | {:>12}", "App", "MB down", "MB up");
    println!("{}", "-".repeat(62));

    if rows.is_empty() {
        println!("(no traffic recorded for today)");
        return;
    }

    for row in rows {
        println!(
            "{:<32} | {:>12.3} | {:>12.3}",
            truncate_name(&row.name, 32),
            bytes_to_mb(row.bytes_down),
            bytes_to_mb(row.bytes_up)
        );
    }
}

fn truncate_name(name: &str, max_chars: usize) -> String {
    let mut chars = name.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && max_chars >= 3 {
        let prefix: String = name.chars().take(max_chars - 3).collect();
        format!("{prefix}...")
    } else {
        collected
    }
}

fn main() {
    let storage_cfg = StorageConfig::default();

    if std::env::args().any(|arg| arg == "--report") {
        run_report(&storage_cfg);
        return;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    match is_elevated() {
        Ok(true) => {}
        Ok(false) => {
            exit_with_error(
                "Error: nettle-service requires Administrator privileges to capture kernel network ETW events.\n\
                 Right-click nettle-service.exe and choose 'Run as administrator', or run it from an elevated terminal.",
            );
        }
        Err(err) => {
            exit_with_error(&format!(
                "Error: failed to check Administrator privileges: {err}"
            ));
        }
    }

    let capture_cfg = CaptureConfig::default();
    let db_path = resolve_db_path(&storage_cfg);
    let mut db = match Database::open(&db_path) {
        Ok(d) => d,
        Err(err) => {
            exit_with_error(&format!(
                "Error: failed to open SQLite database at {}: {err}",
                db_path.display()
            ));
        }
    };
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

    let running = Arc::new(AtomicBool::new(true));
    let running_ctrlc = Arc::clone(&running);
    if let Err(err) = ctrlc::set_handler(move || {
        running_ctrlc.store(false, Ordering::SeqCst);
    }) {
        exit_with_error(&format!("Error: failed to install Ctrl+C handler: {err}"));
    }

    let batcher = Arc::new(Mutex::new(EventBatcher::new(AppIdentifier::new())));
    let batcher_cb = Arc::clone(&batcher);

    let capture = match EtwCapture::start(capture_cfg.clone(), move |ev| {
        let tz = local_tz_offset_secs();
        if let Ok(mut guard) = batcher_cb.lock() {
            guard.record(&ev, tz);
        }
    }) {
        Ok(c) => c,
        Err(err) => {
            exit_with_error(&format!(
                "Error: failed to start ETW session '{}': {err}",
                capture_cfg.session_name
            ));
        }
    };

    tracing::info!(
        session = %capture_cfg.session_name,
        exclude_loopback = capture_cfg.exclude_loopback,
        flush_secs = storage_cfg.flush_interval_secs,
        "Nettle service started; press Ctrl+C to stop"
    );

    let flush_interval = Duration::from_secs(storage_cfg.flush_interval_secs);
    let maint_interval = Duration::from_secs(storage_cfg.maintenance_interval_secs);
    let mut last_flush = Instant::now();
    let mut last_maint = Instant::now();
    let mut last_lost_count = 0u64;

    while running.load(Ordering::SeqCst) {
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
    tracing::info!("Nettle service stopped cleanly");
}
