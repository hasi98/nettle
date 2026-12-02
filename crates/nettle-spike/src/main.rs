// SPDX-License-Identifier: GPL-3.0-or-later

//! Nettle ETW Spike (`nettle-spike`)
//!
//! Thin CLI binary on top of `nettle_core::capture` and `nettle_core::aggregator`
//! that prints top-10 per-process network usage every second.

mod process;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nettle_core::aggregator::{
    bytes_to_kbps, bytes_to_mb, NetworkEvent, ProcessTraffic, TrafficAggregator,
};
use nettle_core::capture::{is_elevated, pause_if_own_console, stop_stale_session, EtwCapture};
use nettle_core::config::CaptureConfig;
use process::ProcessResolver;

const SESSION_NAME: &str = "NettleEtwSpikeSession";

struct SharedState {
    aggregator: TrafficAggregator,
    resolver: ProcessResolver,
}

fn exit_with_error(msg: &str) -> ! {
    eprintln!("{msg}");
    pause_if_own_console();
    std::process::exit(1);
}

fn print_table(rows: &[ProcessTraffic], resolver: &mut ProcessResolver, elapsed_secs: f64) {
    println!(
        "\n{:<8} | {:<28} | {:>10} | {:>10} | {:>13} | {:>11}",
        "PID", "process name", "KB/s down", "KB/s up", "total MB down", "total MB up"
    );
    println!("{}", "-".repeat(94));

    if rows.is_empty() {
        println!("(no network traffic observed yet)");
        return;
    }

    for row in rows {
        let (name, _) = resolver.resolve(row.pid);
        let kbps_down = bytes_to_kbps(row.interval_rx_bytes, elapsed_secs);
        let kbps_up = bytes_to_kbps(row.interval_tx_bytes, elapsed_secs);
        let total_mb_down = bytes_to_mb(row.total_rx_bytes);
        let total_mb_up = bytes_to_mb(row.total_tx_bytes);

        println!(
            "{:<8} | {:<28} | {:>10.2} | {:>10.2} | {:>13.3} | {:>11.3}",
            row.pid,
            truncate_name(&name, 28),
            kbps_down,
            kbps_up,
            total_mb_down,
            total_mb_up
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
    match is_elevated() {
        Ok(true) => {}
        Ok(false) => {
            exit_with_error(
                "Error: nettle-spike requires Administrator privileges to start a kernel network ETW session.\n\
                 Right-click nettle-spike.exe and choose 'Run as administrator', or run it from an elevated terminal.",
            );
        }
        Err(err) => {
            exit_with_error(&format!(
                "Error: failed to check Administrator privileges: {err}"
            ));
        }
    }

    match stop_stale_session(SESSION_NAME) {
        Ok(true) => eprintln!("Stopped stale ETW session '{SESSION_NAME}' from a previous run."),
        Ok(false) => {}
        Err(err) => eprintln!("Warning: could not check stale ETW session '{SESSION_NAME}': {err}"),
    }

    let running = Arc::new(AtomicBool::new(true));
    let running_ctrlc = Arc::clone(&running);
    if let Err(err) = ctrlc::set_handler(move || {
        running_ctrlc.store(false, Ordering::SeqCst);
    }) {
        exit_with_error(&format!("Error: failed to install Ctrl+C handler: {err}"));
    }

    let state = Arc::new(Mutex::new(SharedState {
        aggregator: TrafficAggregator::new(),
        resolver: ProcessResolver::new(),
    }));
    let state_cb = Arc::clone(&state);

    let config = CaptureConfig {
        session_name: SESSION_NAME.to_string(),
        exclude_loopback: true,
    };

    let capture = match EtwCapture::start(config, move |ev| {
        if let Ok(mut guard) = state_cb.lock() {
            let (_, start_time) = guard.resolver.resolve(ev.pid);
            guard.aggregator.record_event(NetworkEvent {
                pid: ev.pid,
                start_time,
                direction: ev.direction,
                bytes: ev.bytes,
            });
        }
    }) {
        Ok(c) => c,
        Err(err) => {
            exit_with_error(&format!(
                "Error: failed to start ETW session '{SESSION_NAME}': {err}"
            ));
        }
    };

    println!(
        "Listening to Microsoft-Windows-Kernel-Network (session '{SESSION_NAME}'). Press Ctrl+C to stop."
    );

    let mut last_tick = Instant::now();
    while running.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
        let now = Instant::now();
        let elapsed = now.duration_since(last_tick);
        if elapsed >= Duration::from_secs(1) {
            last_tick = now;
            if let Ok(mut guard) = state.lock() {
                let rows = guard.aggregator.snapshot_and_reset_interval(10);
                print_table(&rows, &mut guard.resolver, elapsed.as_secs_f64());
            }
        }
    }

    println!("\nStopping ETW session '{SESSION_NAME}'...");
    if let Err(err) = capture.stop() {
        eprintln!("Warning: error while stopping ETW session: {err}");
    }
}
