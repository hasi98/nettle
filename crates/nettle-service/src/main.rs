// SPDX-License-Identifier: GPL-3.0-or-later

//! Nettle Windows service and CLI entry point.

mod api;
mod runner;
mod service_scm;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use nettle_core::aggregator::bytes_to_mb;
use nettle_core::capture::{is_elevated, pause_if_own_console};
use nettle_core::config::StorageConfig;
use nettle_core::storage::{local_tz_offset_secs, resolve_db_path, Database};
use tracing_subscriber::EnvFilter;

use runner::{now_utc_secs, run_nettle_runtime};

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

    let rows = match db.today_report(now_utc_secs(), local_tz_offset_secs()) {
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

fn run_console() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    match is_elevated() {
        Ok(true) => {}
        Ok(false) => {
            exit_with_error(
                "Error: nettle-service run-console requires Administrator privileges.\n\
                 Right-click and 'Run as administrator', or run from an elevated terminal.",
            );
        }
        Err(err) => {
            exit_with_error(&format!(
                "Error: failed to check Administrator privileges: {err}"
            ));
        }
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_ctrlc = Arc::clone(&shutdown);
    if let Err(err) = ctrlc::set_handler(move || {
        shutdown_ctrlc.store(true, Ordering::SeqCst);
    }) {
        exit_with_error(&format!("Error: failed to install Ctrl+C handler: {err}"));
    }

    if let Err(err) = run_nettle_runtime(shutdown) {
        exit_with_error(&err);
    }
}

fn print_usage() {
    println!(
        "Usage: nettle-service <command>\n\n\
         Commands:\n\
         \x20 install       Install the 'Nettle' Windows service (requires Admin)\n\
         \x20 uninstall     Uninstall the 'Nettle' Windows service (requires Admin)\n\
         \x20 start         Start the 'Nettle' Windows service (requires Admin)\n\
         \x20 stop          Stop the 'Nettle' Windows service (requires Admin)\n\
         \x20 run-console     Run in foreground console mode (requires Admin)\n\
         \x20 panic           Remove all Nettle firewall rules (requires Admin, no DB/API needed)\n\
         \x20 download-geoip  Download DB-IP Lite databases to %ProgramData%\\Nettle\\geo\n\
         \x20 --report        Print today's per-app usage report from SQLite\n"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.is_empty() {
        // When started by Windows SCM, dispatch_service() connects to the service dispatcher.
        if let Err(err) = service_scm::dispatch_service() {
            eprintln!(
                "Failed to start as a Windows service ({err}).\n\
                 To run interactively, use 'nettle-service run-console'."
            );
            print_usage();
            std::process::exit(1);
        }
        return;
    }

    let res = match args[0].as_str() {
        "install" => service_scm::install_service(),
        "uninstall" => service_scm::uninstall_service(),
        "start" => service_scm::start_service_cmd(),
        "stop" => service_scm::stop_service_cmd(),
        "run-console" => {
            run_console();
            Ok(())
        }
        "panic" => run_panic(),
        "download-geoip" => {
            let dir = nettle_core::geoip::default_geo_dir();
            nettle_core::geoip::download_dbip_databases(&dir, now_utc_secs()).map(|()| {
                println!("Downloaded DB-IP Lite databases to {}", dir.display());
            })
        }
        "--report" => {
            run_report(&StorageConfig::default());
            Ok(())
        }
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("Unknown command '{other}'. Use --help for usage.")),
    };

    if let Err(err) = res {
        exit_with_error(&err);
    }
}

fn run_panic() -> Result<(), String> {
    if !is_elevated().unwrap_or(false) {
        return Err(
            "Error: nettle-service panic requires Administrator privileges.\n\
             Run from an elevated terminal, or use: Remove-NetFirewallRule -Group \"Nettle\""
                .to_string(),
        );
    }
    use nettle_core::firewall::{FirewallBackend, WindowsFirewallBackend};
    let backend = WindowsFirewallBackend::new().map_err(|e| e.0)?;
    let removed = backend.panic_remove_all().map_err(|e| e.0)?;
    println!("Panic complete: removed {removed} rule(s) in Windows Firewall group 'Nettle'.");
    Ok(())
}
