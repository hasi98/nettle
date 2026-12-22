// SPDX-License-Identifier: GPL-3.0-or-later

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const USAGE: &str = "Usage: nettled <check|run>

  check   Report whether this system supports what Nettle needs (changes nothing)
  run     Start the service. systemd normally does this";

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("check") => {
            let results = nettled::check::run();
            for r in &results {
                println!("[{}] {}: {}", if r.ok { " ok " } else { "FAIL" }, r.name, r.detail);
            }
            if results.iter().all(|r| r.ok) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some("run") => {
            let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
            // systemd adds its own timestamps.
            tracing_subscriber::fmt().with_env_filter(filter).without_time().with_ansi(false).init();
            let stop = Arc::new(AtomicBool::new(false));
            let on_signal = Arc::clone(&stop);
            if let Err(error) = ctrlc::set_handler(move || on_signal.store(true, Ordering::SeqCst)) {
                eprintln!("nettled: cannot handle stop signals: {error}");
                return ExitCode::FAILURE;
            }
            match nettled::service::run(stop) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("nettled: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("--version") => {
            println!("nettled {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
