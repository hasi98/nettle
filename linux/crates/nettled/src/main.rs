// SPDX-License-Identifier: GPL-3.0-or-later

use std::process::ExitCode;

const USAGE: &str = "Usage: nettled <check|run>

  check   Report whether this system supports what Nettle needs (changes nothing)
  run     Start the service (not available yet)";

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
            eprintln!("nettled: the service is not available yet. See linux/docs/PLAN.md.");
            ExitCode::FAILURE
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
