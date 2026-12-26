// SPDX-License-Identifier: GPL-3.0-or-later

//! `nettle devices --scan`: starts a scan and waits for its result.

use std::time::{Duration, Instant};

use serde_json::Value;

use crate::client::ask;
use crate::text::{number, text_or};
use crate::{requests, term};

/// A scan takes about 15 seconds.
const LONGEST: Duration = Duration::from_secs(120);

pub fn run(interface: Option<&str>) -> Result<Value, String> {
    let mut answer = ask(&requests::device_scan(interface))?;
    let started = Instant::now();
    let visible = term::stderr_is_terminal();
    while answer["scanning"] == true {
        if visible {
            let network = text_or(&answer["network"]["range"], "the network");
            eprint!("\rScanning {network}: {:>3}% \x1b[K", number(&answer["progress"]).min(100));
        }
        std::thread::sleep(Duration::from_millis(300));
        let next = if started.elapsed() > LONGEST {
            Err("The scan takes too long. See what it found so far with: nettle devices".into())
        } else {
            ask(&requests::simple("devices"))
        };
        answer = next.inspect_err(|_| clear(visible))?;
    }
    clear(visible);
    match answer["error"].as_str() {
        Some(error) => Err(error.to_string()),
        None => Ok(answer),
    }
}

fn clear(visible: bool) {
    if visible {
        eprint!("\r\x1b[K");
    }
}
