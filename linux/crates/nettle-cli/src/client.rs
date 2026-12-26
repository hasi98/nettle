// SPDX-License-Identifier: GPL-3.0-or-later

//! Asks the `nettled` service, over its Unix socket.

use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde_json::Value;

pub type Answer = Result<Value, String>;

/// Sends one request to the service and returns its answer.
pub fn ask(request: &Value) -> Answer {
    ask_within(request, Duration::from_secs(30))
}

pub fn ask_within(request: &Value, time: Duration) -> Answer {
    let path = nettle_core::paths::socket_path();
    let mut stream = UnixStream::connect(&path).map_err(|e| match e.kind() {
        ErrorKind::PermissionDenied => {
            "You are not allowed to see traffic data. Use sudo, or join the `nettle` group.".to_string()
        }
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
            "The Nettle service is not running. Start it with: sudo systemctl start nettled".to_string()
        }
        _ => format!("Cannot reach the Nettle service: {e}"),
    })?;
    let failed = |e: std::io::Error| format!("The Nettle service did not answer: {e}");
    stream.set_read_timeout(Some(time)).map_err(failed)?;
    stream.set_write_timeout(Some(time)).map_err(failed)?;
    writeln!(stream, "{request}").map_err(failed)?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).map_err(failed)?;
    if line.is_empty() {
        return Err("The Nettle service stopped before it answered.".into());
    }
    let mut reply: Value =
        serde_json::from_str(&line).map_err(|_| "The Nettle service sent an unreadable answer".to_string())?;
    match reply.get("error").and_then(Value::as_str) {
        Some(error) => Err(error.to_string()),
        None => Ok(reply["ok"].take()),
    }
}
