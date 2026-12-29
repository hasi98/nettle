// SPDX-License-Identifier: GPL-3.0-or-later

//! Asks the service through its socket: one connection, one JSON line each way. The contract is
//! in `linux/docs/SOCKET.md`.

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;

/// The same as in `nettled`: enough for 1000 websites with long names.
const MAX_REQUEST_BYTES: usize = 512 * 1024;

struct Limits {
    time: Duration,
    answer_bytes: usize,
}

const LIMITS: Limits = Limits { time: Duration::from_secs(30), answer_bytes: 32 * 1024 * 1024 };

/// Why there is no answer. The texts are for the user.
#[derive(Debug, PartialEq)]
pub enum Failure {
    NotInstalled,
    NotRunning,
    NotAllowed,
    NoAnswer,
    OtherVersion,
    BadRequest,
    TooLarge,
    Unreachable(ErrorKind),
    /// The service understood the request and refused it, in its own words.
    Refused(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Failure::NotInstalled => {
                "The Nettle service is not installed. This app needs it. Install the package nettle-monitor, \
                 or see https://github.com/hasi98/nettle"
            }
            Failure::NotRunning => "The Nettle service is not running. Start it with: sudo systemctl start nettled",
            Failure::NotAllowed => {
                "You are not allowed to see traffic data yet. Join the nettle group with: \
                 sudo usermod -aG nettle $USER. Then log out and log in again."
            }
            Failure::NoAnswer => {
                "The Nettle service did not answer. If this stays, restart it with: sudo systemctl restart nettled"
            }
            Failure::OtherVersion => {
                "This app and the Nettle service are different versions. Update both, then restart the service with: \
                 sudo systemctl restart nettled"
            }
            Failure::BadRequest => "The request is not valid.",
            Failure::TooLarge => "The answer of the Nettle service is too large.",
            Failure::Unreachable(kind) => return write!(f, "Cannot reach the Nettle service: {kind}"),
            Failure::Refused(message) => message,
        })
    }
}

/// The same rule as `nettle_core::paths::socket_path`. That crate would pull in SQLite.
fn socket_path() -> PathBuf {
    std::env::var_os("NETTLE_SOCKET")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from("/run/nettle/nettled.sock"), PathBuf::from)
}

fn service_installed() -> bool {
    [
        "/usr/bin/nettled",
        "/usr/local/bin/nettled",
        "/etc/systemd/system/nettled.service",
        "/usr/lib/systemd/system/nettled.service",
        "/lib/systemd/system/nettled.service",
    ]
    .iter()
    .any(|path| Path::new(path).exists())
}

fn not_connected(kind: ErrorKind, installed: bool) -> Failure {
    match kind {
        ErrorKind::PermissionDenied => Failure::NotAllowed,
        ErrorKind::ConnectionRefused => Failure::NotRunning,
        ErrorKind::NotFound if installed => Failure::NotRunning,
        ErrorKind::NotFound => Failure::NotInstalled,
        other => Failure::Unreachable(other),
    }
}

/// Blocks for up to 30 seconds. Do not call this on the main thread.
pub fn ask(request: &Value) -> Result<Value, Failure> {
    ask_at(&socket_path(), request, &LIMITS)
}

/// The same, without holding up anything else: every request gets a thread, so a slow history does
/// not delay the live speeds.
pub async fn ask_aside(request: Value) -> Result<Value, Failure> {
    tauri::async_runtime::spawn_blocking(move || ask(&request)).await.unwrap_or(Err(Failure::NoAnswer))
}

fn ask_at(path: &Path, request: &Value, limits: &Limits) -> Result<Value, Failure> {
    if !request.get("cmd").is_some_and(Value::is_string) {
        return Err(Failure::BadRequest);
    }
    let line = format!("{request}\n");
    if line.len() > MAX_REQUEST_BYTES {
        return Err(Failure::BadRequest);
    }
    let stream = UnixStream::connect(path).map_err(|e| not_connected(e.kind(), service_installed()))?;
    understand(&exchange(stream, line.as_bytes(), limits)?)
}

fn exchange(mut stream: UnixStream, line: &[u8], limits: &Limits) -> Result<Vec<u8>, Failure> {
    let deadline = Instant::now() + limits.time;
    let failed = |_| Failure::NoAnswer;
    stream.set_write_timeout(Some(limits.time)).map_err(failed)?;
    stream.write_all(line).map_err(failed)?;
    let mut answer = Vec::new();
    let mut part = vec![0; 64 * 1024];
    loop {
        // For the whole answer, so a service that sends a byte now and then cannot hold us forever.
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Failure::NoAnswer);
        }
        stream.set_read_timeout(Some(left)).map_err(failed)?;
        match stream.read(&mut part) {
            Ok(0) => return Ok(answer),
            Ok(n) => {
                let end = part[..n].iter().position(|&b| b == b'\n');
                answer.extend_from_slice(&part[..end.unwrap_or(n)]);
                if answer.len() > limits.answer_bytes {
                    return Err(Failure::TooLarge);
                }
                if end.is_some() {
                    return Ok(answer);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(Failure::NoAnswer),
        }
    }
}

fn understand(answer: &[u8]) -> Result<Value, Failure> {
    if answer.is_empty() {
        return Err(Failure::NoAnswer);
    }
    let mut answer: Value = serde_json::from_slice(answer).map_err(|_| Failure::OtherVersion)?;
    if let Some(error) = answer.get("error").and_then(Value::as_str) {
        // What an older service says to a request that it does not know.
        return Err(if error.starts_with("Unknown request") {
            Failure::OtherVersion
        } else {
            Failure::Refused(error.to_string())
        });
    }
    answer.get_mut("ok").map(Value::take).ok_or(Failure::OtherVersion)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    use std::thread;

    /// Answers one connection with `parts`, and gives back the request it got.
    fn service(parts: Vec<Vec<u8>>, pause: Duration) -> (tempfile::TempDir, PathBuf, thread::JoinHandle<String>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nettled.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap()).read_line(&mut line).unwrap();
            for part in parts {
                if stream.write_all(&part).is_err() {
                    break;
                }
                thread::sleep(pause);
            }
            line
        });
        (dir, path, thread)
    }

    fn answered(parts: &[&[u8]], pause_ms: u64, limits: &Limits) -> Result<Value, Failure> {
        let parts = parts.iter().map(|p| p.to_vec()).collect();
        let (_dir, path, thread) = service(parts, Duration::from_millis(pause_ms));
        let result = ask_at(&path, &json!({ "cmd": "status" }), limits);
        assert_eq!(thread.join().unwrap(), "{\"cmd\":\"status\"}\n");
        result
    }

    #[test]
    fn returns_the_answer_also_when_it_comes_in_parts() {
        let whole: &[u8] = b"{\"ok\":{\"version\":\"0.2.0\"}}\n";
        assert_eq!(answered(&[whole], 0, &LIMITS), Ok(json!({ "version": "0.2.0" })));
        assert_eq!(answered(&[&whole[..9], &whole[9..]], 20, &LIMITS), Ok(json!({ "version": "0.2.0" })));
        assert_eq!(answered(&[b"{\"ok\":null}"], 0, &LIMITS), Ok(Value::Null));
    }

    #[test]
    fn tells_a_refusal_from_another_version() {
        assert_eq!(answered(&[b"{\"error\":\"No app matches\"}\n"], 0, &LIMITS), Err(Failure::Refused("No app matches".into())));
        let old: &[u8] = b"{\"error\":\"Unknown request. Are `nettle` and `nettled` the same version?\"}\n";
        for answer in [old, b"{}\n", b"hello\n", b"[1]\n"] {
            assert_eq!(answered(&[answer], 0, &LIMITS), Err(Failure::OtherVersion));
        }
        assert_eq!(answered(&[], 0, &LIMITS), Err(Failure::NoAnswer));
    }

    #[test]
    fn a_slow_or_endless_answer_ends() {
        let limits = Limits { time: Duration::from_millis(150), answer_bytes: 1000 };
        // Every part comes in time, but not the end.
        let parts: Vec<&[u8]> = vec![b" "; 20];
        let started = Instant::now();
        assert_eq!(answered(&parts, 20, &limits), Err(Failure::NoAnswer));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(answered(&[&[b'x'; 5000]], 0, &limits), Err(Failure::TooLarge));
    }

    #[test]
    fn a_slow_request_does_not_hold_up_another() {
        let (_dir, slow, waiting) = service(vec![Vec::new(), b"{\"ok\":1}\n".to_vec()], Duration::from_millis(500));
        let first = thread::spawn(move || ask_at(&slow, &json!({ "cmd": "usage" }), &LIMITS));
        let started = Instant::now();
        assert_eq!(answered(&[b"{\"ok\":2}\n"], 0, &LIMITS), Ok(json!(2)));
        assert!(started.elapsed() < Duration::from_millis(400));
        assert_eq!(first.join().unwrap(), Ok(json!(1)));
        waiting.join().unwrap();
    }

    #[test]
    fn sends_only_valid_requests() {
        let nowhere = Path::new("/nonexistent/nettled.sock");
        for request in [json!(null), json!("status"), json!({}), json!({ "cmd": 1 }), json!({ "cmd": "x".repeat(MAX_REQUEST_BYTES) })] {
            assert_eq!(ask_at(nowhere, &request, &LIMITS), Err(Failure::BadRequest));
        }
        // A name with a line break stays one line.
        let (_dir, path, thread) = service(vec![b"{\"ok\":1}\n".to_vec()], Duration::ZERO);
        let request = json!({ "cmd": "block", "app": "a\n{\"cmd\":\"panic\"}" });
        ask_at(&path, &request, &LIMITS).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&thread.join().unwrap()).unwrap(), request);
    }

    #[test]
    fn says_what_to_do() {
        let text = |kind, installed| not_connected(kind, installed).to_string();
        assert!(text(ErrorKind::NotFound, true).contains("sudo systemctl start nettled"));
        assert!(text(ErrorKind::NotFound, false).contains("not installed"));
        assert!(text(ErrorKind::ConnectionRefused, false).contains("sudo systemctl start nettled"));
        assert!(text(ErrorKind::PermissionDenied, true).contains("sudo usermod -aG nettle $USER"));
        assert!(Failure::OtherVersion.to_string().contains("different versions"));

        // A socket that a stopped service left behind.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nettled.sock");
        drop(UnixListener::bind(&path).unwrap());
        assert_eq!(ask_at(&path, &json!({ "cmd": "live" }), &LIMITS), Err(Failure::NotRunning));
    }
}
