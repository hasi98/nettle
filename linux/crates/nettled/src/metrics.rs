// SPDX-License-Identifier: GPL-3.0-or-later

//! Numbers for Prometheus, and a very small web server to give them out.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::live::{Counter, Live};

const MAX_REQUEST_BYTES: usize = 8 * 1024;
/// For one complete answer.
const TIME_LIMIT: Duration = Duration::from_secs(5);
const MAX_CLIENTS: usize = 8;

pub struct Gauges {
    pub blocked_apps: usize,
    pub limited_apps: usize,
    pub active_auto_rules: usize,
    pub uncounted_packets: u64,
    pub unread_alerts: usize,
    /// Unix time.
    pub started_at: i64,
}

fn escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// Writes one metric. Each sample is its labels, already between braces or empty, and its value.
fn metric(out: &mut String, name: &str, kind: &str, help: &str, samples: impl Iterator<Item = (String, String)>) {
    // Writing to a String cannot fail.
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
    for (labels, value) in samples {
        let _ = writeln!(out, "{name}{labels} {value}");
    }
}

/// Prometheus text format 0.0.4.
pub fn render(live: &Live, gauges: &Gauges) -> String {
    let mut out = String::new();
    let (apps, services) = (live.app_totals(), live.service_totals());
    let by_app = |c: &Counter| format!("{{app=\"{}\",path=\"{}\"}}", escape(&c.name), escape(&c.key));
    let by_service = |c: &Counter| format!("{{service=\"{}\"}}", escape(&c.key));
    metric(
        &mut out,
        "nettle_app_receive_bytes_total",
        "counter",
        "Bytes received by each app since the service started.",
        apps.iter().map(|c| (by_app(c), c.down.to_string())),
    );
    metric(
        &mut out,
        "nettle_app_transmit_bytes_total",
        "counter",
        "Bytes sent by each app since the service started.",
        apps.iter().map(|c| (by_app(c), c.up.to_string())),
    );
    metric(
        &mut out,
        "nettle_service_receive_bytes_total",
        "counter",
        "Bytes received by each systemd service or container since the service started.",
        services.iter().map(|c| (by_service(c), c.down.to_string())),
    );
    metric(
        &mut out,
        "nettle_service_transmit_bytes_total",
        "counter",
        "Bytes sent by each systemd service or container since the service started.",
        services.iter().map(|c| (by_service(c), c.up.to_string())),
    );
    let version = format!("{{version=\"{}\"}}", escape(env!("CARGO_PKG_VERSION")));
    for (name, kind, help, labels, value) in [
        ("nettle_blocked_apps", "gauge", "Apps with a block.", String::new(), gauges.blocked_apps.to_string()),
        ("nettle_limited_apps", "gauge", "Apps with a speed limit.", String::new(), gauges.limited_apps.to_string()),
        (
            "nettle_active_auto_rules",
            "gauge",
            "Automatic rules that are in effect now.",
            String::new(),
            gauges.active_auto_rules.to_string(),
        ),
        (
            "nettle_uncounted_packets_total",
            "counter",
            "Packets that could not be counted because too many connections were active.",
            String::new(),
            gauges.uncounted_packets.to_string(),
        ),
        ("nettle_unread_alerts", "gauge", "Alerts nobody has read yet.", String::new(), gauges.unread_alerts.to_string()),
        (
            "nettle_start_time_seconds",
            "gauge",
            "When the service started, in Unix time.",
            String::new(),
            gauges.started_at.to_string(),
        ),
        ("nettle_build_info", "gauge", "Version of Nettle. Always 1.", version, "1".to_string()),
    ] {
        metric(&mut out, name, kind, help, std::iter::once((labels, value)));
    }
    out
}

/// Reads up to the empty line that ends the request, or gives up.
fn read_request(stream: &mut TcpStream, deadline: Instant) -> Option<Vec<u8>> {
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    while !request.windows(4).any(|end| end == b"\r\n\r\n") {
        if request.len() >= MAX_REQUEST_BYTES {
            return None;
        }
        stream.set_read_timeout(Some(time_left(deadline)?)).ok()?;
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(count) => request.extend_from_slice(&chunk[..count]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(request)
}

/// Zero is not a valid timeout.
fn time_left(deadline: Instant) -> Option<Duration> {
    Some(deadline.saturating_duration_since(Instant::now())).filter(|left| !left.is_zero())
}

fn send(stream: &mut TcpStream, mut data: &[u8], deadline: Instant) -> Option<()> {
    while !data.is_empty() {
        stream.set_write_timeout(Some(time_left(deadline)?)).ok()?;
        match stream.write(data) {
            Ok(0) => return None,
            Ok(count) => data = &data[count..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(())
}

fn wants_metrics(request: &[u8]) -> bool {
    let line = request.split(|b| *b == b'\r').next().unwrap_or_default();
    let mut words = line.split(|b| *b == b' ');
    let (method, target) = (words.next(), words.next().unwrap_or_default());
    method == Some(b"GET") && target.split(|b| *b == b'?').next() == Some(b"/metrics")
}

fn answer(mut stream: TcpStream, render: &dyn Fn() -> String) -> Option<()> {
    let deadline = Instant::now() + TIME_LIMIT;
    let request = read_request(&mut stream, deadline)?;
    let (status, body) =
        if wants_metrics(&request) { ("200 OK", render()) } else { ("404 Not Found", "Use /metrics\n".to_string()) };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    send(&mut stream, head.as_bytes(), deadline)?;
    send(&mut stream, body.as_bytes(), deadline)?;
    stream.shutdown(Shutdown::Write).ok()
}

/// Counts a client for as long as it exists.
struct Client(Arc<AtomicUsize>);

impl Drop for Client {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Answers `GET /metrics` in the background.
pub fn serve(listener: TcpListener, render: impl Fn() -> String + Send + 'static) -> std::io::Result<()> {
    std::thread::Builder::new().name("nettle-metrics".into()).spawn(move || {
        let render = Arc::new(Mutex::new(render));
        let active = Arc::new(AtomicUsize::new(0));
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                // For example too many open files. Do not spin.
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            let client = Client(Arc::clone(&active));
            if active.fetch_add(1, Ordering::SeqCst) >= MAX_CLIENTS {
                continue;
            }
            let render = Arc::clone(&render);
            let _ = std::thread::Builder::new().spawn(move || {
                let _client = client;
                answer(stream, &|| (render.lock().unwrap_or_else(|e| e.into_inner()))());
            });
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::tests::traffic;

    #[test]
    fn text_follows_the_format() {
        let live = Live::new();
        traffic(&live, "we\"b\\\n", 42);
        let gauges = Gauges {
            blocked_apps: 1,
            limited_apps: 2,
            active_auto_rules: 5,
            uncounted_packets: 3,
            unread_alerts: 4,
            started_at: 1000,
        };
        let text = render(&live, &gauges);
        assert!(text.contains(
            "# TYPE nettle_app_receive_bytes_total counter\n\
             nettle_app_receive_bytes_total{app=\"we\\\"b\\\\\\n\",path=\"/bin/we\\\"b\\\\\\n\"} 42\n"
        ));
        assert!(text.contains("\nnettle_uncounted_packets_total 3\n"));
        assert!(text.contains("\nnettle_active_auto_rules 5\n"));
        assert!(text.contains("\nnettle_start_time_seconds 1000\n"));
        assert!(text.ends_with("\"} 1\n"));
        for line in text.lines() {
            assert!(line.starts_with("# HELP nettle_") || line.starts_with("# TYPE nettle_") || line.starts_with("nettle_"));
        }
    }

    #[test]
    fn answers_while_another_client_is_slow() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        serve(listener, || "nettle_test 1\n".to_string()).unwrap();
        let mut slow = TcpStream::connect(address).unwrap();
        slow.write_all(b"GET /met").unwrap();
        let started = Instant::now();
        let ask = |request: &str| {
            let mut stream = TcpStream::connect(address).unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).unwrap();
            reply
        };
        let reply = ask("GET /metrics HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
        assert!(reply.contains("Content-Length: 14\r\n") && reply.ends_with("\r\n\r\nnettle_test 1\n"), "{reply}");
        for other in ["GET / HTTP/1.1\r\n\r\n", "POST /metrics HTTP/1.1\r\n\r\n", "\r\n\r\n"] {
            assert!(ask(other).starts_with("HTTP/1.1 404 "), "{other}");
        }
        assert!(started.elapsed() < TIME_LIMIT);
    }
}
