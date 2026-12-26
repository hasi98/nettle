// SPDX-License-Identifier: GPL-3.0-or-later

//! The line protocol of `nettle bridge`: one JSON message per line, answers matched by `id`.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use super::{lock, other, read_answer, RemoteHello, Result, MAX_REPLY, MAX_REQUEST};

/// Login scripts can print text before the greeting.
const MAX_JUNK: usize = 64 * 1024;
const ANSWER_TIME: Duration = Duration::from_secs(15);
/// Now and then an empty line, so that a connection which ended is noticed also when nobody asks
/// anything. The bridge answers it with an error that has no id.
pub const NUDGE: &[u8] = b"\n";
const NUDGE_AFTER: Duration = Duration::from_secs(10);

type Waiting = HashMap<u64, oneshot::Sender<Result<Value, String>>>;

/// Why a request got no answer, other than the server refusing it.
#[derive(Debug, PartialEq, Eq)]
pub enum Failed {
    Refused(String),
    TooLong,
    Timeout,
    Closed,
}

/// Reads up to the next line break. `None` at the end of the input, an error for a longer line.
async fn next_line(input: &mut (impl AsyncBufRead + Unpin), limit: usize) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let part = input.fill_buf().await?;
        if part.is_empty() {
            return Ok(None);
        }
        let end = part.iter().position(|b| *b == b'\n');
        let used = end.map_or(part.len(), |i| i + 1);
        if line.len() + used > limit {
            return Err(io::ErrorKind::InvalidData.into());
        }
        line.extend_from_slice(&part[..used]);
        input.consume(used);
        if end.is_some() {
            return Ok(Some(line));
        }
    }
}

/// Waits for the greeting. `None` if the input ends, or holds too much else, before it.
pub async fn greeting(input: &mut (impl AsyncBufRead + Unpin)) -> Option<Result<RemoteHello>> {
    let mut left = MAX_JUNK;
    while let Ok(Some(line)) = next_line(input, left).await {
        left -= line.len();
        // Scripts that set the terminal title print no line break, so the greeting can start mid-line.
        let starts = line.iter().enumerate().filter(|(_, b)| **b == b'{').map(|(i, _)| i).take(20);
        let found = starts.filter_map(|i| serde_json::from_slice::<Value>(&line[i..]).ok()).find_map(|v| RemoteHello::parse(&v));
        if found.is_some() {
            return found;
        }
    }
    None
}

/// Fails everything that still waits, however the connection ends.
struct End(Arc<Mutex<Option<Waiting>>>);

impl Drop for End {
    fn drop(&mut self) {
        lock(&self.0).take();
    }
}

pub struct Lines {
    next_id: AtomicU64,
    /// `None` once the connection has ended.
    waiting: Arc<Mutex<Option<Waiting>>>,
    requests: mpsc::Sender<String>,
}

impl Lines {
    /// Starts talking after the greeting. The returned future ends with the connection and must be run.
    pub fn start(
        mut input: impl AsyncBufRead + Unpin + Send,
        mut output: impl AsyncWrite + Unpin + Send,
    ) -> (Self, impl Future<Output = ()> + Send) {
        let waiting = Arc::new(Mutex::new(Some(Waiting::new())));
        let (requests, mut queue) = mpsc::channel::<String>(16);
        let lines = Self { next_id: AtomicU64::new(1), waiting: Arc::clone(&waiting), requests };
        let end = End(waiting);
        let read = async move {
            while let Ok(Some(line)) = next_line(&mut input, MAX_REPLY).await {
                let Ok(mut message) = serde_json::from_slice::<Value>(&line) else { continue };
                let Some(id) = message["id"].as_u64() else { continue };
                let waiting = lock(&end.0).as_mut().and_then(|w| w.remove(&id));
                if let Some(waiting) = waiting {
                    let _ = waiting.send(read_answer(&mut message));
                }
            }
        };
        // Separate from the requests, so that one that is given up never leaves half a line behind.
        let write = async move {
            loop {
                let line = match timeout(NUDGE_AFTER, queue.recv()).await {
                    Ok(Some(line)) => line.into_bytes(),
                    Ok(None) => break,
                    Err(_) => NUDGE.to_vec(),
                };
                if output.write_all(&line).await.is_err() || output.flush().await.is_err() {
                    break;
                }
            }
            // Tells the server that this side is done. `read` then notices the end.
            drop(output);
            std::future::pending::<()>().await;
        };
        (lines, async move {
            tokio::select! { () = read => {}, () = write => {} }
        })
    }

    pub async fn ask(&self, request: &Value) -> Result<Value, Failed> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let line = format!("{}\n", json!({ "id": id, "request": request }));
        if line.len() > MAX_REQUEST {
            return Err(Failed::TooLong);
        }
        let (tx, rx) = oneshot::channel();
        lock(&self.waiting).as_mut().ok_or(Failed::Closed)?.insert(id, tx);
        let answer = timeout(ANSWER_TIME, async {
            self.requests.send(line).await.map_err(|_| Failed::Closed)?;
            rx.await.map_err(|_| Failed::Closed)?.map_err(Failed::Refused)
        });
        match answer.await {
            Ok(answer) => answer,
            Err(_) => {
                if let Some(waiting) = lock(&self.waiting).as_mut() {
                    waiting.remove(&id);
                }
                Err(Failed::Timeout)
            }
        }
    }
}

impl Failed {
    pub fn explain(self) -> super::RemoteError {
        match self {
            Failed::Refused(text) => super::ssh::refused(text),
            Failed::TooLong => other("The request is too long."),
            Failed::Timeout => other("The server did not answer in time. Try again."),
            Failed::Closed => super::error(super::Code::Unreachable, "The connection to the server was lost."),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Os;
    use super::*;
    use tokio::io::{duplex, split, AsyncReadExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

    const HELLO: &str = "{\"can_control\":true,\"name\":\"box\",\"nettle_bridge\":1,\"os\":\"linux\",\"version\":\"0.1.0\"}\n";

    type Server = (BufReader<ReadHalf<DuplexStream>>, WriteHalf<DuplexStream>);

    /// Greets through a connection on which a test plays the server.
    async fn connected(before: &str) -> (Arc<Lines>, tokio::task::JoinHandle<()>, Server) {
        let (ours, theirs) = duplex(1 << 16);
        let (input, output) = split(ours);
        let (server_in, mut server_out) = split(theirs);
        server_out.write_all(format!("{before}{HELLO}").as_bytes()).await.unwrap();
        let mut input = BufReader::new(input);
        let hello = greeting(&mut input).await.unwrap().unwrap();
        assert_eq!((hello.name.as_str(), hello.os, hello.can_control), ("box", Os::Linux, true));
        let (lines, run) = Lines::start(input, output);
        (Arc::new(lines), tokio::spawn(run), (BufReader::new(server_in), server_out))
    }

    async fn request(server: &mut Server) -> Value {
        loop {
            let line = next_line(&mut server.0, MAX_REQUEST).await.unwrap().unwrap();
            if line != NUDGE {
                return serde_json::from_slice(&line).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn skips_what_login_scripts_print() {
        connected("Welcome!\r\n{not json}\n{\"json\":\"but no greeting\"}\n\u{1b}]0;title\u{7}{ ").await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_connection_is_checked() {
        let (_lines, _run, mut server) = connected("").await;
        assert_eq!(next_line(&mut server.0, 10).await.unwrap().unwrap(), NUDGE);
    }

    #[tokio::test]
    async fn gives_up_without_a_greeting() {
        assert!(greeting(&mut &b"bye\n"[..]).await.is_none());
        let endless = "x".repeat(100).repeat(700);
        assert!(greeting(&mut endless.as_bytes()).await.is_none());
        let many = format!("{}{HELLO}", "line\n".repeat(20_000));
        assert!(greeting(&mut many.as_bytes()).await.is_none());
        let newer = greeting(&mut &b"{\"nettle_bridge\":2}\n"[..]).await.unwrap().unwrap_err();
        assert_eq!(newer.code, super::super::Code::Outdated);
    }

    #[tokio::test]
    async fn matches_answers_that_arrive_in_another_order() {
        let (lines, _run, mut server) = connected("").await;
        let ask = |cmd: &'static str| {
            let lines = Arc::clone(&lines);
            tokio::spawn(async move { lines.ask(&json!({ "cmd": cmd })).await })
        };
        let (slow, fast, bad) = (ask("usage"), ask("live"), ask("block"));
        let mut answers = Vec::new();
        for _ in 0..3 {
            let r = request(&mut server).await;
            let part = match r["request"]["cmd"].as_str().unwrap() {
                "block" => json!({ "error": "sshd is protected.\u{7}" }),
                cmd => json!({ "ok": { "was": cmd } }),
            };
            let mut answer = part;
            answer["id"] = r["id"].clone();
            answers.push(answer);
        }
        server.1.write_all(b"noise\n{\"id\":null,\"error\":\"Unreadable request.\"}\n{\"id\":99,\"ok\":1}\n").await.unwrap();
        for answer in answers.iter().rev() {
            server.1.write_all(format!("{answer}\n").as_bytes()).await.unwrap();
        }
        assert_eq!(slow.await.unwrap(), Ok(json!({ "was": "usage" })));
        assert_eq!(fast.await.unwrap(), Ok(json!({ "was": "live" })));
        assert_eq!(bad.await.unwrap(), Err(Failed::Refused("sshd is protected.".into())));
    }

    #[tokio::test]
    async fn a_connection_that_drops_fails_everything_that_waits() {
        let (lines, run, mut server) = connected("").await;
        let waiting = { let lines = Arc::clone(&lines); tokio::spawn(async move { lines.ask(&json!({ "cmd": "live" })).await }) };
        let r = request(&mut server).await;
        server.1.write_all(format!("{{\"id\":{},\"ok\":{{\"half", r["id"]).as_bytes()).await.unwrap();
        drop(server);
        assert_eq!(waiting.await.unwrap(), Err(Failed::Closed));
        run.await.unwrap();
        assert_eq!(lines.ask(&json!({ "cmd": "live" })).await, Err(Failed::Closed));
    }

    #[tokio::test]
    async fn an_answer_that_is_too_long_ends_the_connection() {
        let (lines, run, mut server) = connected("").await;
        let waiting = { let lines = Arc::clone(&lines); tokio::spawn(async move { lines.ask(&json!({ "cmd": "live" })).await }) };
        request(&mut server).await;
        let part = vec![b'x'; 1 << 16];
        while server.1.write_all(&part).await.is_ok() && !run.is_finished() {}
        run.await.unwrap();
        assert_eq!(waiting.await.unwrap(), Err(Failed::Closed));
    }

    #[tokio::test]
    async fn a_request_that_is_too_long_is_not_sent() {
        let (lines, _run, mut server) = connected("").await;
        assert_eq!(lines.ask(&json!({ "cmd": "x".repeat(MAX_REQUEST) })).await, Err(Failed::TooLong));
        drop(lines);
        let mut rest = Vec::new();
        let _ = timeout(Duration::from_millis(50), server.0.read_to_end(&mut rest)).await;
        assert!(rest.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_that_never_comes_is_given_up() {
        let (lines, _run, mut server) = connected("").await;
        assert_eq!(lines.ask(&json!({ "cmd": "live" })).await, Err(Failed::Timeout));
        // A late answer is ignored, and the connection still works.
        let late = request(&mut server).await;
        server.1.write_all(format!("{{\"id\":{},\"ok\":1}}\n", late["id"]).as_bytes()).await.unwrap();
        let next = { let lines = Arc::clone(&lines); tokio::spawn(async move { lines.ask(&json!({ "cmd": "apps" })).await }) };
        let r = request(&mut server).await;
        server.1.write_all(format!("{{\"id\":{},\"ok\":2}}\n", r["id"]).as_bytes()).await.unwrap();
        assert_eq!(next.await.unwrap(), Ok(json!(2)));
    }
}
