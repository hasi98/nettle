// SPDX-License-Identifier: GPL-3.0-or-later

//! `nettle bridge`: lets the Nettle app on another computer use this service over SSH.
//!
//! It prints one greeting line, then answers JSON lines until the connection closes.
//! `{"id": 1, "request": {"cmd": "status"}}` gets `{"id": 1, "ok": ...}` or `{"id": 1, "error": "..."}`.
//! Answers can arrive in a different order than the requests.

use std::io::{BufRead, Read, Write};
use std::sync::Mutex;

use serde_json::{json, Value};

/// As in the service.
const MAX_REQUEST_BYTES: u64 = 512 * 1024;
/// More than one, so that loading a long history does not hold up the live speeds.
const WORKERS: usize = 4;
/// Everything else counts as a change, so a new command is refused in view-only mode until it is added.
const VIEW_COMMANDS: [&str; 26] = [
    "status", "live", "recent", "apps", "usage", "history", "connections", "rules", "limits", "flows", "feed", "ports",
    "breakdown", "alerts", "plan", "devices", "log", "metrics", "lock", "computer_limit",
    "auto_rules", "countries", "ask", "vpn_guard", "sites", "sites_check",
];

type Answer = Result<Value, String>;

pub fn run<R: BufRead + Send>(
    input: R,
    output: impl Write + Send,
    name: &str,
    read_only: bool,
    ask: impl Fn(&Value) -> Answer + Sync,
) -> Result<(), String> {
    // Fail before the greeting, so that the other side can tell why.
    ask(&json!({ "cmd": "status" }))?;
    let (input, output) = (Mutex::new(Some(input)), Mutex::new(output));
    let greeting = json!({
        "nettle_bridge": 1, "version": env!("CARGO_PKG_VERSION"), "os": "linux", "name": name,
        "can_control": !read_only,
    });
    send(&output, &greeting).map_err(|e| e.to_string())?;
    std::thread::scope(|scope| {
        for _ in 0..WORKERS {
            scope.spawn(|| {
                while let Some(line) = next_line(&input) {
                    if send(&output, &answer(&line, read_only, &ask)).is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(())
}

/// The next request. `None`, for every worker, once the input ends or a request is too long.
fn next_line<R: BufRead>(input: &Mutex<Option<R>>) -> Option<String> {
    let mut input = input.lock().ok()?;
    let mut line = String::new();
    let read = input.as_mut()?.take(MAX_REQUEST_BYTES).read_line(&mut line);
    if read.is_err() || !line.ends_with('\n') {
        *input = None;
        return None;
    }
    Some(line)
}

fn send(output: &Mutex<impl Write>, message: &Value) -> std::io::Result<()> {
    let mut output = output.lock().map_err(|_| std::io::ErrorKind::BrokenPipe)?;
    output.write_all(format!("{message}\n").as_bytes())?;
    output.flush()
}

fn answer(line: &str, read_only: bool, ask: impl Fn(&Value) -> Answer) -> Value {
    let Ok(message) = serde_json::from_str::<Value>(line) else {
        return json!({ "id": null, "error": "Unreadable request." });
    };
    let request = &message["request"];
    let command = request["cmd"].as_str().unwrap_or_default();
    let result = if read_only && !VIEW_COMMANDS.contains(&command) {
        Err("This connection is view only.".to_string())
    } else {
        ask(request)
    };
    match result {
        Ok(value) => json!({ "id": message["id"], "ok": value }),
        Err(error) => json!({ "id": message["id"], "error": error }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Answers every request with the request itself.
    fn talk(input: &str, read_only: bool) -> (Value, BTreeMap<String, Value>) {
        let mut output = Vec::new();
        run(input.as_bytes(), &mut output, "box", read_only, |r| Ok(r.clone())).unwrap();
        let text = String::from_utf8(output).unwrap();
        let mut lines = text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap());
        (lines.next().unwrap(), lines.map(|l| (l["id"].to_string(), l)).collect())
    }

    #[test]
    fn greets_and_answers_with_the_same_ids() {
        let requests: String =
            (1..=50).map(|id| format!("{}\n", json!({ "id": id, "request": { "cmd": "live", "n": id } }))).collect();
        let (hello, answers) = talk(&requests, false);
        assert_eq!((&hello["nettle_bridge"], &hello["name"]), (&json!(1), &json!("box")));
        assert_eq!(hello["can_control"], json!(true));
        assert_eq!(answers.len(), 50);
        assert!(answers.values().all(|a| a["ok"]["n"] == a["id"]));
    }

    #[test]
    fn view_only_refuses_everything_that_is_not_known_to_be_harmless() {
        for command in [
            "block", "unblock", "limit", "panic", "alerts_read", "alerts_mute", "alerts_kind", "plan_set", "plan_off",
            "device_scan", "device_rename", "device_watch", "lock_challenge", "signed", "lock_open", "lock_close",
            "lock_remove", "lock_set_passcode", "lock_on", "lock_grant", "computer_limit_set", "auto_rule_save",
            "auto_rule_delete", "countries_set", "ask_set", "ask_answer", "ask_forget", "vpn_guard_set", "sites_set",
            "added-later",
        ] {
            let line = format!("{}\n", json!({ "id": 1, "request": { "cmd": command } }));
            let (hello, answers) = talk(&line, true);
            assert_eq!(hello["can_control"], json!(false));
            assert_eq!(answers["1"]["error"], json!("This connection is view only."), "{command}");
            assert!(talk(&line, false).1["1"]["error"].is_null(), "{command}");
        }
        // The last of two equal keys counts, for the check and for the service.
        let (_, answers) = talk("{\"id\":1,\"request\":{\"cmd\":\"status\",\"cmd\":\"panic\"}}\n", true);
        assert!(answers["1"]["ok"].is_null());
    }

    #[test]
    fn view_only_shows_everything() {
        for command in VIEW_COMMANDS {
            let line = format!("{}\n", json!({ "id": 1, "request": { "cmd": command } }));
            assert_eq!(talk(&line, true).1["1"]["ok"]["cmd"], json!(command));
        }
    }

    #[test]
    fn survives_nonsense_and_stops_at_a_request_that_is_too_long() {
        let (_, answers) = talk("hello\n{}\n{\"id\":3,\"request\":{\"cmd\":\"apps\"}}\n", true);
        assert_eq!(answers["3"]["ok"]["cmd"], json!("apps"));
        let long = format!("{}\n{{\"id\":3,\"request\":{{\"cmd\":\"apps\"}}}}\n", " ".repeat(600_000));
        assert!(talk(&long, false).1.is_empty());
    }

    #[test]
    fn says_why_the_service_cannot_be_used_instead_of_greeting() {
        let mut output = Vec::new();
        let result = run(&b""[..], &mut output, "box", false, |_| Err("not running".into()));
        assert_eq!((result, output.len()), (Err("not running".into()), 0));
    }
}
