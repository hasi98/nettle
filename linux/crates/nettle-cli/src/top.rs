// SPDX-License-Identifier: GPL-3.0-or-later

//! `nettle top`: a live view that refreshes every second.

use std::time::{Duration, Instant};

use serde_json::Value;

use crate::args::{name, View};
use crate::client::{ask, ask_within, Answer};
use crate::term::{Input, Screen};
use crate::text::{paint, speed, wrap, Color};
use crate::{output, requests, term, views};

const REFRESH: Duration = Duration::from_secs(1);
/// The bytes of an arrow key arrive together. A lone Esc is over after this time.
const ESCAPE: Duration = Duration::from_millis(50);
const KEYS: [(u8, View); 6] = [
    (b'a', View::App),
    (b's', View::Service),
    (b'u', View::User),
    (b'p', View::Process),
    (b'h', View::Host),
    (b'c', View::Connection),
];

fn request(by: View) -> Value {
    requests::simple(if by == View::App { "live" } else { "flows" })
}

fn view(answer: Value, by: View) -> Value {
    if by == View::App { answer } else { views::aggregate(&answer, by) }
}

/// The present speeds, once.
pub fn once(by: View) -> Answer {
    Ok(view(ask(&request(by))?, by))
}

/// Separates keys from the byte sequences that arrows, function keys and Alt send.
#[derive(Default)]
struct Keys(Sequence);

#[derive(Clone, Copy, Default, PartialEq)]
enum Sequence {
    #[default]
    None,
    /// After Esc.
    Started,
    /// After Esc [, up to a final letter.
    Long,
    /// One more byte.
    Last,
}

impl Keys {
    fn read(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut keys = Vec::new();
        for &byte in bytes {
            self.0 = match (self.0, byte) {
                (_, 0x1b) => Sequence::Started,
                (Sequence::None, _) => {
                    keys.push(byte);
                    Sequence::None
                }
                (Sequence::Started, b'[') => Sequence::Long,
                // Esc O A is an arrow, and Esc [ [ A is F1 on the console.
                (Sequence::Started, b'O') | (Sequence::Long, b'[') => Sequence::Last,
                (Sequence::Long, 0x20..=0x3f) => Sequence::Long,
                _ => Sequence::None,
            };
        }
        keys
    }

    fn is_waiting(&self) -> bool {
        self.0 != Sequence::None
    }
}

fn frame(by: View, answer: &Answer, columns: usize, lines: usize) -> String {
    let total = |field: &str| match answer {
        Ok(v) => speed(&v[field]),
        Err(_) => "-".into(),
    };
    let (down, up) = (total("total_down_bps"), total("total_up_bps"));
    let title = paint("Nettle", Color::Bold);
    let mut out = format!("{title}   down {down:>11}   up {up:>11}   press q to quit\n");
    let mut tabs: Vec<String> = KEYS
        .iter()
        .map(|&(key, view)| {
            let tab = format!("{} {}", key as char, name(view));
            if view == by { paint(&format!("[{tab}]"), Color::Bold) } else { format!(" {tab} ") }
        })
        .collect();
    if KEYS.iter().all(|(_, view)| *view != by) {
        tabs.push(paint(&format!("[{}]", name(by)), Color::Bold));
    }
    out.push_str(&tabs.join(" "));
    out.push_str("\n\n");
    match answer {
        // Without three lines above, the header of the table and an empty last line.
        Ok(v) => out.push_str(&output::speeds(v, lines.saturating_sub(5).max(1), Some(columns))),
        Err(error) => {
            for line in wrap(&format!("{error}\nTrying again every second."), 0, Some(columns)).lines() {
                out.push_str(&paint(line, Color::Yellow));
                out.push('\n');
            }
        }
    }
    let mut frame = String::from("\x1b[H");
    for line in out.lines().take(lines.saturating_sub(1)) {
        frame.push_str(line);
        frame.push_str("\x1b[K\r\n");
    }
    frame.push_str("\x1b[J");
    frame
}

pub fn run(mut by: View) -> Result<(), String> {
    // A service that hangs must not hold up the keys for long.
    let fetch = |by| ask_within(&request(by), Duration::from_secs(3));
    // Report a stopped service before changing the screen.
    let mut answer: Answer = Ok(fetch(by)?);
    let screen = Screen::open()?;
    let mut keys = Keys::default();
    let mut next = Instant::now() + REFRESH;
    loop {
        let (columns, lines) = term::size();
        let shown = answer.clone().map(|a| view(a, by));
        if screen.draw(&frame(by, &shown, columns, lines)).is_err() {
            return Ok(());
        }
        let left = next.saturating_duration_since(Instant::now());
        let typed = match screen.wait(if keys.is_waiting() { left.min(ESCAPE) } else { left }) {
            Input::Keys(bytes) => keys.read(&bytes),
            Input::Nothing => {
                keys = Keys::default();
                Vec::new()
            }
            Input::Closed => return Ok(()),
        };
        let before = by;
        for key in typed {
            match key.to_ascii_lowercase() {
                // 3 is Ctrl+C.
                b'q' | 3 => return Ok(()),
                key => by = KEYS.iter().find(|(k, _)| *k == key).map_or(by, |(_, view)| *view),
            }
        }
        if Instant::now() >= next || request(by) != request(before) {
            answer = fetch(by);
            next = Instant::now() + REFRESH;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn arrows_and_other_sequences_are_not_keys() {
        let keys = |bytes: &[u8]| Keys::default().read(bytes);
        assert_eq!(keys(b"sq"), b"sq");
        // Arrows in both modes, with Ctrl, Shift in rxvt, F1 on the console, Alt+a, Delete.
        for sequence in ["\x1b[A", "\x1bOC", "\x1b[1;5C", "\x1b[c", "\x1b[[A", "\x1ba", "\x1b[3~"] {
            assert_eq!(keys(format!("{sequence}u").as_bytes()), b"u", "{sequence:?}");
        }
        // Also when a slow connection splits them.
        let mut slow = Keys::default();
        assert!(slow.read(b"\x1b").is_empty() && slow.is_waiting());
        assert!(slow.read(b"[").is_empty() && slow.read(b"C").is_empty());
        assert_eq!(slow.read(b"c"), b"c");
    }

    #[test]
    fn frames_fit_the_screen() {
        let apps: Vec<Value> = (0..40)
            .map(|i| json!({ "name": format!("app-{i}"), "exe_path": "/usr/lib/".repeat(20), "down_bps": 999_999, "up_bps": 0 }))
            .collect();
        let answer = Ok(json!({ "total_down_bps": 5, "total_up_bps": 5, "apps": apps }));
        let out = frame(View::App, &answer, 80, 24);
        let lines: Vec<&str> = out.trim_start_matches("\x1b[H").split("\x1b[K\r\n").collect();
        // One line stays empty, or the screen would scroll.
        assert_eq!((lines.len() - 1, *lines.last().unwrap()), (23, "\x1b[J"));
        assert!(lines.iter().all(|l| l.chars().count() <= 80), "{out}");
        assert!(lines[0].contains("press q to quit") && lines[1].starts_with("[a app]  s service "), "{out}");
        assert_eq!(lines[22], "22 more");
        assert!(frame(View::Country, &answer, 80, 24).contains("[country]"));
        assert!(!frame(View::App, &answer, 1, 1).is_empty());
    }

    #[test]
    fn a_stopped_service_is_shown_instead_of_old_numbers() {
        let out = frame(View::Host, &Err("The service is not running.".into()), 80, 24);
        assert!(out.contains("down           -") && out.contains("not running") && out.contains("Trying again"), "{out}");
    }
}
