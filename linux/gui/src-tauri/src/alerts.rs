// SPDX-License-Identifier: GPL-3.0-or-later

//! Desktop notifications for new alerts, also while the window is hidden.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use notify_rust::{Hint, Notification, Urgency};
use serde_json::{json, Value};
use tauri::{AppHandle, Manager};

use crate::settings::Settings;
use crate::tray::Tray;

const EVERY: Duration = Duration::from_secs(5);
/// More at once become a single notification.
const MOST_AT_ONCE: usize = 3;
/// Notifications that still wait for a click. Each holds a thread and a D-Bus connection.
const MOST_WAITING: usize = 16;

#[derive(Debug, PartialEq)]
struct Note {
    title: String,
    body: String,
    urgent: bool,
}

/// The newest alert we know. Alerts from before the start are never shown.
#[derive(Default)]
struct Cursor(Option<i64>);

impl Cursor {
    fn request(&self) -> Value {
        json!({ "cmd": "alerts", "after": self.0, "unread": false, "limit": if self.0.is_some() { 50 } else { 1 } })
    }

    fn take(&mut self, answer: &Value) -> Vec<Note> {
        let empty = Vec::new();
        let alerts = answer["alerts"].as_array().unwrap_or(&empty);
        let id = |alert: &Value| alert["id"].as_i64().unwrap_or(0);
        let newest = alerts.iter().map(id).chain(answer["last_id"].as_i64()).max().unwrap_or(0);
        let Some(seen) = self.0 else {
            self.0 = Some(newest);
            return Vec::new();
        };
        // Zero means nothing to report. A lower number means the history was deleted.
        if newest > 0 {
            self.0 = Some(newest);
        }
        let text = |alert: &Value, field: &str| clean(alert[field].as_str().unwrap_or_default());
        let mut notes: Vec<Note> = alerts
            .iter()
            .filter(|alert| id(alert) > seen && alert["notify"] == true)
            .map(|alert| Note {
                title: text(alert, "title"),
                body: text(alert, "body"),
                urgent: alert["severity"] == "high",
            })
            .collect();
        // The service sends the newest first.
        notes.reverse();
        if notes.len() > MOST_AT_ONCE {
            let newest = notes.iter().rev().take(MOST_AT_ONCE).map(|n| n.title.as_str()).collect::<Vec<_>>();
            notes = vec![Note {
                title: format!("{} new alerts", notes.len()),
                body: format!("{} and more", newest.join("\n")),
                urgent: notes.iter().any(|n| n.urgent),
            }];
        }
        notes
    }
}

/// App and host names can hold anything.
fn clean(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(300).collect()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Asks for new alerts every few seconds, and keeps the tray menu up to date.
pub fn watch(app: AppHandle) {
    std::thread::spawn(move || {
        let mut cursor = Cursor::default();
        loop {
            if let Ok(answer) = crate::client::ask(&cursor.request()) {
                let notes = cursor.take(&answer);
                if app.state::<Settings>().stored().notifications {
                    notes.into_iter().for_each(|note| show(&app, note));
                }
            }
            if let Some(tray) = app.try_state::<Tray>() {
                tray.update(crate::client::ask(&json!({ "cmd": "status" })).ok().as_ref());
            }
            std::thread::sleep(EVERY);
        }
    });
}

fn show(app: &AppHandle, note: Note) {
    static WAITING: AtomicUsize = AtomicUsize::new(0);
    let app = app.clone();
    // The notification server can be slow, and waiting for a click takes as long as the user does.
    std::thread::spawn(move || {
        let has = |name: &str| notify_rust::get_capabilities().is_ok_and(|c| c.iter().any(|c| c == name));
        let body = if has("body-markup") { escape(&note.body) } else { note.body };
        let shown = Notification::new()
            .appname("Nettle")
            .summary(&note.title)
            .body(&body)
            .icon("nettle-gui")
            .hint(Hint::DesktopEntry("nettle-monitor-gui".into()))
            .urgency(if note.urgent { Urgency::Critical } else { Urgency::Normal })
            .action("default", "Open")
            .show();
        let Ok(shown) = shown else { return };
        if WAITING.fetch_add(1, Ordering::Relaxed) < MOST_WAITING {
            shown.wait_for_action(|action| {
                if action == "default" {
                    crate::open(&app, Some("alerts"));
                }
            });
        }
        WAITING.fetch_sub(1, Ordering::Relaxed);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(id: i64) -> Value {
        json!({ "id": id, "title": format!("Alert {id}"), "body": "Body", "severity": "info", "notify": true })
    }

    fn answer(last: i64, ids: &[i64]) -> Value {
        json!({ "last_id": last, "alerts": ids.iter().map(|&id| alert(id)).collect::<Vec<_>>() })
    }

    fn titles(notes: &[Note]) -> Vec<&str> {
        notes.iter().map(|n| n.title.as_str()).collect()
    }

    #[test]
    fn starts_at_the_newest_and_never_repeats() {
        let mut cursor = Cursor::default();
        assert_eq!(cursor.request()["after"], Value::Null);
        assert!(cursor.take(&answer(7, &[7])).is_empty());
        assert_eq!(cursor.request()["after"], 7);
        assert_eq!(titles(&cursor.take(&answer(9, &[9, 8]))), ["Alert 8", "Alert 9"]);
        // The same again, for example from a service that ignores `after`.
        assert!(cursor.take(&answer(9, &[9, 8, 7])).is_empty());
        assert!(cursor.take(&answer(0, &[])).is_empty());
        assert!(cursor.take(&json!({ "last_id": null })).is_empty());
        assert_eq!(cursor.request()["after"], 9);
    }

    #[test]
    fn shows_the_first_alert_ever_and_survives_a_deleted_history() {
        let mut cursor = Cursor::default();
        assert!(cursor.take(&answer(0, &[])).is_empty());
        assert_eq!(titles(&cursor.take(&answer(1, &[1]))), ["Alert 1"]);
        cursor = Cursor(Some(500));
        assert!(cursor.take(&answer(2, &[])).is_empty());
        assert_eq!(titles(&cursor.take(&answer(3, &[3]))), ["Alert 3"]);
    }

    #[test]
    fn shows_only_what_is_worth_it() {
        let mut quiet = alert(2);
        quiet["notify"] = json!(false);
        let mut high = alert(3);
        high["severity"] = json!("high");
        high["title"] = json!("a\nb\u{1b}[31m");
        let notes = Cursor(Some(1)).take(&json!({ "last_id": 3, "alerts": [high, quiet] }));
        assert_eq!(notes, [Note { title: "a b [31m".into(), body: "Body".into(), urgent: true }]);
    }

    #[test]
    fn many_at_once_become_one() {
        let notes = Cursor(Some(1)).take(&answer(6, &[6, 5, 4, 3, 2]));
        assert_eq!(titles(&notes), ["5 new alerts"]);
        assert_eq!(notes[0].body, "Alert 6\nAlert 5\nAlert 4 and more");
    }

    #[test]
    fn markup_stays_text() {
        assert_eq!(escape("<a href=\"x\">R&D</a>"), "&lt;a href=\"x\"&gt;R&amp;D&lt;/a&gt;");
    }
}
