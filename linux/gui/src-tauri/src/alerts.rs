// SPDX-License-Identifier: GPL-3.0-or-later

//! Desktop notifications for new alerts and questions about new programs, also while the window is hidden.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use notify_rust::{Hint, Notification, Urgency};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};

use crate::settings::Settings;
use crate::tray::Tray;

const EVERY: Duration = Duration::from_secs(5);
/// More at once become a single notification.
const MOST_AT_ONCE: usize = 3;
/// Notifications that still wait for a click. Each holds a thread and a D-Bus connection.
const MOST_WAITING: usize = 16;

/// What a click shows.
#[derive(Debug, PartialEq)]
enum Click {
    Alerts,
    /// The question about this program, or all of them.
    Question(Option<String>),
}

#[derive(Debug, PartialEq)]
struct Note {
    title: String,
    body: String,
    urgent: bool,
    click: Click,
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
                click: Click::Alerts,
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
                click: Click::Alerts,
            }];
        }
        notes
    }
}

/// Programs that wait for an answer and were already shown. Ids start again with the service, so the time counts too.
#[derive(Default)]
struct Questions(HashSet<(i64, i64)>);

impl Questions {
    /// One note at a time, however many programs ask. Questions from before the start count as new.
    fn take(&mut self, answer: &Value) -> Option<Note> {
        // Older services have no questions.
        let empty = Vec::new();
        let waiting = answer["questions"].as_array().unwrap_or(&empty);
        let key = |q: &Value| (q["id"].as_i64().unwrap_or(0), q["created_at"].as_i64().unwrap_or(0));
        let new: Vec<&Value> = waiting.iter().filter(|q| !self.0.contains(&key(q))).collect();
        let text = |q: &Value, field: &str| clean(q[field].as_str().unwrap_or_default());
        let note = match new[..] {
            [] => None,
            [q] => Some(Note {
                title: text(q, "title"),
                body: format!("{}\n{}", text(q, "body"), text(q, "path")),
                urgent: q["severity"] == "high",
                click: Click::Question(q["path"].as_str().map(String::from)),
            }),
            _ => {
                let names = new.iter().take(MOST_AT_ONCE).map(|q| text(q, "name")).collect::<Vec<_>>().join("\n");
                Some(Note {
                    title: format!("{} new programs want to connect", new.len()),
                    body: if new.len() > MOST_AT_ONCE { format!("{names} and more") } else { names },
                    urgent: false,
                    click: Click::Question(None),
                })
            }
        };
        self.0 = waiting.iter().map(key).collect();
        note
    }
}

/// App and host names can hold anything, also characters that turn the direction of the text around.
fn clean(text: &str) -> String {
    let hidden = |c| matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
    text.chars().map(|c| if c.is_control() || hidden(c) { ' ' } else { c }).take(300).collect()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Asks for new alerts every few seconds, and keeps the tray menu up to date.
pub fn watch(app: AppHandle) {
    std::thread::spawn(move || {
        let mut cursor = Cursor::default();
        let mut questions = Questions::default();
        loop {
            if let Ok(answer) = crate::client::ask(&cursor.request()) {
                let mut notes = cursor.take(&answer);
                notes.extend(questions.take(&answer));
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
                if action != "default" {
                    return;
                }
                match note.click {
                    Click::Alerts => crate::open(&app, Some("alerts")),
                    Click::Question(path) => {
                        crate::open(&app, None);
                        let _ = app.emit("nettle:ask", path);
                    }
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
        assert_eq!(notes, [Note { title: "a b [31m".into(), body: "Body".into(), urgent: true, click: Click::Alerts }]);
    }

    #[test]
    fn many_at_once_become_one() {
        let notes = Cursor(Some(1)).take(&answer(6, &[6, 5, 4, 3, 2]));
        assert_eq!(titles(&notes), ["5 new alerts"]);
        assert_eq!(notes[0].body, "Alert 6\nAlert 5\nAlert 4 and more");
    }

    fn question(id: i64, created_at: i64) -> Value {
        json!({
            "id": id, "kind": "ask", "severity": "warning", "path": format!("/opt/p{id}"), "name": format!("p{id}"),
            "title": format!("p{id} wants to connect"), "body": "Body", "created_at": created_at,
        })
    }

    #[test]
    fn a_question_is_shown_once_until_it_is_asked_again() {
        let mut questions = Questions::default();
        let one = json!({ "last_id": 9, "questions": [question(1, 100)] });
        let note = questions.take(&one).unwrap();
        assert_eq!((note.title.as_str(), note.body.as_str()), ("p1 wants to connect", "Body\n/opt/p1"));
        assert_eq!(note.click, Click::Question(Some("/opt/p1".into())));
        assert_eq!(questions.take(&one), None);
        let two = json!({ "questions": [question(1, 100), question(2, 101)] });
        assert_eq!(questions.take(&two).unwrap().title, "p2 wants to connect");
        // The service started again, and counts from the beginning.
        assert!(questions.take(&json!({ "questions": [question(1, 200)] })).is_some());
        assert_eq!(questions.take(&json!({ "alerts": [] })), None);
    }

    #[test]
    fn many_questions_become_one_note() {
        let many = json!({ "questions": (1..=5).map(|id| question(id, 1)).collect::<Vec<_>>() });
        let note = Questions::default().take(&many).unwrap();
        assert_eq!((note.title.as_str(), note.body.as_str()), ("5 new programs want to connect", "p1\np2\np3 and more"));
        assert_eq!(note.click, Click::Question(None));
    }

    #[test]
    fn names_cannot_turn_around() {
        assert_eq!(clean("invoice\u{202e}fdp.run"), "invoice fdp.run");
    }

    #[test]
    fn markup_stays_text() {
        assert_eq!(escape("<a href=\"x\">R&D</a>"), "&lt;a href=\"x\"&gt;R&amp;D&lt;/a&gt;");
    }
}
