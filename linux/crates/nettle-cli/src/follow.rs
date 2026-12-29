// SPDX-License-Identifier: GPL-3.0-or-later

//! `--follow`: prints new connections and alerts until Ctrl+C or until nobody reads them.

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::{ErrorKind, Write};
use std::time::Duration;

use serde_json::Value;

use crate::args::Format;
use crate::client::{ask, Answer};
use crate::text::{clean, count, number, rows};
use crate::{csv, notify, output, requests, term};

/// More alerts than this never arrive within two seconds.
const ALERTS_AT_ONCE: usize = 500;

/// A list in the service whose rows have rising numbers.
struct Source<'a> {
    /// Asks for the rows after a number.
    request: &'a dyn Fn(u64) -> Value,
    list: &'a str,
    last: &'a str,
    id: &'a str,
    /// The numbers start again at 1 with the service, and a hole means that rows were missed.
    feed: bool,
    every: Duration,
}

/// The outside world, so that tests can replace it.
struct World<'a> {
    ask: &'a dyn Fn(&Value) -> Answer,
    /// Waits. True when nobody reads the output any more.
    wait: &'a mut dyn FnMut(Duration) -> bool,
    notice: &'a mut dyn FnMut(&str),
    show: &'a mut dyn FnMut(&Value) -> Result<(), String>,
}

/// When the service started, in Unix seconds.
fn started_at(ask: &dyn Fn(&Value) -> Answer) -> Result<i64, String> {
    let uptime = number(&ask(&requests::simple("status"))?["uptime_secs"]);
    Ok(term::now() - i64::try_from(uptime).unwrap_or(0))
}

/// Shows every row after `after`, in order and once. `started` is when the service that gave this
/// number started.
fn follow(source: &Source, mut after: u64, mut started: i64, world: &mut World) -> Result<(), String> {
    let mut away = false;
    let mut wait = true;
    loop {
        if wait && (world.wait)(source.every) {
            return Ok(());
        }
        wait = true;
        let answer = (world.ask)(&(source.request)(after)).and_then(|answer| {
            let mut restarted = number(&answer[source.last]) < after;
            // A new service may already have passed the old number.
            if source.feed && (restarted || away || !rows(&answer[source.list]).is_empty()) {
                let now_started = started_at(world.ask)?;
                // Both clocks count whole seconds, so the same start can differ by one.
                restarted |= (now_started - started).abs() > 1;
                started = now_started;
            }
            Ok((answer, restarted))
        });
        let answer = match answer {
            Ok((_, true)) if after > 0 => {
                // Ask again at once, from the start of the new numbers.
                (after, away, wait) = (0, false, false);
                continue;
            }
            Ok((answer, _)) => answer,
            Err(error) => {
                if !away {
                    (world.notice)(&format!("{error}\nWaiting for the service to come back."));
                }
                away = true;
                continue;
            }
        };
        away = false;
        let mut list: Vec<&Value> = rows(&answer[source.list]).iter().collect();
        list.sort_by_key(|row| number(&row[source.id]));
        for row in list {
            let id = number(&row[source.id]);
            if id <= after {
                continue;
            }
            if source.feed && id > after + 1 {
                let lost = count(id - after - 1, "connection", "connections");
                (world.notice)(&format!("{lost} not shown. They came faster than Nettle can list them."));
            }
            after = id;
            (world.show)(row)?;
        }
        after = after.max(number(&answer[source.last]));
    }
}

fn print(text: &str) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes()).and_then(|()| out.flush()).map_err(|e| match e.kind() {
        // The reader closed early, for example `nettle connections --follow | head`.
        ErrorKind::BrokenPipe => std::process::exit(0),
        _ => e.to_string(),
    })
}

fn formatted(row: &Value, format: Format, columns: &[&str], text: fn(&Value) -> String) -> String {
    match format {
        Format::Text => text(row),
        Format::Json => format!("{row}\n"),
        Format::Csv => csv::row(columns, row),
    }
}

fn run(
    ask: &dyn Fn(&Value) -> Answer,
    source: &Source,
    after: u64,
    started: i64,
    mut show: impl FnMut(&Value) -> Result<(), String>,
) -> Result<(), String> {
    follow(source, after, started, &mut World {
        ask,
        wait: &mut term::reader_left,
        notice: &mut |text| eprintln!("nettle: {}", crate::text::clean_lines(text)),
        show: &mut show,
    })
}

fn say_ready(text: &str) {
    if term::stderr_is_terminal() && term::stdout_is_terminal() {
        eprintln!("{text} Press Ctrl+C to stop.");
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

/// Chooses rows of one app the way the service finds apps: by path, name, or part of a name. A
/// complete name wins, so `firefox` does not include `firefox-helper`.
struct AppFilter {
    wanted: String,
    complete: bool,
}

impl AppFilter {
    fn new(query: &str, known: &Value) -> Self {
        let wanted = query.to_lowercase();
        let complete = query.starts_with('/')
            || rows(known).iter().any(|a| Self::names(&a["name"], &a["exe_path"]).contains(&wanted));
        Self { wanted, complete }
    }

    fn names(name: &Value, path: &Value) -> [String; 2] {
        [name.as_str().unwrap_or_default().to_lowercase(), file_name(path.as_str().unwrap_or_default()).to_lowercase()]
    }

    fn accepts(&self, name: &Value, path: &Value) -> bool {
        let names = Self::names(name, path);
        path.as_str().unwrap_or_default().to_lowercase() == self.wanted
            || names.iter().any(|n| if self.complete { *n == self.wanted } else { n.contains(&self.wanted) })
    }
}

pub fn connections(app: Option<&str>, recent: Option<usize>, format: Format) -> Result<(), String> {
    let mut filter = None;
    if let Some(query) = app {
        let known = &ask(&requests::simple("apps"))?["apps"];
        let chosen = AppFilter::new(query, known);
        if !rows(known).iter().any(|a| chosen.accepts(&a["name"], &a["exe_path"])) {
            eprintln!("nettle: No app matches \"{}\" yet. Waiting for one.", clean(query));
        }
        filter = Some(chosen);
    }
    let accepts = |row: &Value| filter.as_ref().is_none_or(|f| f.accepts(&row["app"], &row["exe_path"]));
    let started = started_at(&ask)?;
    let first = ask(&requests::feed(recent.map(|_| 0)))?;
    if format == Format::Csv {
        print(&csv::header(&csv::FEED))?;
    }
    let show = |row: &Value| print(&formatted(row, format, &csv::FEED, output::new_connection));
    let known: Vec<&Value> = rows(&first["connections"]).iter().filter(|r| accepts(r)).collect();
    for row in &known[known.len().saturating_sub(recent.unwrap_or(0))..] {
        show(row)?;
    }
    say_ready("Waiting for new connections.");
    let source = Source {
        request: &|after| requests::feed(Some(after)),
        list: "connections",
        last: "last",
        id: "seq",
        feed: true,
        every: Duration::from_secs(1),
    };
    run(&ask, &source, number(&first["last"]), started, |row| if accepts(row) { show(row) } else { Ok(()) })
}

/// The numbers of questions start again with the service.
fn question_key(question: &Value) -> (u64, u64) {
    (number(&question["id"]), number(&question["created_at"]))
}

fn questions(answer: &Value) -> HashSet<(u64, u64)> {
    rows(&answer["questions"]).iter().map(question_key).collect()
}

pub fn alerts(unread: bool, recent: Option<usize>, notify: bool, format: Format) -> Result<(), String> {
    if notify {
        notify::check()?;
    }
    let first = ask(&requests::alerts(None, unread, recent.unwrap_or(1)))?;
    if format == Format::Csv {
        print(&csv::header(&csv::ALERTS))?;
    }
    let show = |row: &Value| {
        if !notify {
            return print(&formatted(row, format, &csv::ALERTS, output::new_alert));
        }
        if row["notify"] != true {
            return Ok(());
        }
        notify::show(row).or_else(|error| {
            eprintln!("nettle: {error}");
            print(&output::new_alert(row))
        })
    };
    // Newest first in the answer. Old ones are not worth a notification.
    for row in rows(&first["alerts"]).iter().take(if notify { 0 } else { recent.unwrap_or(0) }).rev() {
        show(row)?;
    }
    say_ready("Waiting for new alerts.");
    let source = Source {
        request: &|after| requests::alerts(Some(after), unread, ALERTS_AT_ONCE),
        list: "alerts",
        last: "last_id",
        id: "id",
        feed: false,
        every: Duration::from_secs(2),
    };
    // Questions about new programs wait in every answer, so only new ones are shown.
    let known = RefCell::new(questions(&first));
    let ask = |request: &Value| {
        let answer = ask(request)?;
        let now = questions(&answer);
        for question in rows(&answer["questions"]).iter().filter(|q| !known.borrow().contains(&question_key(q))) {
            let mut row = question.clone();
            (row["app"], row["exe_path"]) = (question["name"].clone(), question["path"].clone());
            (row["read"], row["notify"]) = (false.into(), true.into());
            show(&row)?;
        }
        known.replace(now);
        Ok(answer)
    };
    run(&ask, &source, number(&first["last_id"]), 0, show)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::Cell;

    /// Follows a service that gives `answers` one after the other, and returns what was shown,
    /// the notices, and the numbers that were asked for. The first service started 100 seconds
    /// ago, and `uptime` is what the service says from then on.
    fn play(feed: bool, after: u64, uptime: u64, answers: Vec<Answer>) -> (Vec<u64>, Vec<String>, Vec<u64>) {
        let (shown, notices, asked) = (RefCell::new(vec![]), RefCell::new(vec![]), RefCell::new(vec![]));
        let answers = RefCell::new(answers.into_iter());
        let left = Cell::new(answers.borrow().len());
        let source = Source {
            request: &|after| requests::feed(Some(after)),
            list: "connections",
            last: "last",
            id: "seq",
            feed,
            every: Duration::ZERO,
        };
        follow(&source, after, term::now() - 100, &mut World {
            ask: &|request| {
                if request["cmd"] == "status" {
                    return Ok(json!({ "uptime_secs": uptime }));
                }
                asked.borrow_mut().push(number(&request["after"]));
                left.set(left.get() - 1);
                answers.borrow_mut().next().unwrap()
            },
            wait: &mut |_| left.get() == 0,
            notice: &mut |text| notices.borrow_mut().push(text.to_string()),
            show: &mut |row| {
                shown.borrow_mut().push(number(&row["seq"]));
                Ok(())
            },
        })
        .unwrap();
        (shown.into_inner(), notices.into_inner(), asked.into_inner())
    }

    fn answer(last: u64, seqs: impl IntoIterator<Item = u64>) -> Answer {
        let list: Vec<Value> = seqs.into_iter().map(|seq| json!({ "seq": seq })).collect();
        Ok(json!({ "last": last, "connections": list }))
    }

    #[test]
    fn every_row_is_shown_once() {
        let answers = vec![answer(5, []), answer(7, [6, 7]), answer(7, []), answer(8, [8])];
        assert_eq!(play(true, 5, 100, answers), (vec![6, 7, 8], vec![], vec![5, 5, 7, 7]));
        // Newest first is fine too, and so are rows that were not asked for.
        assert_eq!(play(false, 5, 100, vec![answer(9, [9, 7, 5])]).0, [7, 9]);
    }

    #[test]
    fn numbers_that_start_again_are_noticed() {
        let answers = vec![answer(2, []), answer(2, [1, 2]), answer(3, [3])];
        assert_eq!(play(true, 50, 0, answers), (vec![1, 2, 3], vec![], vec![50, 0, 2]));
        // The new service was so quick that nothing failed, and it already passed the old number.
        let answers = vec![answer(4, [3, 4]), answer(4, 1..=4)];
        assert_eq!(play(true, 2, 0, answers), (vec![1, 2, 3, 4], vec![], vec![2, 0]));
        assert_eq!(play(true, 50, 100, vec![answer(0, []), answer(0, []), answer(1, [1])]).0, [1]);
    }

    #[test]
    fn waits_for_the_service_with_one_notice() {
        let gone = || Err::<Value, _>("Not running.".to_string());
        // The new service already has more connections than were seen before.
        let answers = vec![gone(), gone(), answer(4, [3, 4]), answer(4, 1..=4), answer(5, [5])];
        let (shown, notices, asked) = play(true, 2, 0, answers);
        assert_eq!((shown, asked), (vec![1, 2, 3, 4, 5], vec![2, 2, 2, 0, 4]));
        assert_eq!(notices, ["Not running.\nWaiting for the service to come back."]);
        // The same service was only busy.
        let answers = vec![answer(2, [2]), gone(), answer(4, [3, 4])];
        assert_eq!(play(true, 1, 100, answers).0, [2, 3, 4]);
        // Alerts keep their numbers when the service restarts.
        let answers = vec![answer(2, [2]), gone(), answer(4, [3, 4]), gone(), answer(4, [])];
        let (shown, notices, _) = play(false, 1, 0, answers);
        assert_eq!((shown, notices.len()), (vec![2, 3, 4], 2));
    }

    #[test]
    fn says_so_when_some_could_not_be_listed() {
        let (shown, notices, _) = play(true, 1, 100, vec![answer(2000, 1001..=2000)]);
        assert_eq!((shown.len(), notices.len()), (1000, 1));
        assert!(notices[0].starts_with("999 connections not shown"), "{}", notices[0]);
    }

    #[test]
    fn one_app_is_chosen_like_in_other_commands() {
        let known = json!([{ "name": "firefox", "exe_path": "/usr/lib/firefox/firefox" }]);
        let exact = AppFilter::new("Firefox", &known);
        let accepts = |f: &AppFilter, app: &str, path: &str| f.accepts(&json!(app), &json!(path));
        assert!(accepts(&exact, "firefox", "/x") && !accepts(&exact, "firefox-helper", "/x"));
        let part = AppFilter::new("fire", &known);
        assert!(accepts(&part, "firefox-helper", "/x") && !accepts(&part, "curl", "/usr/bin/curl"));
        let path = AppFilter::new("/usr/bin/curl", &known);
        assert!(accepts(&path, "Curl", "/usr/bin/curl") && !accepts(&path, "curl", "/opt/curl"));
    }
}
